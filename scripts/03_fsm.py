"""Recover the FSM and simplify transition labels without manual semantics."""

import re
import subprocess

import sympy as sp

from scripts.netlist import (
    RESULTS,
    bank_record,
    boolean_function,
    combinational_cone,
    data_net,
    destination_gates,
    fan_in_nets,
    input_net,
    load_design,
    net_by_id,
    output_net,
    read_result,
    resolve_bank,
    resolve_banks,
    solve_fsm_graph,
    source_gates,
    write_result,
)


def bank_cone(design, bank):
    return set(combinational_cone(design, [data_net(gate) for gate in bank]))


def graph_edges(graph):
    return {
        (source, destination)
        for source, successors in graph.transitions.items()
        for destination in successors
    }


def referenced_nets(condition):
    return {
        int(identifier)
        for identifier in re.findall(r"\bnet_(\d+)\b", str(condition))
    }


def sanitize(name):
    return re.sub(r"[^A-Za-z0-9_]+", "_", name.split("/")[-1]).strip("_")


inventory = read_result("inventory.json")
trigger = read_result("trigger_analysis.json")
design = load_design("trojan")
banks = resolve_banks(design, inventory["banks"])
banks_by_name = dict(banks)
records_by_name = {
    record["name"]: record for record in inventory["banks"]
}

state_register = resolve_bank(design, trigger["fsm_bank"])
sequence_register = resolve_bank(design, trigger["sequence_bank"])
full_logic = bank_cone(design, state_register)
raw_graph = solve_fsm_graph(design, state_register, full_logic)

# Stage 02 already associated each comparator chain with its source bank.
# Here we only classify the persisted records as sequence (two chains) or PC.
sequence_name = trigger["sequence_bank"]["name"]
sequence_chains = [
    record
    for record in trigger["chains"]
    if record["support_bank"] == sequence_name
]
pc_chains = [
    record
    for record in trigger["chains"]
    if record["support_bank"] != sequence_name
]
if len(sequence_chains) != 2 or len(pc_chains) != 1:
    raise RuntimeError("estrutura de comparadores persistida não é 2+1")
pc_chain = pc_chains[0]
pc_name = pc_chain["support_bank"]
pc_register = banks_by_name[pc_name]

aliases = {}
cut_nets = []
for part, record in enumerate(
    sorted(sequence_chains, key=lambda item: min(item["support_bits"]))
):
    net = net_by_id(design, record["output_net_id"])
    aliases[net.id] = f"trigger_part_{part}_equal"
    cut_nets.append(net)

pc_net = net_by_id(design, pc_chain["output_net_id"])
aliases[pc_net.id] = "pc_equal"
cut_nets.append(pc_net)
and_gates = [
    gate
    for gate in destination_gates(pc_net)
    if gate in full_logic
    and gate.type.name == "LUT2"
    and str(boolean_function(gate)) == "(I0 & I1)"
]
if len(and_gates) != 1:
    raise RuntimeError("não encontrei o AND pc_equal/pc_valid")
other_inputs = [
    net for net in fan_in_nets(and_gates[0]) if net != pc_net
]
if len(other_inputs) != 1:
    raise RuntimeError("AND de PC não possui duas entradas")
aliases[other_inputs[0].id] = "pc_valid"

removed_logic = {
    gate
    for net in cut_nets
    for gate in combinational_cone(design, [net])
}
abstract_logic = full_logic - removed_logic
graph = solve_fsm_graph(design, state_register, abstract_logic)
if graph_edges(graph) != graph_edges(raw_graph):
    raise RuntimeError("os cortes estruturais alteraram a topologia da FSM")

conditions = {
    (source, destination): condition
    for source, successors in graph.transitions.items()
    for destination, condition in successors.items()
}
referenced_ids = set().union(
    *(referenced_nets(condition) for condition in conditions.values())
)

# The only remaining bank fully referenced by the reduced FSM is the counter.
counter_candidates = []
for name, bank in banks:
    if bank in (state_register, sequence_register, pc_register):
        continue
    output_ids = {output_net(gate, "Q").id for gate in bank}
    counter_candidates.append((len(output_ids & referenced_ids), name, bank))
score, counter_name, counter_register = max(
    counter_candidates, key=lambda item: item[0]
)
if score < 2 or score != len(counter_register):
    raise RuntimeError("banco contador não pôde ser inferido")
for bit, gate in enumerate(counter_register):
    aliases[output_net(gate, "Q").id] = f"counter_bit_{bit}"

single_variable_resets = [
    next(iter(ids))
    for (_, destination), condition in conditions.items()
    if destination == 0
    and len(ids := referenced_nets(condition)) == 1
]
if len(set(single_variable_resets)) != 1:
    raise RuntimeError("não foi possível inferir o reset")
reset_id = single_variable_resets[0]
aliases[reset_id] = "reset"

counter_ids = {output_net(gate, "Q").id for gate in counter_register}
counter_states = [
    source
    for source, successors in graph.transitions.items()
    if any(
        referenced_nets(condition) & counter_ids
        for condition in successors.values()
    )
]
if len(counter_states) != 1:
    raise RuntimeError("não foi possível inferir o estado do contador")
counter_state = counter_states[0]
counter_references = set().union(
    *(
        referenced_nets(condition)
        for condition in graph.transitions[counter_state].values()
    )
)
event_candidates = counter_references - counter_ids - set(aliases) - {reset_id}
if len(event_candidates) != 1:
    raise RuntimeError(f"entrada do contador ambígua: {event_candidates}")
aliases[next(iter(event_candidates))] = "counter_event"

for source, successors in graph.transitions.items():
    if source == counter_state:
        continue
    source_references = set().union(
        *(referenced_nets(condition) for condition in successors.values())
    )
    unknown = source_references - set(aliases)
    if len(unknown) == 1 and set(successors) == {0, source}:
        aliases[next(iter(unknown))] = "branch_event"

for gate in abstract_logic:
    for net in fan_in_nets(gate):
        if not any(source in abstract_logic for source in source_gates(net)):
            aliases.setdefault(net.id, sanitize(net.name))

symbols = {
    f"net_{identifier}": sp.Symbol(alias)
    for identifier, alias in aliases.items()
}
counter_bits = [
    sp.Symbol(f"counter_bit_{bit}") for bit in range(len(counter_register))
]
counter_event = sp.Symbol("counter_event")
counter_zero_event = sp.Symbol("counter_event_and_zero")
pc_equal = sp.Symbol("pc_equal")
pc_valid = sp.Symbol("pc_valid")
pc_hit = sp.Symbol("pc_valid_and_equal")

# Each macro names one product. The OR case below is not a second ad-hoc
# substitution: it is exactly the De Morgan complement of the same product.
NAMED_PRODUCTS = (
    (
        counter_zero_event,
        (counter_event, *[sp.Not(bit) for bit in counter_bits]),
    ),
    (pc_hit, (pc_equal, pc_valid)),
)


def name_products_and_de_morgan_complements(expression):
    if not isinstance(expression, (sp.And, sp.Or)):
        return expression
    arguments = {
        name_products_and_de_morgan_complements(argument)
        for argument in expression.args
    }
    for macro, product_factors in NAMED_PRODUCTS:
        if isinstance(expression, sp.And):
            required = set(product_factors)
            replacement = macro
        else:
            # ¬(a ∧ b) = ¬a ∨ ¬b: same macro, complemented.
            required = {sp.Not(factor) for factor in product_factors}
            replacement = sp.Not(macro)
        if required <= arguments:
            arguments = (arguments - required) | {replacement}
    return expression.func(*arguments)


def simplify_condition(condition):
    expression = sp.sympify(
        str(condition).replace("!", "~"),
        locals=symbols,
        evaluate=False,
    )
    named = name_products_and_de_morgan_complements(expression)
    return sp.simplify_logic(named, force=True)


labels = {
    edge: simplify_condition(condition)
    for edge, condition in conditions.items()
}

RESULTS.mkdir(exist_ok=True)
raw_graph.generate_dot_graph(str(RESULTS / "fsm.dot"), 4096, 10)
raw_graph.write_txt(str(RESULTS / "fsm_raw.txt"), 10)

class_dot = [
    "digraph fsm {",
    "  // topology and labels automatically derived from the netlist",
    '  graph [rankdir=LR, bgcolor="transparent", pad=0.2];',
    '  node [shape=circle, fontname="sans", fontsize=11];',
    '  edge [fontname="sans", fontsize=9];',
]
for state in sorted(graph.transitions):
    class_dot.append(f'  {state} [label="state {state}"];')
for (source, destination), expression in sorted(labels.items()):
    label = (
        sp.sstr(expression)
        .replace("~", "¬")
        .replace(" & ", " ∧ ")
        .replace(" | ", " ∨ ")
    )
    style = ", style=dashed" if label == "reset" else ""
    class_dot.append(
        f'  {source} -> {destination} [label="{label}"{style}];'
    )
class_dot.append("}")
class_dot_path = RESULTS / "fsm_class.dot"
class_dot_path.write_text("\n".join(class_dot) + "\n")
subprocess.run(
    ["dot", "-Tsvg", str(class_dot_path), "-o", str(RESULTS / "fsm_class.svg")],
    check=True,
)

summary = [
    "Cortes estruturais inferidos:",
    *[
        f"  net {identifier} ({net_by_id(design, identifier).name}) -> {alias}"
        for identifier, alias in sorted(aliases.items())
        if alias
        in {
            "trigger_part_0_equal",
            "trigger_part_1_equal",
            "pc_equal",
            "pc_valid",
            "reset",
            "counter_event",
            "branch_event",
        }
    ],
    "",
    "Transições simplificadas automaticamente:",
]
transitions = []
for (source, destination), expression in sorted(labels.items()):
    condition = sp.sstr(expression)
    summary.append(f"  {source} -> {destination}: {condition}")
    transitions.append(
        {"source": source, "destination": destination, "condition": condition}
    )
    print(f"  {source} -> {destination}: {condition}")
(RESULTS / "fsm.txt").write_text("\n".join(summary) + "\n")

write_result(
    "fsm_analysis.json",
    {
        "banks": {
            "state": trigger["fsm_bank"],
            "sequence": trigger["sequence_bank"],
            "pc": records_by_name[pc_name],
            "counter": bank_record(counter_name, counter_register),
        },
        "reachable_states": sorted(graph.transitions),
        "transitions": transitions,
        "cut_net_ids": [net.id for net in cut_nets],
        "full_logic_gate_ids": [gate.id for gate in full_logic],
        "abstract_logic_gate_ids": [gate.id for gate in abstract_logic],
    },
)
print(
    f"FSM: {len(graph.transitions)} estados, {len(labels)} arestas; "
    f"cone {len(full_logic)} -> {len(abstract_logic)} gates após cortes"
)
print(
    "Artefatos: results/fsm_analysis.json, fsm.txt, "
    "fsm.dot (raw) e fsm_class.{dot,svg}"
)
