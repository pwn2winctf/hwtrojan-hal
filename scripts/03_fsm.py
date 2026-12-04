import builtins
import re
import subprocess

import sympy as sp
from hal_plugins import solve_fsm
from hal_py import GateTypeProperty

from scripts.hal_common import (
    RESULTS,
    added_gates,
    combinational_cone,
    data_input,
    indexed_banks,
    load_project,
)


def bank_cone(netlist, bank):
    return builtins.set(
        combinational_cone(netlist, [data_input(gate) for gate in bank])
    )


def solve(netlist, state_register, transition_logic):
    configuration = solve_fsm.Configuration(netlist)
    configuration.with_state_register(state_register)
    configuration.with_transition_logic(
        sorted(transition_logic, key=lambda gate: gate.id)
    )
    configuration.with_brute_force(False)
    graph = solve_fsm.solve_fsm(configuration)
    if graph is None:
        raise RuntimeError("solve_fsm falhou")
    return graph


def edges(graph):
    return {
        (source, destination)
        for source, successors in graph.transitions.items()
        for destination in successors
    }


def references(condition):
    return {
        int(identifier)
        for identifier in re.findall(r"\bnet_(\d+)\b", str(condition))
    }


def sequential_support(netlist, output_net):
    logic = builtins.set(combinational_cone(netlist, [output_net]))
    result = builtins.set()
    for gate in logic:
        for net in gate.get_fan_in_nets():
            for endpoint in net.get_sources():
                if endpoint.gate.type.has_property(GateTypeProperty.sequential):
                    result.add(endpoint.gate)
    return result


def carry_chain_outputs(transition_logic):
    carry_gates = {
        gate for gate in transition_logic if gate.type.name == "CARRY4"
    }
    children = {gate: [] for gate in carry_gates}
    roots = []
    for gate in carry_gates:
        ci = gate.get_fan_in_net("CI")
        parent = (
            builtins.next(
                (
                    endpoint.gate
                    for endpoint in ci.get_sources()
                    if endpoint.gate in carry_gates
                ),
                None,
            )
            if ci is not None
            else None
        )
        (roots if parent is None else children[parent]).append(gate)

    outputs = []
    for root in roots:
        chain = [root]
        while len(children[chain[-1]]) == 1:
            chain.append(children[chain[-1]][0])
        external = [
            net
            for net in chain[-1].get_fan_out_nets()
            if any(
                endpoint.gate in transition_logic
                and endpoint.gate not in carry_gates
                for endpoint in net.get_destinations()
            )
        ]
        if external:
            outputs.append(external[0])
    return outputs


def sanitize(name):
    return re.sub(r"[^A-Za-z0-9_]+", "_", name.split("/")[-1]).strip("_")


clean = load_project("clean", restore_luts=False)
netlist = load_project("trojan")
new_sequential = [
    gate
    for gate in added_gates(clean, netlist)
    if gate.type.has_property(GateTypeProperty.sequential)
]
banks = indexed_banks(new_sequential)
_, state_register = builtins.max(
    banks,
    key=lambda item: builtins.sum(
        gate.type.name == "CARRY4"
        for gate in bank_cone(netlist, item[1])
    ),
)

full_logic = bank_cone(netlist, state_register)
raw_graph = solve(netlist, state_register, full_logic)

# Classify comparator chains by the added register banks in their fan-in.
# A bank feeding two disjoint comparators is the sequence register; the bank
# feeding the remaining comparator is the PC-like register.
chain_records = []
for net in carry_chain_outputs(full_logic):
    support = sequential_support(netlist, net)
    matches = []
    for bank_name, bank in banks:
        if bank == state_register:
            continue
        bits = [bit for bit, gate in enumerate(bank) if gate in support]
        if bits:
            matches.append((len(bits), bank_name, bank, bits))
    if not matches:
        raise RuntimeError(f"cadeia CARRY4 sem banco reconhecido: {net.name}")
    _, bank_name, bank, bits = builtins.max(matches, key=lambda item: item[0])
    chain_records.append((net, bank_name, bank, bits))

chains_by_bank = {}
for record in chain_records:
    chains_by_bank.setdefault(record[1], []).append(record)
sequence_name, sequence_records = builtins.max(
    chains_by_bank.items(), key=lambda item: len(item[1])
)
single_groups = [
    records for name, records in chains_by_bank.items() if name != sequence_name
]
if len(sequence_records) != 2 or len(single_groups) != 1 or len(single_groups[0]) != 1:
    raise RuntimeError("estrutura de comparadores não é 2+1")
sequence_register = sequence_records[0][2]
pc_record = single_groups[0][0]
pc_register = pc_record[2]

aliases = {}
cut_nets = []
for part, (net, _, _, bits) in enumerate(
    sorted(sequence_records, key=lambda record: builtins.min(record[3]))
):
    aliases[net.id] = f"trigger_part_{part}_equal"
    cut_nets.append(net)

pc_net = pc_record[0]
aliases[pc_net.id] = "pc_equal"
cut_nets.append(pc_net)
and_gates = [
    endpoint.gate
    for endpoint in pc_net.get_destinations()
    if endpoint.gate in full_logic
    and endpoint.gate.type.name == "LUT2"
    and str(endpoint.gate.get_boolean_function("O")) == "(I0 & I1)"
]
if len(and_gates) != 1:
    raise RuntimeError("não encontrei o AND pc_equal/pc_valid")
other_inputs = [
    input_net for input_net in and_gates[0].get_fan_in_nets() if input_net != pc_net
]
if len(other_inputs) != 1:
    raise RuntimeError("AND de PC não possui duas entradas")
aliases[other_inputs[0].id] = "pc_valid"

removed_logic = builtins.set()
for net in cut_nets:
    removed_logic.update(combinational_cone(netlist, [net]))
abstract_logic = full_logic - removed_logic
graph = solve(netlist, state_register, abstract_logic)
if edges(graph) != edges(raw_graph):
    raise RuntimeError("os cortes estruturais alteraram a topologia da FSM")

# Detect the counter bank from the register outputs referenced by the reduced
# transition conditions. No width or identifier is preconfigured.
all_conditions = {
    (source, destination): condition
    for source, successors in graph.transitions.items()
    for destination, condition in successors.items()
}
referenced_ids = builtins.set().union(
    *(references(condition) for condition in all_conditions.values())
)
counter_candidates = []
for bank_name, bank in banks:
    if bank in (state_register, sequence_register, pc_register):
        continue
    q_ids = {gate.get_fan_out_net("Q").id for gate in bank}
    counter_candidates.append((len(q_ids & referenced_ids), bank_name, bank))
score, _, count_register = builtins.max(
    counter_candidates, key=lambda item: item[0]
)
if score < 2 or score != len(count_register):
    raise RuntimeError("banco contador não pôde ser inferido")
for bit, gate in enumerate(count_register):
    aliases[gate.get_fan_out_net("Q").id] = f"counter_bit_{bit}"

single_variable_resets = [
    builtins.next(iter(ids))
    for (source, destination), condition in all_conditions.items()
    if destination == 0
    and len(ids := references(condition)) == 1
]
if len(builtins.set(single_variable_resets)) != 1:
    raise RuntimeError("não foi possível inferir o reset")
reset_id = single_variable_resets[0]
aliases[reset_id] = "reset"

count_ids = {
    gate.get_fan_out_net("Q").id for gate in count_register
}
counter_states = [
    source
    for source, successors in graph.transitions.items()
    if any(references(condition) & count_ids for condition in successors.values())
]
if len(counter_states) != 1:
    raise RuntimeError("não foi possível inferir o estado do contador")
counter_state = counter_states[0]
counter_refs = builtins.set().union(
    *(
        references(condition)
        for condition in graph.transitions[counter_state].values()
    )
)
known_counter_refs = (
    count_ids
    | builtins.set(aliases)
    | {reset_id}
)
event_candidates = counter_refs - known_counter_refs
if len(event_candidates) != 1:
    raise RuntimeError(f"entrada do contador ambígua: {event_candidates}")
event_id = builtins.next(iter(event_candidates))
aliases[event_id] = "counter_event"

for source, successors in graph.transitions.items():
    if source == counter_state:
        continue
    source_refs = builtins.set().union(
        *(references(condition) for condition in successors.values())
    )
    unknown = source_refs - builtins.set(aliases)
    if len(unknown) == 1 and builtins.set(successors) == {0, source}:
        aliases[builtins.next(iter(unknown))] = "branch_event"
for gate in abstract_logic:
    for net in gate.get_fan_in_nets():
        if not any(endpoint.gate in abstract_logic for endpoint in net.get_sources()):
            aliases.setdefault(net.id, sanitize(net.name))

symbols = {
    f"net_{identifier}": sp.Symbol(alias)
    for identifier, alias in aliases.items()
}
count_symbols = [
    sp.Symbol(f"counter_bit_{bit}") for bit in range(len(count_register))
]
counter_event = sp.Symbol("counter_event")
counter_zero_event = sp.Symbol("counter_event_and_zero")
pc_equal = sp.Symbol("pc_equal")
pc_valid = sp.Symbol("pc_valid")
pc_hit = sp.Symbol("pc_valid_and_equal")


def introduce_macros(expression):
    if not isinstance(expression, (sp.And, sp.Or)):
        return expression
    arguments = builtins.set(
        introduce_macros(argument) for argument in expression.args
    )
    if isinstance(expression, sp.And):
        patterns = [
            (
                {counter_event, *[~symbol for symbol in count_symbols]},
                counter_zero_event,
            ),
            ({pc_equal, pc_valid}, pc_hit),
        ]
    else:
        patterns = [
            (
                {~counter_event, *count_symbols},
                ~counter_zero_event,
            ),
            ({~pc_equal, ~pc_valid}, ~pc_hit),
        ]
    for factors, replacement in patterns:
        factors = builtins.set(factors)
        if factors <= arguments:
            arguments = (arguments - factors) | {replacement}
    return expression.func(*arguments)


labels = {}
for edge, condition in all_conditions.items():
    expression = sp.sympify(
        str(condition).replace("!", "~"),
        locals=symbols,
        evaluate=False,
    )
    labels[edge] = sp.simplify_logic(
        introduce_macros(expression),
        force=True,
    )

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
        f"  net {identifier} ({netlist.get_net_by_id(identifier).name}) -> {alias}"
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
for (source, destination), expression in sorted(labels.items()):
    line = f"  {source} -> {destination}: {sp.sstr(expression)}"
    summary.append(line)
    print(line)
(RESULTS / "fsm.txt").write_text("\n".join(summary) + "\n")

print(
    f"FSM: {len(graph.transitions)} estados, {len(labels)} arestas; "
    f"cone {len(full_logic)} -> {len(abstract_logic)} gates após cortes"
)
print("Artefatos: results/fsm.txt, fsm.dot (raw) e fsm_class.{dot,svg}")
