"""Recover command-bit mappings and explain the branch payload semantically."""

import re

import sympy as sp

from scripts.netlist import (
    RESULTS,
    boolean_function,
    combinational_cone,
    data_net,
    destination_gates,
    fan_in_nets,
    fan_out_nets,
    gates,
    input_connections,
    input_net,
    load_design,
    nets,
    read_result,
    resolve_bank,
    resolve_gates,
    source_gates,
    write_result,
)

BUS_BIT = re.compile(r"^(.*)\((\d+)\)$")


def cone_nets(design, gate):
    logic = combinational_cone(design, [data_net(gate)])
    support = [data_net(gate)]
    for logic_gate in logic:
        support.extend(fan_in_nets(logic_gate))
    return logic, support


def bus_support(support_nets):
    result = {}
    for net in support_nets:
        match = BUS_BIT.fullmatch(net.name)
        if match:
            stem, bit = match.groups()
            result.setdefault(stem, set()).add(int(bit))
    return result


def indexed_support(support_nets, stem):
    return bus_support(support_nets).get(stem, set())


def bank_bus_support(design, bank):
    result = {}
    for gate in bank:
        for stem, bits in bus_support(cone_nets(design, gate)[1]).items():
            result.setdefault(stem, set()).update(bits)
    return result


def parse_boolean(gate):
    connections = input_connections(gate)
    symbols = {pin: sp.Symbol(pin) for pin in connections}
    expression = sp.sympify(
        str(boolean_function(gate)).replace("!", "~"),
        locals=symbols,
        evaluate=False,
    )
    return expression, connections, symbols


def branch_outputs(
    expression,
    symbols,
    state_pins,
    state,
    enable_pin,
    condition_pin,
):
    fixed_inputs = {
        symbols[pin]: bool((state >> bit) & 1)
        for bit, pin in state_pins.items()
    } | {symbols[enable_pin]: True}
    return tuple(
        bool(
            expression.subs(
                fixed_inputs | {symbols[condition_pin]: condition}
            )
        )
        for condition in (False, True)
    )


def classify_branch_function(gate, state_register, reachable_states):
    expression, connections, symbols = parse_boolean(gate)
    state_indices = {gate: bit for bit, gate in enumerate(state_register)}
    state_pins = {}
    for pin, net in connections.items():
        bits = {
            state_indices[source]
            for source in source_gates(net)
            if source in state_indices
        }
        if len(bits) == 1:
            state_pins[next(iter(bits))] = pin
    if len(state_pins) != len(state_register):
        raise RuntimeError(f"pinos de estado incompletos: {state_pins}")

    external_pins = set(connections) - set(state_pins.values())
    candidates = []
    for enable_pin in external_pins:
        condition_pins = external_pins - {enable_pin}
        if len(condition_pins) != 1:
            continue
        condition_pin = next(iter(condition_pins))
        disabled = sp.simplify_logic(
            expression.subs(symbols[enable_pin], sp.false), force=True
        )
        if disabled != sp.false:
            continue

        behavior = {}
        for state in reachable_states:
            outputs = branch_outputs(
                expression,
                symbols,
                state_pins,
                state,
                enable_pin,
                condition_pin,
            )
            if outputs == (False, True):
                behavior[state] = "pass"
            elif outputs == (True, False):
                behavior[state] = "invert"
            else:
                break
        else:
            candidates.append(
                (enable_pin, condition_pin, state_pins, behavior, expression)
            )
    if len(candidates) != 1:
        raise RuntimeError(
            f"papéis externos da LUT de branch ambíguos: {len(candidates)}"
        )
    return candidates[0], connections


inventory = read_result("inventory.json")
fsm = read_result("fsm_analysis.json")
design = load_design("trojan")

state_register = resolve_bank(design, fsm["banks"]["state"])
pc_register = resolve_bank(design, fsm["banks"]["pc"])
count_register = resolve_bank(design, fsm["banks"]["counter"])
new_sequential = resolve_gates(
    design, inventory["delta"]["sequential_gate_ids"]
)

# The data bus is the indexed family shared by the persisted PC and counter
# banks. Their widths now determine the roles; no earlier discovery is repeated.
bank_supports = {
    "pc": bank_bus_support(design, pc_register),
    "counter": bank_bus_support(design, count_register),
}
shared_stems = set(bank_supports["pc"]) & set(bank_supports["counter"])
if not shared_stems:
    raise RuntimeError("PC e contador não compartilham barramento indexado")
data_stem = max(
    shared_stems,
    key=lambda stem: (
        len(bank_supports["pc"][stem]) + len(bank_supports["counter"][stem])
    ),
)

count_mapping = {}
for target, gate in enumerate(count_register):
    support = indexed_support(cone_nets(design, gate)[1], data_stem)
    if len(support) != 1:
        raise RuntimeError(f"bit {target} do contador tem suporte {support}")
    count_mapping[target] = next(iter(support))
print(
    f"contador inferido: {fsm['banks']['counter']['name']}, "
    f"{len(count_register)} bits; word mapping={count_mapping}"
)
print(f"clock enable: {input_net(count_register[0], 'CE').name}")

pc_logic = set().union(
    *(set(cone_nets(design, gate)[0]) for gate in pc_register)
)
pair_candidates = {}
for gate in pc_logic:
    groups = bus_support(fan_in_nets(gate))
    data_bits = groups.get(data_stem, set())
    if not data_bits:
        continue
    for stem, other_bits in groups.items():
        if stem == data_stem:
            continue
        entries = pair_candidates.setdefault(stem, set())
        entries.update(
            (other_bit, data_bit, gate.name)
            for other_bit in other_bits
            for data_bit in data_bits
        )
if not pair_candidates:
    raise RuntimeError("não encontrei barramento pareado com os dados nos muxes")
pc_stem, pairs = max(
    pair_candidates.items(),
    key=lambda item: len({target for target, _, _ in item[1]}),
)

pair_by_target = {}
for pc_bit, data_bit, gate_name in sorted(pairs):
    pair_by_target.setdefault(pc_bit, set()).add((data_bit, gate_name))
ambiguous = {
    bit: entries for bit, entries in pair_by_target.items() if len(entries) != 1
}
if ambiguous:
    raise RuntimeError(f"muxes PC/data ambíguos: {ambiguous}")
direct_mapping = {
    bit: next(iter(entries))[0] for bit, entries in pair_by_target.items()
}

support_by_pc = {
    bit: indexed_support(cone_nets(design, gate)[1], data_stem)
    for bit, gate in enumerate(pc_register)
}
targets_by_source = {}
for target, source in direct_mapping.items():
    targets_by_source.setdefault(source, []).append(target)
source_runs = []
for source, targets in targets_by_source.items():
    run = []
    for target in sorted(targets):
        if run and target != run[-1] + 1:
            source_runs.append((len(run), run[0], source))
            run = []
        run.append(target)
    if run:
        source_runs.append((len(run), run[0], source))
run_length, upper_start, upper_source = max(source_runs)
if run_length < 2 or not all(
    upper_source in support_by_pc[bit]
    for bit in range(upper_start, len(pc_register))
):
    raise RuntimeError("não inferi a extensão dos bits altos de PC")
pc_mapping = {
    target: source
    for target, source in direct_mapping.items()
    if target < upper_start
}

print(f"\nMapeamento recuperado dos muxes de {fsm['banks']['pc']['name']}:")
for target, source in sorted(pc_mapping.items()):
    print(f"  pc[{target}] <- word[{source}]")
print(
    f"  pc[{len(pc_register) - 1}:{upper_start}] "
    f"depende de word[{upper_source}]"
)
print(
    f"PC inferido: {len(pc_register)} bits; "
    f"clock enable={input_net(pc_register[0], 'CE').name}"
)

state_set = set(state_register)
new_sequential_set = set(new_sequential)
branch_candidates = []
for gate in gates(design):
    direct_sources = {
        source for net in fan_in_nets(gate) for source in source_gates(net)
    }
    if not state_set <= direct_sources:
        continue
    destinations = [
        destination
        for net in fan_out_nets(gate)
        for destination in destination_gates(net)
    ]
    integration_fanout = sum(
        destination not in new_sequential_set for destination in destinations
    )
    if integration_fanout:
        branch_candidates.append((integration_fanout, gate))
if not branch_candidates:
    raise RuntimeError("não encontrei lógica de branch controlada pela FSM")
max_fanout = max(fanout for fanout, _ in branch_candidates)
best = [gate for fanout, gate in branch_candidates if fanout == max_fanout]
if len(best) != 1:
    raise RuntimeError(f"branch ambíguo: {[gate.name for gate in best]}")
branch_gate = best[0]

(
    enable_pin,
    condition_pin,
    state_pins,
    branch_behavior,
    raw_expression,
), branch_connections = classify_branch_function(
    branch_gate, state_register, fsm["reachable_states"]
)
pass_states = [
    state for state, behavior in branch_behavior.items() if behavior == "pass"
]
invert_states = [
    state for state, behavior in branch_behavior.items() if behavior == "invert"
]
state_width = len(state_register)
state_symbols = sp.symbols(f"state_bit_0:{state_width}")
minterms = [
    [(state >> bit) & 1 for bit in range(state_width)]
    for state in invert_states
]
dont_cares = [
    [(state >> bit) & 1 for bit in range(state_width)]
    for state in range(1 << state_width)
    if state not in fsm["reachable_states"]
]
invert_when = sp.SOPform(state_symbols, minterms, dont_cares)
invert_condition = (
    f"state == {invert_states[0]}"
    if len(invert_states) == 1
    else f"state in {invert_states}"
)
semantic_equation = (
    "branch_out = branch_enable AND "
    f"(branch_taken XOR ({invert_condition}))"
)

print(
    "\ninversor condicional do branch, localizado por estado + "
    f"fanout de integração: {branch_gate.name} "
    f"({branch_gate.type.name}, fanout={max_fanout})"
)
print("lógica semântica sobre os estados alcançáveis:")
print(f"  preserva branch_taken nos estados {pass_states}")
print(f"  inverte branch_taken nos estados {invert_states}")
print(f"  predicado mínimo de inversão: {sp.sstr(invert_when)}")
print(f"  {semantic_equation}")

data_indices = bus_support(nets(design))[data_stem]
branch_logic = {
    "gate": branch_gate.name,
    "raw_function": str(raw_expression),
    "enable": {
        "pin": enable_pin,
        "net": branch_connections[enable_pin].name,
    },
    "condition": {
        "pin": condition_pin,
        "net": branch_connections[condition_pin].name,
    },
    "state_pins": {
        str(bit): pin for bit, pin in sorted(state_pins.items())
    },
    "pass_states": pass_states,
    "invert_states": invert_states,
    "invert_predicate": sp.sstr(invert_when),
    "equation": semantic_equation,
}
control = {
    "count_mapping": {str(key): value for key, value in count_mapping.items()},
    "data_bus": data_stem,
    "pc_bus": pc_stem,
    "pc_mapping": {str(key): value for key, value in pc_mapping.items()},
    "pc_width": len(pc_register),
    "upper_start": upper_start,
    "upper_source": upper_source,
    "data_width": max(data_indices) + 1,
    "branch_logic": branch_logic,
}
write_result("control_mapping.json", control)

summary = [
    "Lógica de branch recuperada automaticamente:",
    f"  enable: {enable_pin} <- {branch_connections[enable_pin].name}",
    f"  condição original: {condition_pin} <- {branch_connections[condition_pin].name}",
    *[
        f"  state_bit_{bit}: {pin}"
        for bit, pin in sorted(state_pins.items())
    ],
    f"  estados que preservam a condição: {pass_states}",
    f"  estados que invertem a condição: {invert_states}",
    f"  predicado mínimo de inversão: {sp.sstr(invert_when)}",
    f"  {semantic_equation}",
    "",
    "Consequência para o payload:",
    f"  codificar contador e PC no barramento {data_stem};",
    f"  levar a FSM ao estado de inversão {invert_states};",
    "  nesse estado, o resultado do comparador de senha é invertido.",
]
(RESULTS / "control_flow.txt").write_text("\n".join(summary) + "\n")
print("Artefatos: results/control_mapping.json e results/control_flow.txt")
