import builtins
import json
import re

from hal_py import GateTypeProperty

from scripts.hal_common import (
    RESULTS,
    added_gates,
    combinational_cone,
    data_input,
    indexed_banks,
    load_project,
)

BUS_BIT = re.compile(r"^(.*)\((\d+)\)$")


def cone_nets(netlist, gate):
    cone = combinational_cone(netlist, [data_input(gate)])
    nets = [data_input(gate)]
    for logic_gate in cone:
        nets.extend(logic_gate.get_fan_in_nets())
    return cone, nets


def bus_support(nets):
    result = {}
    for net in nets:
        match = BUS_BIT.fullmatch(net.name)
        if match:
            stem, bit = match.groups()
            result.setdefault(stem, builtins.set()).add(int(bit))
    return result


def indexed_support(nets, stem):
    return bus_support(nets).get(stem, builtins.set())


def bank_bus_support(netlist, bank):
    result = {}
    for gate in bank:
        for stem, bits in bus_support(cone_nets(netlist, gate)[1]).items():
            result.setdefault(stem, builtins.set()).update(bits)
    return result


clean = load_project("clean", restore_luts=False)
netlist = load_project("trojan")
delta = added_gates(clean, netlist)
new_sequential = [
    gate
    for gate in delta
    if gate.type.has_property(GateTypeProperty.sequential)
]
banks = indexed_banks(new_sequential)

# Infer roles from connectivity. The state bank has the carry-heavy transition
# cone. The data bus is the indexed net family shared by two other banks; the
# larger consumer is PC and the smaller consumer is the counter.
_, state_register = builtins.max(
    banks,
    key=lambda item: builtins.sum(
        gate.type.name == "CARRY4"
        for gate in combinational_cone(
            netlist, [data_input(member) for member in item[1]]
        )
    ),
)
bank_supports = {
    name: bank_bus_support(netlist, bank)
    for name, bank in banks
    if bank != state_register
}
stem_users = {}
for name, support in bank_supports.items():
    for stem, bits in support.items():
        if bits:
            stem_users.setdefault(stem, []).append((name, len(bits)))
shared_stems = {
    stem: users for stem, users in stem_users.items() if len(users) >= 2
}
if not shared_stems:
    raise RuntimeError("nenhum barramento indexado alimenta dois bancos")
data_stem = builtins.max(
    shared_stems,
    key=lambda stem: builtins.sum(size for _, size in shared_stems[stem]),
)
data_banks = sorted(
    (
        (len(bank_supports[name].get(data_stem, builtins.set())), name, bank)
        for name, bank in banks
        if bank != state_register
    ),
    reverse=True,
)
if len(data_banks) < 2 or data_banks[1][0] == 0:
    raise RuntimeError("não encontrei os dois bancos carregados pelo barramento")
_, pc_name, pc_register = data_banks[0]
_, count_name, count_register = data_banks[1]

count_mapping = {}
for target, gate in enumerate(count_register):
    support = indexed_support(cone_nets(netlist, gate)[1], data_stem)
    if len(support) != 1:
        raise RuntimeError(f"bit {target} do contador tem suporte {support}")
    count_mapping[target] = builtins.next(iter(support))
print(
    f"contador inferido: {count_name}, {len(count_register)} bits; "
    f"word mapping={count_mapping}"
)
print(f"clock enable: {count_register[0].get_fan_in_net('CE').name}")

pc_logic = builtins.set().union(
    *(builtins.set(cone_nets(netlist, gate)[0]) for gate in pc_register)
)
pair_candidates = {}
for gate in pc_logic:
    groups = bus_support(gate.get_fan_in_nets())
    data_bits = groups.get(data_stem, builtins.set())
    if not data_bits:
        continue
    for stem, other_bits in groups.items():
        if stem == data_stem:
            continue
        entries = pair_candidates.setdefault(stem, builtins.set())
        for other_bit in other_bits:
            for data_bit in data_bits:
                entries.add((other_bit, data_bit, gate.name))
if not pair_candidates:
    raise RuntimeError("não encontrei barramento pareado com os dados nos muxes")
pc_stem, pairs = builtins.max(
    pair_candidates.items(),
    key=lambda item: len({target for target, _, _ in item[1]}),
)

pair_by_target = {}
for pc_bit, data_bit, gate_name in sorted(pairs):
    pair_by_target.setdefault(pc_bit, builtins.set()).add((data_bit, gate_name))
ambiguous = {
    bit: entries for bit, entries in pair_by_target.items() if len(entries) != 1
}
if ambiguous:
    raise RuntimeError(f"muxes PC/data ambíguos: {ambiguous}")
direct_mapping = {
    bit: builtins.next(iter(entries))[0] for bit, entries in pair_by_target.items()
}

support_by_pc = {
    bit: indexed_support(cone_nets(netlist, gate)[1], data_stem)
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
run_length, upper_start, upper_source = builtins.max(source_runs)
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

print(f"\nMapeamento recuperado dos muxes de {pc_name}:")
for target, source in sorted(pc_mapping.items()):
    print(f"  pc[{target}] <- word[{source}]")
print(
    f"  pc[{len(pc_register) - 1}:{upper_start}] "
    f"depende de word[{upper_source}]"
)
print(
    f"PC inferido: {len(pc_register)} bits; "
    f"clock enable={pc_register[0].get_fan_in_net('CE').name}"
)

state_set = builtins.set(state_register)
new_sequential_set = builtins.set(new_sequential)
branch_candidates = []
for gate in netlist.get_gates():
    direct_sources = {
        endpoint.gate
        for net in gate.get_fan_in_nets()
        for endpoint in net.get_sources()
    }
    if state_set <= direct_sources:
        destinations = [
            endpoint.gate
            for net in gate.get_fan_out_nets()
            for endpoint in net.get_destinations()
        ]
        integration_fanout = builtins.sum(
            destination not in new_sequential_set
            for destination in destinations
        )
        if integration_fanout:
            branch_candidates.append((integration_fanout, gate))
if not branch_candidates:
    raise RuntimeError("não encontrei lógica de branch controlada pela FSM")
max_fanout = builtins.max(fanout for fanout, _ in branch_candidates)
best = [gate for fanout, gate in branch_candidates if fanout == max_fanout]
if len(best) != 1:
    raise RuntimeError(f"branch ambíguo: {[gate.name for gate in best]}")
branch_gate = best[0]
print(
    "inversor condicional do branch, localizado por estado + fanout de integração: "
    f"{branch_gate.name} ({branch_gate.type.name}, fanout={max_fanout})"
)
print(f"função: {branch_gate.get_boolean_function('O')}")

data_indices = bus_support(netlist.get_nets())[data_stem]
control = {
    "count_mapping": {str(key): value for key, value in count_mapping.items()},
    "data_bus": data_stem,
    "pc_bus": pc_stem,
    "pc_mapping": {str(key): value for key, value in pc_mapping.items()},
    "pc_width": len(pc_register),
    "upper_start": upper_start,
    "upper_source": upper_source,
    "data_width": builtins.max(data_indices) + 1,
    "branch_gate": branch_gate.name,
}
(RESULTS / "control_mapping.json").write_text(
    json.dumps(control, indent=2, sort_keys=True) + "\n"
)
