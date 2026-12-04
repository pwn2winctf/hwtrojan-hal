"""VeriTrust-inspired golden differential at state/primary-output endpoints."""

import builtins
from collections import Counter

from hal_py import GateTypeProperty

from scripts.hal_common import added_gates, indexed_banks, load_project


def boundary(delta):
    delta = builtins.set(delta)
    inputs = Counter()
    outputs = Counter()
    for gate in delta:
        for net in gate.get_fan_in_nets():
            sources = {endpoint.gate for endpoint in net.get_sources()}
            if not sources or not sources <= delta:
                inputs[net] += 1
        for net in gate.get_fan_out_nets():
            if any(endpoint.gate not in delta for endpoint in net.get_destinations()):
                outputs[net] += 1
    return inputs, outputs


def connected_delta(delta, seeds, max_depth=4):
    """Bounded structural neighborhood; avoids synthesis drift propagating globally."""
    delta = builtins.set(delta)
    component = builtins.set(seeds)
    work = [(gate, 0) for gate in seeds]
    while work:
        gate, depth = work.pop()
        if depth == max_depth:
            continue
        neighbors = []
        for net in gate.get_fan_in_nets():
            neighbors.extend(endpoint.gate for endpoint in net.get_sources())
        for net in gate.get_fan_out_nets():
            neighbors.extend(endpoint.gate for endpoint in net.get_destinations())
        for neighbor in neighbors:
            if neighbor in delta and neighbor not in component:
                component.add(neighbor)
                work.append((neighbor, depth + 1))
    return component


clean = load_project("clean", restore_luts=False)
trojan = load_project("trojan", restore_luts=False)
delta = added_gates(clean, trojan)
state_delta = [
    gate for gate in delta if gate.type.has_property(GateTypeProperty.sequential)
]
comb_delta = [
    gate for gate in delta if gate.type.has_property(GateTypeProperty.combinational)
]
banks = indexed_banks(state_delta)
candidate_state = [
    gate for _, bank in banks if len(bank) >= 3 for gate in bank
]
candidate_delta = connected_delta(delta, candidate_state)
boundary_inputs, boundary_outputs = boundary(candidate_delta)

print(
    f"clean: gates={len(clean.get_gates())} nets={len(clean.get_nets())} "
    f"modules={len(clean.get_modules())}"
)
print(
    f"trojan: gates={len(trojan.get_gates())} nets={len(trojan.get_nets())} "
    f"modules={len(trojan.get_modules())}"
)
print(
    "delta por correspondência (módulo, instância, tipo): "
    f"sequenciais_não_correspondidos={len(state_delta)} "
    f"combinacionais_não_correspondidos={len(comb_delta)} "
    f"vizinhança_candidata_raio4={len(candidate_delta)}"
)
print("\nBancos sequenciais novos, sem filtro por palavras:")
for name, gates in banks[:12]:
    print(f"  {len(gates):3d} bits  {name}  ({gates[0].type.name})")

print("\nEntradas estruturais mais conectadas ao delta:")
for net, degree in boundary_inputs.most_common(16):
    print(f"  fanout_delta={degree:3d}  {net.name}")

print("\nSaídas do delta que retornam ao projeto original:")
for net, degree in boundary_outputs.most_common(16):
    print(f"  fanout_delta={degree:3d}  {net.name}")

assert banks and boundary_inputs and boundary_outputs
print(
    "\nPonto de partida escolhido mecanicamente: "
    f"maior banco sequencial novo, {banks[0][0]} ({len(banks[0][1])} bits)"
)
