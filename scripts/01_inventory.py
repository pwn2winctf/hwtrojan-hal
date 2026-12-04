"""Locate the suspicious region and persist the structural inventory."""

from collections import Counter

from scripts.netlist import (
    added_gates,
    bank_record,
    destination_gates,
    fan_in_nets,
    fan_out_nets,
    gates,
    indexed_banks,
    is_combinational,
    is_sequential,
    load_design,
    modules,
    nets,
    source_gates,
    write_result,
)


def boundary(delta):
    delta = set(delta)
    inputs = Counter()
    outputs = Counter()
    for gate in delta:
        for net in fan_in_nets(gate):
            sources = set(source_gates(net))
            if not sources or not sources <= delta:
                inputs[net] += 1
        for net in fan_out_nets(gate):
            if any(gate not in delta for gate in destination_gates(net)):
                outputs[net] += 1
    return inputs, outputs


def connected_delta(delta, seeds, max_depth=4):
    """Keep synthesis drift from propagating the candidate region globally."""
    delta = set(delta)
    component = set(seeds)
    pending = [(gate, 0) for gate in seeds]
    while pending:
        gate, depth = pending.pop()
        if depth == max_depth:
            continue
        neighbors = (
            source
            for net in fan_in_nets(gate)
            for source in source_gates(net)
        )
        destinations = (
            destination
            for net in fan_out_nets(gate)
            for destination in destination_gates(net)
        )
        for neighbor in (*neighbors, *destinations):
            if neighbor in delta and neighbor not in component:
                component.add(neighbor)
                pending.append((neighbor, depth + 1))
    return component


def boundary_records(counter):
    return [
        {"net_id": net.id, "name": net.name, "degree": degree}
        for net, degree in counter.most_common()
    ]


clean = load_design("clean", restore_luts=False)
trojan = load_design("trojan", restore_luts=False)
delta = added_gates(clean, trojan)
state_delta = [gate for gate in delta if is_sequential(gate)]
combinational_delta = [gate for gate in delta if is_combinational(gate)]
banks = indexed_banks(state_delta)
candidate_state = [
    gate for _, bank in banks if len(bank) >= 3 for gate in bank
]
candidate_delta = connected_delta(delta, candidate_state)
boundary_inputs, boundary_outputs = boundary(candidate_delta)

inventory = {
    "clean": {
        "gates": len(gates(clean)),
        "nets": len(nets(clean)),
        "modules": len(modules(clean)),
    },
    "trojan": {
        "gates": len(gates(trojan)),
        "nets": len(nets(trojan)),
        "modules": len(modules(trojan)),
    },
    "delta": {
        "gate_ids": [gate.id for gate in delta],
        "sequential_gate_ids": [gate.id for gate in state_delta],
        "combinational_gate_ids": [gate.id for gate in combinational_delta],
        "candidate_gate_ids": [gate.id for gate in candidate_delta],
    },
    "banks": [bank_record(name, bank) for name, bank in banks],
    "boundary": {
        "inputs": boundary_records(boundary_inputs),
        "outputs": boundary_records(boundary_outputs),
    },
}
write_result("inventory.json", inventory)

print(
    f"clean: gates={inventory['clean']['gates']} "
    f"nets={inventory['clean']['nets']} modules={inventory['clean']['modules']}"
)
print(
    f"trojan: gates={inventory['trojan']['gates']} "
    f"nets={inventory['trojan']['nets']} "
    f"modules={inventory['trojan']['modules']}"
)
print(
    "delta por correspondência (módulo, instância, tipo): "
    f"sequenciais_não_correspondidos={len(state_delta)} "
    f"combinacionais_não_correspondidos={len(combinational_delta)} "
    f"vizinhança_candidata_raio4={len(candidate_delta)}"
)
print("\nBancos sequenciais novos, sem filtro por palavras:")
for name, bank in banks[:12]:
    print(f"  {len(bank):3d} bits  {name}  ({bank[0].type.name})")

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
print("Artefato: results/inventory.json")
