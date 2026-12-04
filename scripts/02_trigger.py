"""Extract and simulate the newly added 128-bit sequential bank."""

import builtins
import os
import re
import shutil
import subprocess
from collections import Counter

from hal_py import GateTypeProperty, NetlistWriterManager, SubgraphNetlistDecorator

from scripts.hal_common import (
    RESULTS,
    ROOT,
    added_gates,
    combinational_cone,
    data_input,
    indexed_banks,
    init_literal,
    load_project,
)

TARGET_TEXT = os.environ.get("TRIGGER_PREFIX", "CTF-BR{")
TARGET_BYTES = TARGET_TEXT.encode("ascii")
TARGET_PREFIX = int.from_bytes(TARGET_BYTES, "little")
MAX_CYCLES = int(os.environ.get("MAX_SIM_CYCLES", "20000000"))
PREFIX_BITS = len(TARGET_BYTES) * 8

clean = load_project("clean", restore_luts=False)
netlist = load_project("trojan")
new_state = [
    gate
    for gate in added_gates(clean, netlist)
    if gate.type.has_property(GateTypeProperty.sequential)
]
banks = indexed_banks(new_state)
_, fsm_state = builtins.max(
    banks,
    key=lambda item: builtins.sum(
        gate.type.name == "CARRY4"
        for gate in combinational_cone(
            netlist, [data_input(member) for member in item[1]]
        )
    ),
)
fsm_logic = combinational_cone(
    netlist, [data_input(gate) for gate in fsm_state]
)

carry_gates = {
    gate for gate in fsm_logic if gate.type.name == "CARRY4"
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

chains = []
for root in roots:
    chain = [root]
    while len(children[chain[-1]]) == 1:
        chain.append(children[chain[-1]][0])
    outputs = [
        net
        for net in chain[-1].get_fan_out_nets()
        if any(
            endpoint.gate in fsm_logic and endpoint.gate not in carry_gates
            for endpoint in net.get_destinations()
        )
    ]
    lut_sources = {
        endpoint.gate
        for carry in chain
        for net in carry.get_fan_in_nets()
        for endpoint in net.get_sources()
        if endpoint.gate.get_data("attribute", "INIT")[1]
    }
    if outputs and lut_sources:
        chains.append((chain, lut_sources, outputs[0]))
if not chains:
    raise RuntimeError("nenhuma cadeia CARRY4 comparadora encontrada")

# Infer the comparator truth table as the INIT value shared by every chain.
init_counts = []
for _, lut_sources, _ in chains:
    init_counts.append(Counter(init_literal(gate)[0] for gate in lut_sources))
common_inits = builtins.set(init_counts[0])
for counts in init_counts[1:]:
    common_inits &= builtins.set(counts)
if not common_inits:
    raise RuntimeError("cadeias CARRY4 não compartilham uma LUT comparadora")
comparator_init = builtins.max(
    common_inits,
    key=lambda value: builtins.sum(counts[value] for counts in init_counts),
)
comparator_luts = [
    gate
    for _, lut_sources, _ in chains
    for gate in lut_sources
    if init_literal(gate)[0] == comparator_init
]
_, table_width = init_literal(comparator_luts[0])
input_count = (table_width - 1).bit_length()
true_rows = [
    row for row in range(table_width) if (comparator_init >> row) & 1
]


def pairings(items):
    if not items:
        yield []
        return
    first = items[0]
    for index in range(1, len(items)):
        second = items[index]
        for rest in pairings(items[1:index] + items[index + 1 :]):
            yield [(first, second), *rest]


equal_pairs = builtins.next(
    (
        pairs
        for pairs in pairings(builtins.list(range(input_count)))
        if all(
            bool((comparator_init >> row) & 1)
            == all(
                ((row >> left) & 1) == ((row >> right) & 1)
                for left, right in pairs
            )
            for row in range(table_width)
        )
    ),
    None,
)
print(
    f"INIT comparador inferido: {table_width}'h"
    f"{comparator_init:0{table_width // 4}X}; "
    f"{len(comparator_luts)} LUTs em {len(chains)} cadeias"
)
print(
    "linhas verdadeiras: "
    + ", ".join(f"{row:0{input_count}b}" for row in true_rows)
)
if equal_pairs is not None:
    print(
        "função inferida: "
        + " & ".join(f"(I{left}==I{right})" for left, right in equal_pairs)
    )

# The register bank feeding two comparator chains is selected for simulation.
chain_banks = []
for _, _, output in chains:
    cone = combinational_cone(netlist, [output])
    support = {
        endpoint.gate
        for gate in cone
        for net in gate.get_fan_in_nets()
        for endpoint in net.get_sources()
        if endpoint.gate.type.has_property(GateTypeProperty.sequential)
    }
    matches = []
    for name, bank in banks:
        bits = [bit for bit, gate in enumerate(bank) if gate in support]
        if bits:
            matches.append((len(bits), name, bank))
    if matches:
        chain_banks.append(builtins.max(matches, key=lambda item: item[0]))
bank_frequency = Counter(name for _, name, _ in chain_banks)
bank_name, _ = bank_frequency.most_common(1)[0]
state = builtins.next(bank for _, name, bank in chain_banks if name == bank_name)

print("cadeias CARRY4 descobertas:")
for chain, lut_sources, output in sorted(chains, key=lambda item: item[0][0].id):
    comparator_count = builtins.sum(
        init_literal(gate)[0] == comparator_init for gate in lut_sources
    )
    print(
        f"  {len(chain)} CARRY4, {comparator_count} LUTs comparadoras, "
        f"saída={output.name}"
    )

# The subgraph is selected only as a sequential bank plus the combinational
# cones of D and CE. No recurrence, polynomial, or LFSR assumption is used.
starts = [data_input(gate) for gate in state]
for gate in state:
    enable = gate.get_fan_in_net("CE")
    if enable is not None:
        starts.append(enable)
logic = combinational_cone(netlist, starts)
selected = builtins.set(state) | builtins.set(logic)
for gate in builtins.list(selected):
    for net in gate.get_fan_in_nets():
        for endpoint in net.get_sources():
            source = endpoint.gate
            if netlist.is_vcc_gate(source) or netlist.is_gnd_gate(source):
                selected.add(source)
boundary_inputs = builtins.set()
for gate in selected:
    for net in gate.get_fan_in_nets():
        if not any(endpoint.gate in selected for endpoint in net.get_sources()):
            boundary_inputs.add(net)

partial = SubgraphNetlistDecorator(netlist).copy_subgraph_netlist(
    builtins.list(selected), False
)
if partial is None:
    raise RuntimeError("HAL não conseguiu copiar o subgrafo sequencial")
partial.set_design_name("sequential_slice")
partial.get_top_module().set_name("sequential_slice")
for net in builtins.list(partial.get_global_input_nets()):
    partial.unmark_global_input_net(net)
for net in builtins.list(partial.get_global_output_nets()):
    partial.unmark_global_output_net(net)

clock_original = state[0].get_fan_in_net("C")
inputs = []
for index, original in enumerate(sorted(boundary_inputs, key=lambda net: net.id)):
    net = partial.get_net_by_id(original.id)
    net.set_name("clk" if original == clock_original else f"input_{index}")
    partial.mark_global_input_net(net)
    inputs.append(net)
clock = partial.get_net_by_id(clock_original.id)

for bit, gate in enumerate(state):
    q_original = gate.get_fan_out_net("Q")
    q = partial.get_net_by_id(q_original.id)
    q.set_name(f"state_{bit}")
    partial.mark_global_output_net(q)

RESULTS.mkdir(parents=True, exist_ok=True)
netlist_path = RESULTS / "sequential_slice.v"
if not NetlistWriterManager.write(partial, str(netlist_path)):
    raise RuntimeError("falha exportando o subgrafo em Verilog")

if len(inputs) != 2:
    raise RuntimeError(f"subgrafo deveria ter clock/reset, tem {len(inputs)} entradas")
input_declarations = []
input_symbols = []
reset_symbol = None
for net in inputs:
    if net == clock:
        input_symbols.append("clk")
    else:
        reset_symbol = net.name
        input_symbols.append(net.name)
        input_declarations.append(f"  reg {net.name} = 1'b1;")
connections = ",\n    ".join(
    input_symbols + [f"state[{bit}]" for bit in range(len(state))]
)
tb = f"""`timescale 1ns/1ps
module tb;
  reg clk = 1'b0;
{chr(10).join(input_declarations)}
  wire [{len(state) - 1}:0] state;
  longint unsigned cycles = 0;
  sequential_slice dut(
    {connections}
  );
  always #1 clk = ~clk;
  initial #2.5 {reset_symbol} = 1'b0;
  always @(negedge clk) begin
    if (!{reset_symbol}) begin
      cycles = cycles + 1;
      if (state[{PREFIX_BITS - 1}:0] == {PREFIX_BITS}'h{TARGET_PREFIX:0{len(TARGET_BYTES) * 2}x}) begin
        $display("STATE=%h CYCLES=%0d", state, cycles);
        $finish;
      end
      if (cycles == {MAX_CYCLES}) $fatal(1, "prefix not reached");
    end
  end
endmodule
"""
tb_path = RESULTS / "sequential_slice_tb.sv"
tb_path.write_text(tb)

obj_dir = ROOT / "build" / "sequential_slice_obj"
shutil.rmtree(obj_dir, ignore_errors=True)
subprocess.run(
    [
        "verilator",
        "--binary",
        "--timing",
        "-Wno-fatal",
        "--top-module",
        "tb",
        "--Mdir",
        str(obj_dir),
        "-o",
        "sequential_slice_sim",
        str(netlist_path),
        str(ROOT / "sim" / "xilinx_subset.v"),
        str(tb_path),
    ],
    check=True,
    text=True,
    capture_output=True,
)
simulation = subprocess.run(
    [str(obj_dir / "sequential_slice_sim")],
    check=True,
    text=True,
    capture_output=True,
)
print(simulation.stdout, end="")
match = re.search(r"STATE=([0-9a-fA-F]+) CYCLES=(\d+)", simulation.stdout)
if match is None:
    raise RuntimeError("simulador terminou sem produzir estado/ciclos")
value = int(match.group(1), 16)
flag = value.to_bytes((len(state) + 7) // 8, "little").decode("ascii")
cycles = int(match.group(2))
if not flag.startswith(TARGET_TEXT):
    raise RuntimeError("estado encontrado não começa com o prefixo solicitado")
(RESULTS / "trigger.txt").write_text(flag + "\n")
print(f"banco extraído: {bank_name}")
print(f"subgrafo: {len(state)} FFs + {len(logic)} gates combinacionais")
print(f"ciclos simulados: {cycles}")
print(f"trigger/flag: {flag}")
