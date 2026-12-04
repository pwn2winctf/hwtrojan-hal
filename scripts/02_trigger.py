"""Infer comparator chains, export their sequential source, and simulate it."""

import os
import re
import shutil
import subprocess
from collections import Counter

from scripts.netlist import (
    RESULTS,
    ROOT,
    attribute,
    bank_record,
    combinational_cone,
    copy_subgraph,
    data_net,
    destination_gates,
    expose_input,
    expose_output,
    fan_in_nets,
    fan_out_nets,
    init_literal,
    input_net,
    is_power_source,
    is_sequential,
    load_design,
    net_by_id,
    output_net,
    read_result,
    resolve_banks,
    source_gates,
    write_result,
    write_verilog,
)

TARGET_TEXT = os.environ.get("TRIGGER_PREFIX", "CTF-BR{")
MAX_CYCLES = int(os.environ.get("MAX_SIM_CYCLES", "20000000"))


def carry_chains(logic):
    carry_gates = {gate for gate in logic if gate.type.name == "CARRY4"}
    children = {gate: [] for gate in carry_gates}
    roots = []
    for gate in carry_gates:
        carry_in = input_net(gate, "CI")
        parent = next(
            (
                source
                for source in source_gates(carry_in)
                if source in carry_gates
            ),
            None,
        ) if carry_in is not None else None
        if parent is None:
            roots.append(gate)
        else:
            children[parent].append(gate)

    result = []
    for root in roots:
        chain = [root]
        while len(children[chain[-1]]) == 1:
            chain.append(children[chain[-1]][0])
        outputs = [
            net
            for net in fan_out_nets(chain[-1])
            if any(
                gate in logic and gate not in carry_gates
                for gate in destination_gates(net)
            )
        ]
        lut_sources = {
            source
            for carry in chain
            for net in fan_in_nets(carry)
            for source in source_gates(net)
            if attribute(source, "INIT")
        }
        if outputs and lut_sources:
            result.append((chain, lut_sources, outputs[0]))
    if not result:
        raise RuntimeError("nenhuma cadeia CARRY4 comparadora encontrada")
    return result


def pairings(items):
    if not items:
        yield []
        return
    first = items[0]
    for index in range(1, len(items)):
        second = items[index]
        for rest in pairings(items[1:index] + items[index + 1 :]):
            yield [(first, second), *rest]

def truth_table_matches_equalities(init_value, table_width, pairs):
    return all(
        bool((init_value >> row) & 1)
        == all(
            ((row >> left) & 1) == ((row >> right) & 1)
            for left, right in pairs
        )
        for row in range(table_width)
    )


def supporting_bank(design, banks, output):
    logic = combinational_cone(design, [output])
    sequential_support = {
        source
        for gate in logic
        for net in fan_in_nets(gate)
        for source in source_gates(net)
        if is_sequential(source)
    }
    matches = []
    for name, bank in banks:
        bits = [bit for bit, gate in enumerate(bank) if gate in sequential_support]
        if bits:
            matches.append((len(bits), name, bank, bits))
    if not matches:
        raise RuntimeError(f"comparador {output.name} não possui banco de suporte")
    return max(matches, key=lambda match: match[0])


inventory = read_result("inventory.json")
design = load_design("trojan")
banks = resolve_banks(design, inventory["banks"])

fsm_name, fsm_state = max(
    banks,
    key=lambda item: sum(
        gate.type.name == "CARRY4"
        for gate in combinational_cone(
            design, [data_net(member) for member in item[1]]
        )
    ),
)
fsm_logic = combinational_cone(
    design, [data_net(gate) for gate in fsm_state]
)
chains = carry_chains(set(fsm_logic))

# First intersect the INIT values present in every chain. If more than one
# survives, prefer the value used by the most LUTs across all chains.
chain_inits = [
    [init_literal(gate)[0] for gate in lut_sources]
    for _, lut_sources, _ in chains
]
common_inits = set(chain_inits[0]).intersection(*map(set, chain_inits[1:]))
if not common_inits:
    raise RuntimeError("cadeias CARRY4 não compartilham uma LUT comparadora")
init_frequency = Counter(value for values in chain_inits for value in values)
comparator_init = max(common_inits, key=init_frequency.__getitem__)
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
equal_pairs = next(
    (
        pairs
        for pairs in pairings(list(range(input_count)))
        if truth_table_matches_equalities(
            comparator_init, table_width, pairs
        )
    ),
    None,
)

chain_records = []
for chain, lut_sources, output in chains:
    _, support_name, _, support_bits = supporting_bank(
        design, banks, output
    )
    chain_records.append(
        {
            "carry_gate_ids": [gate.id for gate in chain],
            "lut_gate_ids": [gate.id for gate in lut_sources],
            "output_net_id": output.id,
            "output_name": output.name,
            "support_bank": support_name,
            "support_bits": support_bits,
        }
    )
sequence_name = Counter(
    record["support_bank"] for record in chain_records
).most_common(1)[0][0]
sequence_bank = dict(banks)[sequence_name]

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
chain_luts = {output.id: luts for _, luts, output in chains}
print("cadeias CARRY4 descobertas:")
for record in sorted(chain_records, key=lambda item: item["carry_gate_ids"][0]):
    comparator_count = sum(
        init_literal(gate)[0] == comparator_init
        for gate in chain_luts[record["output_net_id"]]
    )
    print(
        f"  {len(record['carry_gate_ids'])} CARRY4, "
        f"{comparator_count} LUTs comparadoras, "
        f"saída={record['output_name']}"
    )

# Export the selected bank plus its exact D/CE cones. The recurrence remains
# gate-level: there is no LFSR recognizer or rewritten polynomial.
starts = [data_net(gate) for gate in sequence_bank]
starts.extend(
    enable
    for gate in sequence_bank
    if (enable := input_net(gate, "CE")) is not None
)
logic = combinational_cone(design, starts)
selected = set(sequence_bank) | set(logic)
for gate in list(selected):
    for net in fan_in_nets(gate):
        selected.update(
            source
            for source in source_gates(net)
            if is_power_source(design, source)
        )
boundary_inputs = {
    net
    for gate in selected
    for net in fan_in_nets(gate)
    if not any(source in selected for source in source_gates(net))
}

partial = copy_subgraph(design, selected, "sequential_slice")
clock_original = input_net(sequence_bank[0], "C")
inputs = []
for index, original in enumerate(sorted(boundary_inputs, key=lambda net: net.id)):
    net = net_by_id(partial, original.id)
    expose_input(
        partial,
        net,
        "clk" if original == clock_original else f"input_{index}",
    )
    inputs.append(net)
clock = net_by_id(partial, clock_original.id)

for bit, gate in enumerate(sequence_bank):
    expose_output(
        partial,
        net_by_id(partial, output_net(gate, "Q").id),
        f"state_{bit}",
    )

RESULTS.mkdir(parents=True, exist_ok=True)
netlist_path = RESULTS / "sequential_slice.v"
write_verilog(partial, netlist_path)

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
    input_symbols + [f"state[{bit}]" for bit in range(len(sequence_bank))]
)
testbench = f"""`timescale 1ns/1ps
module tb;
  reg clk = 1'b0;
{chr(10).join(input_declarations)}
  wire [{len(sequence_bank) - 1}:0] state;
  reg  [{len(sequence_bank) - 1}:0] prev_state = 0;
  longint unsigned cycles = 0;
  sequential_slice dut(
    {connections}
  );
  always #1 clk = ~clk;
  initial #2.5 {reset_symbol} = 1'b0;
  always @(negedge clk) begin
    if (!{reset_symbol}) begin
      cycles = cycles + 1;
      if (state == prev_state) begin
        $display("STATE=%h CYCLES=%0d", state, cycles);
        $finish;
      end
      prev_state <= state;
      if (cycles == {MAX_CYCLES}) $fatal(1, "stable state not reached");
    end
  end
endmodule
"""
testbench_path = RESULTS / "sequential_slice_tb.sv"
testbench_path.write_text(testbench)

object_dir = ROOT / "build" / "sequential_slice_obj"
shutil.rmtree(object_dir, ignore_errors=True)
subprocess.run(
    [
        "verilator",
        "--binary",
        "--timing",
        "-Wno-fatal",
        "--top-module",
        "tb",
        "--Mdir",
        str(object_dir),
        "-o",
        "sequential_slice_sim",
        str(netlist_path),
        str(ROOT / "sim" / "xilinx_subset.v"),
        str(testbench_path),
    ],
    check=True,
    text=True,
    capture_output=True,
)
simulation = subprocess.run(
    [str(object_dir / "sequential_slice_sim")],
    check=True,
    text=True,
    capture_output=True,
)
print(simulation.stdout, end="")
match = re.search(r"STATE=([0-9a-fA-F]+) CYCLES=(\d+)", simulation.stdout)
if match is None:
    raise RuntimeError("simulador terminou sem produzir estado/ciclos")
value = int(match.group(1), 16)
flag = value.to_bytes((len(sequence_bank) + 7) // 8, "little").decode("ascii")
cycles = int(match.group(2))
if not flag.startswith(TARGET_TEXT):
    raise RuntimeError("estado encontrado não começa com o prefixo solicitado")
(RESULTS / "trigger.txt").write_text(flag + "\n")

write_result(
    "trigger_analysis.json",
    {
        "fsm_bank": bank_record(fsm_name, fsm_state),
        "sequence_bank": bank_record(sequence_name, sequence_bank),
        "comparator": {
            "init": comparator_init,
            "table_width": table_width,
            "true_rows": true_rows,
            "equal_pairs": equal_pairs,
        },
        "chains": chain_records,
        "slice": {
            "logic_gate_ids": [gate.id for gate in logic],
            "cycles": cycles,
            "state_hex": f"{value:0{len(sequence_bank) // 4}x}",
        },
    },
)
print(f"banco extraído: {sequence_name}")
print(f"subgrafo: {len(sequence_bank)} FFs + {len(logic)} gates combinacionais")
print(f"ciclos simulados: {cycles}")
print(f"trigger/flag: {flag}")
print("Artefato: results/trigger_analysis.json")
