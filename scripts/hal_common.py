"""Helpers shared by the classroom HAL scripts."""

import builtins
import re
from pathlib import Path

from hal_py import GateTypeProperty, NetlistFactory, PinType

ROOT = Path.cwd()
BUILD = ROOT / "build"
RESULTS = ROOT / "results"

_LITERAL = re.compile(r"(\d+)'([bodh])([0-9a-fA-F_]+)")
_BASE = {"b": 2, "o": 8, "d": 10, "h": 16}
_INDEX = re.compile(r"\[(\d+)\]$")


def parse_literal(literal: str) -> tuple[int, int]:
    match = _LITERAL.fullmatch(literal)
    if match is None:
        raise ValueError(f"literal Verilog não suportado: {literal!r}")
    width, radix, digits = match.groups()
    return int(digits.replace("_", ""), _BASE[radix]), int(width)


def init_literal(gate) -> tuple[int, int]:
    _, literal = gate.get_data("attribute", "INIT")
    if not literal:
        raise ValueError(f"gate sem INIT preservado: {gate.name}")
    return parse_literal(literal)


def restore_lut_inits(netlist) -> int:
    """Restore parameters dropped by the packaged Verilog importer."""
    restored = 0
    for gate in netlist.get_gates():
        _, literal = gate.get_data("attribute", "INIT")
        if not literal:
            continue
        full_value, width = parse_literal(literal)
        full_hex = f"{full_value:0{(width + 3) // 4}X}"
        data_type = "bit_value" if width == 1 else "bit_vector"
        gate.set_data("generic", "INIT", data_type, full_hex)
        for component in gate.type.get_components():
            if not hasattr(component, "get_output_pin_configs"):
                continue
            for pin_name, output in component.get_output_pin_configs().items():
                init_slice = component.extract_init_slice(
                    full_hex, output.bit_offset, output.bit_count
                )
                if init_slice is None or not component.set_init_string(
                    gate, pin_name, init_slice
                ):
                    raise RuntimeError(f"falha restaurando INIT de {gate.name}/{pin_name}")
            restored += 1
    return restored


def load_project(name: str, restore_luts: bool = True):
    filename = {
        "clean": "without_trojan_hal.v",
        "trojan": "with_trojan_hal.v",
    }[name]
    path = BUILD / "netlists" / filename
    gate_library = "/usr/share/hal/gate_libraries/XILINX_UNISIM.hgl"
    netlist = NetlistFactory.load_netlist(str(path), gate_library)
    if netlist is None:
        raise RuntimeError(f"não foi possível abrir {path}; execute ./prepare.sh")
    if restore_luts:
        restore_lut_inits(netlist)
    return netlist




def data_input(gate):
    pins = [pin for pin in gate.type.pins if pin.type == PinType.data]
    if len(pins) != 1:
        raise ValueError(f"{gate.name}: {len(pins)} pinos data")
    return gate.get_fan_in_net(pins[0])


def combinational_cone(netlist, output_nets) -> list:
    work = builtins.list(output_nets)
    seen_nets = builtins.set()
    gates = builtins.set()
    while work:
        net = work.pop()
        if net in seen_nets:
            continue
        seen_nets.add(net)
        for endpoint in net.get_sources():
            gate = endpoint.gate
            if not gate.type.has_property(GateTypeProperty.combinational):
                continue
            if netlist.is_vcc_gate(gate) or netlist.is_gnd_gate(gate):
                continue
            if gate not in gates:
                gates.add(gate)
                work.extend(gate.get_fan_in_nets())
    return sorted(gates, key=lambda gate: gate.id)


def gate_key(gate) -> tuple[str, str, str]:
    return gate.module.name, gate.name, gate.type.name


def added_gates(clean, suspect) -> list:
    """Golden-model delta without interpreting identifier text."""
    clean_keys = {gate_key(gate) for gate in clean.get_gates()}
    return [gate for gate in suspect.get_gates() if gate_key(gate) not in clean_keys]


def indexed_banks(gates) -> list[tuple[str, list]]:
    groups = {}
    for gate in gates:
        match = _INDEX.search(gate.name)
        if match is None:
            continue
        stem = gate.name[: match.start()] + "[]"
        groups.setdefault((gate.module.name, stem), []).append(
            (int(match.group(1)), gate)
        )
    result = []
    for (module, stem), members in groups.items():
        members.sort()
        indices = [index for index, _ in members]
        if indices != builtins.list(range(len(indices))):
            continue
        result.append((f"{module}/{stem}", [gate for _, gate in members]))
    return sorted(result, key=lambda item: (-len(item[1]), item[0]))
