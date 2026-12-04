"""Pythonic boundary around HAL's generated bindings and stage artifacts."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path

from hal_py import (
    GateTypeProperty,
    NetlistFactory,
    NetlistWriterManager,
    PinType,
    SubgraphNetlistDecorator,
)

ROOT = Path.cwd()
BUILD = ROOT / "build"
RESULTS = ROOT / "results"

_LITERAL = re.compile(r"(\d+)'([bodh])([0-9a-fA-F_]+)")
_BASE = {"b": 2, "o": 8, "d": 10, "h": 16}
_INDEX = re.compile(r"\[(\d+)\]$")


def gates(design) -> list:
    return design.get_gates()


def nets(design) -> list:
    return design.get_nets()


def modules(design) -> list:
    return design.get_modules()


def fan_in_nets(gate) -> list:
    return gate.get_fan_in_nets()


def fan_out_nets(gate) -> list:
    return gate.get_fan_out_nets()


def input_net(gate, pin):
    return gate.get_fan_in_net(pin)


def output_net(gate, pin):
    return gate.get_fan_out_net(pin)


def source_gates(net) -> Iterator:
    return (endpoint.gate for endpoint in net.get_sources())


def destination_gates(net) -> Iterator:
    return (endpoint.gate for endpoint in net.get_destinations())


def input_connections(gate) -> dict[str, object]:
    return {
        pin.name: net
        for pin in gate.type.pins
        if (net := input_net(gate, pin)) is not None
    }


def boolean_function(gate, output="O"):
    return gate.get_boolean_function(output)


def attribute(gate, name: str) -> str:
    return gate.get_data("attribute", name)[1]


def is_sequential(gate) -> bool:
    return gate.type.has_property(GateTypeProperty.sequential)


def is_combinational(gate) -> bool:
    return gate.type.has_property(GateTypeProperty.combinational)


def is_power_source(design, gate) -> bool:
    return design.is_vcc_gate(gate) or design.is_gnd_gate(gate)


def net_by_id(design, identifier: int):
    return design.get_net_by_id(identifier)


def gate_by_id(design, identifier: int):
    return design.get_gate_by_id(identifier)


def parse_literal(literal: str) -> tuple[int, int]:
    match = _LITERAL.fullmatch(literal)
    if match is None:
        raise ValueError(f"literal Verilog não suportado: {literal!r}")
    width, radix, digits = match.groups()
    return int(digits.replace("_", ""), _BASE[radix]), int(width)


def init_literal(gate) -> tuple[int, int]:
    literal = attribute(gate, "INIT")
    if not literal:
        raise ValueError(f"gate sem INIT preservado: {gate.name}")
    return parse_literal(literal)


def restore_lut_inits(design) -> int:
    """Restore LUT parameters dropped by the packaged Verilog importer."""
    restored = 0
    for gate in gates(design):
        literal = attribute(gate, "INIT")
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


def load_design(name: str, *, restore_luts: bool = True):
    filename = {
        "clean": "without_trojan_hal.v",
        "trojan": "with_trojan_hal.v",
    }[name]
    path = BUILD / "netlists" / filename
    library = "/usr/share/hal/gate_libraries/XILINX_UNISIM.hgl"
    design = NetlistFactory.load_netlist(str(path), library)
    if design is None:
        raise RuntimeError(f"não foi possível abrir {path}; execute ./prepare.sh")
    if restore_luts:
        restore_lut_inits(design)
    return design


def data_net(gate):
    pins = [pin for pin in gate.type.pins if pin.type == PinType.data]
    if len(pins) != 1:
        raise ValueError(f"{gate.name}: {len(pins)} pinos data")
    return input_net(gate, pins[0])


def combinational_cone(design, output_nets: Iterable) -> list:
    pending = list(output_nets)
    seen_nets = set()
    result = set()
    while pending:
        net = pending.pop()
        if net in seen_nets:
            continue
        seen_nets.add(net)
        for gate in source_gates(net):
            if not is_combinational(gate) or is_power_source(design, gate):
                continue
            if gate not in result:
                result.add(gate)
                pending.extend(fan_in_nets(gate))
    return sorted(result, key=lambda gate: gate.id)


def gate_key(gate) -> tuple[str, str, str]:
    return gate.module.name, gate.name, gate.type.name


def added_gates(clean, suspect) -> list:
    """Golden-model delta without interpreting identifier text."""
    clean_keys = {gate_key(gate) for gate in gates(clean)}
    return [gate for gate in gates(suspect) if gate_key(gate) not in clean_keys]


def indexed_banks(candidates: Iterable) -> list[tuple[str, list]]:
    groups = {}
    for gate in candidates:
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
        if indices != list(range(len(indices))):
            continue
        result.append((f"{module}/{stem}", [gate for _, gate in members]))
    return sorted(result, key=lambda item: (-len(item[1]), item[0]))


def bank_record(name: str, members: Iterable) -> dict:
    members = list(members)
    return {
        "name": name,
        "width": len(members),
        "type": members[0].type.name,
        "gate_ids": [gate.id for gate in members],
    }


def resolve_gates(design, identifiers: Iterable[int]) -> list:
    result = [gate_by_id(design, identifier) for identifier in identifiers]
    if any(gate is None for gate in result):
        raise RuntimeError("artefato referencia gates ausentes da netlist preparada")
    return result


def resolve_bank(design, record: dict) -> list:
    members = resolve_gates(design, record["gate_ids"])
    if len(members) != record["width"]:
        raise RuntimeError(f"largura divergente para {record['name']}")
    return members


def resolve_banks(design, records: Iterable[dict]) -> list[tuple[str, list]]:
    return [(record["name"], resolve_bank(design, record)) for record in records]


def read_result(filename: str) -> dict:
    path = RESULTS / filename
    if not path.exists():
        raise RuntimeError(f"artefato ausente: {path}; execute a etapa anterior")
    return json.loads(path.read_text())


def write_result(filename: str, value: dict) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / filename
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    return path


def copy_subgraph(design, selected: Iterable, name: str):
    partial = SubgraphNetlistDecorator(design).copy_subgraph_netlist(
        list(selected), False
    )
    if partial is None:
        raise RuntimeError("HAL não conseguiu copiar o subgrafo")
    partial.set_design_name(name)
    partial.get_top_module().set_name(name)
    for net in list(partial.get_global_input_nets()):
        partial.unmark_global_input_net(net)
    for net in list(partial.get_global_output_nets()):
        partial.unmark_global_output_net(net)
    return partial


def expose_input(design, net, name: str) -> None:
    net.set_name(name)
    design.mark_global_input_net(net)


def expose_output(design, net, name: str) -> None:
    net.set_name(name)
    design.mark_global_output_net(net)


def write_verilog(design, path: Path) -> None:
    if not NetlistWriterManager.write(design, str(path)):
        raise RuntimeError(f"falha exportando {path}")


def solve_fsm_graph(design, state_register: list, transition_logic: Iterable):
    from hal_plugins import solve_fsm

    configuration = solve_fsm.Configuration(design)
    configuration.with_state_register(state_register)
    configuration.with_transition_logic(
        sorted(transition_logic, key=lambda gate: gate.id)
    )
    configuration.with_brute_force(False)
    graph = solve_fsm.solve_fsm(configuration)
    if graph is None:
        raise RuntimeError("solve_fsm falhou")
    return graph
