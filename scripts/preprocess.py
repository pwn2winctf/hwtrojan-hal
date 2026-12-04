#!/usr/bin/env python3
"""Make the challenge netlists reproducibly importable by HAL 4.5.0.

The packaged importer drops instance parameters, so LUT/flip-flop INIT values
are converted into attributes and restored by the analysis scripts. The clean
netlist also uses the unsupported IBUFG alias; IBUF has the same I/O behavior
needed here and is present in XILINX_UNISIM.
"""

import argparse
import re
from pathlib import Path

INIT_PARAMETER = re.compile(
    r"(?m)^(?P<indent>[ \t]*)"
    r"(?P<cell>(?:LUT[1-6](?:_2)?|FD[A-Z0-9_]+))"
    r"\s*#\(\s*\.INIT\((?P<init>[^()\r\n]+)\)\s*\)\s*"
)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    source = args.input.read_text()

    def preserve(match: re.Match[str]) -> str:
        indent = match.group("indent")
        return (
            f"{indent}(* INIT = {match.group('init')} *)\n"
            f"{indent}{match.group('cell')} "
        )

    result, init_count = INIT_PARAMETER.subn(preserve, source)
    if init_count == 0:
        raise SystemExit("nenhum parâmetro INIT encontrado; formato inesperado")
    result, ibufg_count = re.subn(r"\bIBUFG\b", "IBUF", result)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(result)
    print(
        f"{args.input.name}: {init_count} INITs preservados, "
        f"{ibufg_count} IBUFG normalizados em {args.output}"
    )


if __name__ == "__main__":
    main()
