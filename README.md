# Hardware Trojan no Rocket — aula com HAL

Workspace reproduzível para analisar o desafio **Hardware Trojan** do Pwn2Win
CTF usando o HAL atual. A apresentação é o material principal da aula:

```text
slides/hardware-trojan.tex
slides/hardware-trojan.pdf
```

O deck contém teoria, comparação detalhada com o write-up de 2020, explicação
dos algoritmos implementados, trechos comentados dos scripts, animações TikZ e
slides de demonstração.

Write-up e artefatos originais:
[Pwn2Win CTF 2020 — Hardware Trojan](https://github.com/pwn2winctf/challenges-2020/tree/master/rev-pwn-hw-Hardware-Trojan).

## Construir os slides

```console
$ make -C slides
```

O tema em `slides/theme.tex` replica o estilo visual clean das aulas em
`~/ensino/cybersec/2026-2/slides`.

## Workspace

```text
.
├── challenge/             # entradas originais, versionadas neste repositório
│   ├── with_trojan.v
│   ├── without_trojan.v
│   ├── dropbear
│   └── photo.jpg
├── prepare.sh
├── run.sh
├── scripts/
│   ├── preprocess.py
│   ├── netlist.py          # fachada pythonica para os bindings do HAL
│   ├── 01_inventory.py
│   ├── 02_trigger.py
│   ├── 03_fsm.py
│   ├── 04_control_flow.py
│   └── 05_payload.py
├── sim/xilinx_subset.v
├── slides/
│   ├── assets/
│   ├── hardware-trojan.tex
│   ├── theme.tex
│   └── Makefile
├── build/       # gerado
└── results/     # gerado
```

As duas netlists, o ELF do Dropbear e a fotografia da montagem estão em
`challenge/`. O pipeline não depende de outro clone de
`pwn2winctf/challenges-2020`. Para experimentar outro conjunto compatível,
`prepare.sh` ainda aceita `CHALLENGE_DIR=/outro/caminho`.

## Preparação

```console
$ ./prepare.sh
```

O pré-processamento:

- preserva parâmetros `INIT` como atributos consumíveis pelo HAL;
- normaliza o alias `IBUFG` da netlist limpa para `IBUF`;
- usa uma build local do ABC vendorizado quando a versão do sistema é
  incompatível.

Nenhum arquivo original em `challenge/` é alterado.

## Executar

Pipeline completo:

```console
$ ./run.sh
```

Para abrir a GUI do HAL:

```console
$ LD_LIBRARY_PATH="$PWD/build/abc:/usr/lib/hal_plugins" \
    hal --gui --import-netlist build/netlists/with_trojan_hal.v \
    --gate-library /usr/share/hal/gate_libraries/XILINX_UNISIM.hgl
```

Etapas isoladas, como aparecem nos slides de demonstração:

```console
$ ./run.sh scripts/01_inventory.py
$ ./run.sh scripts/02_trigger.py
$ ./run.sh scripts/03_fsm.py
$ ./run.sh scripts/04_control_flow.py
$ ./run.sh scripts/05_payload.py
```

As etapas são ordenadas. Cada uma consome o JSON produzido pela anterior:

```text
inventory.json → trigger_analysis.json → fsm_analysis.json
               → control_mapping.json → payload_analysis.json
```

Assim, somente `01_inventory.py` compara as duas netlists; as etapas seguintes
resolvem no HAL os IDs já persistidos em `results/`.

## Entradas explícitas

Os scripts não contêm o `INIT` comparador, tamanhos dos bancos, número de
estados, labels de arestas, endereços, offset, trigger ou comando esperados.

As políticas externas são:

- `TRIGGER_PREFIX`, padrão `CTF-BR{`, para validar o estado estável simulado;
- `MAX_SIM_CYCLES`, padrão 20 milhões, como limite de recurso;
- padrões de instruções das duas operações de software procuradas no ELF;
- `0x40` (`@`) como preenchimento imprimível dos bits livres do comando.

Seleções ambíguas, cortes que alteram a FSM e conflitos de codificação causam
falha explícita.

## Artefatos principais

Depois de `./run.sh`:

```text
results/inventory.json
results/trigger_analysis.json
results/sequential_slice.v
results/sequential_slice_tb.sv
results/trigger.txt
results/fsm_analysis.json
results/fsm.txt
results/fsm.dot
results/fsm_class.dot
results/fsm_class.svg
results/control_mapping.json
results/control_flow.txt
results/payload_analysis.json
results/payload.bin
```

Resultados de referência:

| Resultado | Valor |
|---|---|
| Banco sequencial | 128 bits |
| Simulação | 14.233.879 ciclos |
| Trigger | `CTF-BR{G1.d%fXN}` |
| FSM | 5 estados, 16 transições |
| Contador | 5 bits; payload usa 2 |
| Offset | `0xb414` / 46100 |
| Comando | `BJPV@@@@` |
| Payload | `CTF-BR{G1.d%fXN}BJPV@@@@` |

As explicações, limitações e comparações com VeriTrust, HAL, recuperação de FSM
e DANA ficam no deck, junto às referências completas.
