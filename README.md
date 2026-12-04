# Hardware Trojan no Rocket: análise inteiramente no HAL

Material de aula para refazer, com o HAL atual, a análise do desafio **Hardware Trojan** do Pwn2Win CTF. O caminho antigo baseado em `grep`, leitura manual de Verilog e recorrência reescrita em Python foi substituído por comparação estrutural, funções booleanas, extração de subgrafo, simulação gate-level e pelo engine `solve_fsm` do HAL.

## Objetivos

Ao fim da aula, a turma deverá conseguir:

1. importar e navegar uma netlist Xilinx de um SoC Rocket;
2. localizar a lógica adicionada sem procurar nomes “suspeitos”;
3. interpretar LUTs e cadeias `CARRY4` pelo HAL;
4. extrair e simular automaticamente um banco sequencial de 128 bits, sem presumir que seja LFSR;
5. recuperar automaticamente a FSM de cinco estados com `solve_fsm`;
6. recuperar o contador de `jalr`, o mapeamento de `trig_pc` e o payload final.

## Workspace

```text
.
├── prepare.sh                 # compatibilidade e pré-processamento reproduzível
├── run.sh                     # executa uma etapa ou a análise completa
├── scripts/
│   ├── preprocess.py          # preserva INIT antes da importação
│   ├── hal_common.py          # carregamento e consultas HAL compartilhadas
│   ├── 01_inventory.py        # diferencial estrutural limpa × infectada
│   ├── 02_trigger.py          # LUTs, extração e simulação gate-level
│   ├── 03_fsm.py              # engine solve_fsm
│   ├── 04_control_flow.py     # contador, trig_pc e inversão do branch
│   └── 05_payload.py          # palavra de comando e senha final
├── sim/xilinx_subset.v        # modelos dos primitivos usados pelo subgrafo
├── build/                     # gerado; ABC, netlists e binário Verilator
└── results/                   # gerado; Verilog extraído, FSM e testbench
```

Os netlists não são duplicados no repositório. Por padrão, os scripts usam:

```text
~/git/challenges-2020/rev-pwn-hw-Hardware-Trojan
```

Pode-se alterar isso com `CHALLENGE_DIR=/outro/caminho`.

## Preparação reproduzível

Versão observada nesta aula:

```console
$ pacman -Q hal-emsec-git
hal-emsec-git 4.5.0.r313.g29bd89c-1
```

Execute uma vez:

```console
$ ./prepare.sh
```

O script resolve três problemas da combinação de artefatos e pacotes atual sem alterar `/usr`:

- o importador Verilog descarta parâmetros de instância `INIT`; `scripts/preprocess.py` os preserva como atributos;
- a netlist limpa usa o alias ausente `IBUFG`; o pré-processador o normaliza para o primitivo equivalente `IBUF`;
- `abc 0.0.0.20260511-1` causa `SIGSEGV` em `BooleanFunction::simplify()`; se necessário, o script compila a revisão de ABC vendorizada em `~/git/emsec-hal/deps/abc` e a seleciona apenas via `LD_LIBRARY_PATH`.

A netlist infectada original carrega sem as três correções históricas de `hal_verilog.diff`; a limpa precisa somente da normalização `IBUFG`. As duas versões pré-processadas ficam em `build/netlists`. A simulação do subgrafo exige `verilator`, já instalado nesta máquina.

Para executar tudo:

```console
$ ./run.sh
```

Para executar somente uma etapa:

```console
$ ./run.sh scripts/03_fsm.py
```

### Entradas explícitas e resultados de referência

Os scripts não contêm o `INIT` comparador, tamanhos dos bancos, número de
estados, labels de arestas, endereços, offset, trigger ou comando esperados.
Esses valores aparecem neste README somente como resultados para a aula.

As únicas políticas externas são explícitas:

- `TRIGGER_PREFIX` (padrão `CTF-BR{`) encerra a simulação quando o formato
  público da flag aparece;
- `MAX_SIM_CYCLES` (padrão 20 milhões) é apenas um limite de recurso;
- `05_payload.py` recebe o ELF e padrões de instruções correspondentes às duas
  operações de software que queremos conectar;
- bits livres da palavra de comando começam em `0x40` (`@`), uma escolha
  imprimível, e os bits recuperados da netlist são aplicados por cima.

Cada seleção estrutural é recalculada no script que a usa. Falhas de unicidade
ou de equivalência abortam a etapa em vez de usar um valor de fallback.


Para abrir a análise gráfica:

```console
$ LD_LIBRARY_PATH="$PWD/build/abc:/usr/lib/hal_plugins" \
    hal --gui --import-netlist build/netlists/with_trojan_hal.v \
    --gate-library /usr/share/hal/gate_libraries/XILINX_UNISIM.hgl
```

Na GUI, filtre pelo módulo `tile/core` e pelos nomes `trig_state`, `trig_mem_data`, `trig_jalr_count` e `trig_pc`. É uma exploração visual posterior: os scripts chegam a essas entidades sem filtros por esses nomes.

# Passo a passo

## 1. Localização sem guessing de strings

```console
$ ./run.sh scripts/01_inventory.py
```

O script **não** busca `trig`, `trojan`, `lfsr` ou qualquer outro fragmento de identificador. Ele usa a versão limpa como modelo golden e corresponde gates pela tupla `(módulo, instância, tipo)`. Depois:

1. calcula os gates presentes somente na versão questionada;
2. aplica a redução do Lema 2 do [VeriTrust](https://www.cse.cuhk.edu.hk/~qxu/zhang-dac13.pdf): concentra a investigação nos elementos de estado e nas saídas;
3. agrupa automaticamente flip-flops novos cujos índices formam bancos contíguos;
4. mede as nets que cruzam a fronteira entre o delta e o projeto original;
5. escolhe o maior banco sequencial novo como primeiro objeto de análise.

Isto é uma adaptação simplificada, não uma reimplementação completa do VeriTrust. O paper usa vetores de verificação, registra produtos/somas não ativados e trata esses casos como *don’t-cares* para procurar entradas redundantes. Aqui não há a suíte de verificação de 2020, mas há uma netlist golden; o diferencial estrutural fornece um oráculo mais forte e reproduzível para este conjunto. O comparador funcional `z3_utils.compare_netlists` do HAL não serve diretamente porque exige conjuntos idênticos de gates sequenciais — exatamente a hipótese violada pelo trojan.

O resultado revela bancos sequenciais novos de 128, 64, 5 e 3 bits e as entradas/saídas de fronteira. Só depois de a estrutura apontar o delta exibimos seus nomes na GUI. O banco de 128 bits é, portanto, encontrado sem interpretar texto de identificadores.

**Resultado:** um ponto de partida mecânico, auditável e independente de palavras escolhidas pelo atacante.

## 2. LUTs e comparadores de 64 bits

```console
$ ./run.sh scripts/02_trigger.py
```

O script também não recebe um `INIT` conhecido. Ele primeiro escolhe o banco
cujo cone `D` concentra mais `CARRY4`, monta todas as cadeias e procura o valor
de `INIT` compartilhado pelas LUTs que as alimentam. O valor descoberto é
`64'h9009000000009009`; as linhas verdadeiras são:

```text
000000  000011  001100  001111
110000  110011  111100  111111
```

O script enumera todos os pareamentos possíveis das entradas e prova, nas 64
linhas da tabela verdade, a expressão:

```text
(I0 == I1) & (I2 == I3) & (I4 == I5)
```

Cada LUT compara três pares de bits. Seguindo `Net`, `Endpoint`, pinos `CI` e
gates `CARRY4`, o script descobre três cadeias de seis elementos:

```text
6 CARRY4, 12 LUTs comparadoras, saída=_T_1944
6 CARRY4, 21 LUTs comparadoras, saída=trigB
6 CARRY4, 21 LUTs comparadoras, saída=trigA
```

O banco que alimenta duas cadeias disjuntas é escolhido automaticamente como
o banco da sequência; a cadeia restante usa o banco de PC. Nem o valor do
`INIT`, nem seis `CARRY4`, nem os tamanhos 128/64 são parâmetros do algoritmo.

## 3. Extração e simulação agnóstica do banco de 128 bits

Ainda em `02_trigger.py`, o banco inicial vem do resultado estrutural da etapa 1. O script:

1. escolhe o banco que alimenta duas cadeias comparadoras e coleta os 128
   flip-flops resultantes, com seus pinos `D` e `CE`;
2. calcula no HAL o cone combinacional necessário;
3. inclui somente constantes e dependências internas;
4. usa `SubgraphNetlistDecorator.copy_subgraph_netlist`;
5. exporta `results/sequential_slice.v` com `NetlistWriterManager`;
6. gera `results/sequential_slice_tb.sv`;
7. compila a netlist extraída e `sim/xilinx_subset.v` com Verilator;
8. simula os gates até os bits baixos formarem `TRIGGER_PREFIX`.

Não há detecção de taps, polinômio nem implementação de uma recorrência equivalente. O testbench apenas fornece clock/reset e observa os 128 pinos `Q`; quem calcula cada estado são os `FDRE`/`FDSE` e LUTs extraídos da netlist.

Resultado esperado:

```text
STATE=7d4e586625642e31477b52422d465443 CYCLES=14233878
trigger/flag: CTF-BR{G1.d%fXN}
```

O artefato Verilog torna a demonstração independente do controller de simulação da GUI e permite trocar Verilator por outro simulador compatível sem mudar a análise.

## 4. FSM com o engine `solve_fsm`

```console
$ ./run.sh scripts/03_fsm.py
```

Esta é a principal substituição da análise manual antiga:

1. escolhe como estado o banco novo cujo cone `D` contém mais `CARRY4`;
2. resolve a FSM completa com `solve_fsm` e backend SMT;
3. descobre as três cadeias comparadoras e classifica seus bancos de suporte;
4. corta somente as saídas dessas comparações, mantendo a lógica de transição;
5. resolve novamente e exige igualdade exata entre as arestas dos dois grafos;
6. identifica reset, contador e eventos pela forma das transições;
7. usa `SymPy` para minimizar as condições e introduzir as subexpressões
   `pc_valid_and_equal` e `counter_event_and_zero`;
8. grava o grafo bruto e o grafo didático em `results/`.

O backend simbólico evita enumerar as muitas entradas livres do cone. O resultado contém exatamente cinco estados alcançáveis e dezesseis transições:

| Estado | Significado | Sucessores |
|---:|---|---|
| 0 | `sNone` | 0, 1, 4 |
| 1 | `sTrigA` | 0, 1, 2, 4 |
| 2 | `sTrigB` | 0, 2, 3, 4 |
| 3 | `sCountJALR` | 0, 3, 4 |
| 4 | `sFlipBranch` | 0, 4 |

<img src="results/fsm_class.svg" alt="FSM recuperada automaticamente: cinco estados numéricos e dezesseis transições rotuladas">

O DOT bruto do plugin preserva fórmulas booleanas completas, mas o SVG
resultante tem cerca de 73 mil pontos de largura. `03_fsm.py` gera o segundo
DOT sem tabela de labels: cada predicado vem da netlist, é convertido para
uma fórmula de `SymPy`, minimizado e substituído somente por macros cuja
equivalência também foi encontrada estruturalmente. Os nomes `state 0` a
`state 4` permanecem numéricos para separar o resultado automático da
interpretação didática da tabela acima. A aresta `2 -> 0`, omitida na análise
manual antiga, aparece no grafo recuperado.

Interpretação:

- `0 -> 1`: primeira palavra do trigger (`trigA`);
- `1 -> 2`: segunda palavra (`trigB`);
- `2 -> 3`: primeira palavra diferente de `trigB`, usada como comando;
- `2 -> 0`: reset; esta aresta foi omitida na reconstrução manual antiga;
- `3 -> 0`: um `jalr` ocorre quando o contador já chegou a zero;
- `qualquer -> 4`: o PC alcança `trig_pc` enquanto ele é válido;
- `4 -> 0`: a próxima instrução de branch é encontrada.

Use `results/fsm.txt` e `results/fsm.dot` para auditoria das condições completas. Use `results/fsm_class.svg` na aula.

## 5. Registradores de controle e `trig_pc`

```console
$ ./run.sh scripts/04_control_flow.py
```

O script não procura `trig_jalr_count_reg`, `trig_pc_reg` nem um `INIT`
previamente conhecido. Entre os bancos novos, ele escolhe:

- o estado pelo cone com mais `CARRY4`;
- o PC pelo maior suporte no barramento de dados;
- o contador pelo segundo suporte no mesmo barramento.

Depois associa, em cada mux, os índices das nets de PC e dados. O resultado
recuperado é:

```text
trig_pc[ 1: 5] <- word[ 8:12]
trig_pc[ 6:10] <- word[16:20]
trig_pc[11:15] <- word[24:28]
trig_pc[16:20] <- word[32:36]
trig_pc[21:25] <- word[40:44]
trig_pc[26:30] <- word[48:52]
trig_pc[31:35] <- word[56:60]
trig_pc[0]     <- 0
trig_pc[63:36] <- extensão controlada por word[52]
```

O mapeamento completo, inclusive os bits do contador, é gravado em
`results/control_mapping.json`; a etapa seguinte consome esse arquivo em vez
de repetir a fórmula de codificação do write-up.

Logo, a palavra de comando pode permanecer imprimível: cada grupo útil ocupa os cinco bits baixos de um byte entre `0x40` e `0x5f`.

Sequência completa recuperada:

1. escrever `CTF-BR{G1.d%fXN}`;
2. escrever a palavra com contador e offset;
3. decrementar o contador em cada `jalr`;
4. quando ele chega a zero, somar o offset ao PC atual e marcar `trig_pc_valid`;
5. ao alcançar `trig_pc`, entrar em `sFlipBranch`;
6. inverter a condição do próximo branch e voltar ao estado 0.

## 6. Payload para o Dropbear

```console
$ ./run.sh scripts/05_payload.py
```

O HAL não é um disassembler RISC-V, portanto esta etapa combina os resultados
da netlist com `objdump`. Nenhum endereço é constante do script:

- o retorno do helper de cópia é localizado pela sequência única
  `jal; addw; sw 12(a0); ret`, com consistência dos registradores;
- o comparador constant-time é localizado pelo prólogo único
  `mv; add; li; bne; ret`, também com restrições de fluxo de dados;
- o contador é `1` retorno da rotina chamada mais os `ret` encontrados até o
  ponto estável;
- offset e palavra imprimível são gerados de
  `results/control_mapping.json`;
- o trigger vem de `results/trigger.txt`, produzido pela simulação.

Resultados descobertos:

```text
retorno do helper de cópia: 0x143bc
comparador constant-time:   0x1f7d0
offset:                     0xb414 = 46100
contador de jalr:           2
comando:                    b'BJPV@@@@'
senha:                      b'CTF-BR{G1.d%fXN}BJPV@@@@'
```

O comando não é uma fórmula transcrita: o script lê os mapas `target bit ->
source bit`, impõe contador, offset e extensão de sinal, detecta conflitos e
rejeita bytes não imprimíveis. `results/payload.bin` contém o resultado.

O serviço e a placa originais não estão disponíveis para repetir a sessão SSH. O resultado histórico da execução em hardware foi:

```text
CTF-BR{WhY_D0_p30pl3_3v3N_w0RRy_4b0U7_7h31R_P4s5W0rD/jUs7_U5E_7H3_M4s7eR_kEy}
```

# Roteiro da aula — 08:00–12:00

| Horário | Duração | Etapa | Entrega observável |
|---|---:|---|---|
| 08:00–08:10 | 10 min | Chegada, ambiente e margem inicial | `pacman -Q`, arquivos e workspace conferidos |
| 08:10–08:25 | 15 min | História do desafio e modelo de ameaça | pontos de inserção possíveis no Rocket |
| 08:25–08:40 | 15 min | Modelo de objetos e GUI do HAL | módulos, gates, nets, endpoints e gate library |
| 08:40–09:00 | 20 min | `prepare.sh`, importação e compatibilidade | duas netlists pré-processadas carregáveis |
| 09:00–09:30 | 30 min | Metodologia VeriTrust e diferencial golden | bancos novos e fronteiras localizados sem busca textual |
| 09:30–09:50 | 20 min | LUTs e `INIT` | `0x9009…` demonstrado como comparador |
| 09:50–10:10 | 20 min | Cadeias `CARRY4` | duas comparações de 64 bits |
| 10:10–10:25 | 15 min | Extração agnóstica | `sequential_slice.v` produzido pelo HAL |
| 10:25–10:40 | 15 min | **Intervalo** | — |
| 10:40–10:55 | 15 min | Retomada, Verilator e margem | simulação gate-level recupera o trigger |
| 10:55–11:25 | 30 min | `solve_fsm` | cinco estados, dezesseis transições, DOT e texto |
| 11:25–11:42 | 17 min | Contador e `trig_pc` | mapeamento de 35 bits e extensão superior |
| 11:42–11:52 | 10 min | Payload e impacto no Dropbear | `CTF-BR{G1.d%fXN}BJPV@@@@` |
| 11:52–12:00 | 8 min | Perguntas, fechamento e margem final | recapitulação do caminho completo |

## Política de tempo

- **Atraso de até 10 min no início:** absorvido por 08:00–08:10; deixe `prepare.sh` rodando enquanto apresenta o problema.
- **Atraso acumulado de até 15 min:** use 10:40–10:55; deixe a compilação/simulação pronta em `build/sequential_slice_obj` e mostre os artefatos.
- **Saída antecipada às 11:42:** a localização estrutural, o trigger e a FSM já terminaram; entregue `05_payload.py` como demonstração pronta.
- **Saída antecipada às 11:25:** a turma ainda leva o detector, a simulação gate-level e a FSM completos; as duas etapas finais ficam autocontidas.
- **Tempo sobrando:** compare a adaptação golden com o tracer/checker do paper, configure outputs no `solve_fsm` ou explore as fronteiras na GUI.

# Resultados de referência

| Resultado | Valor |
|---|---|
| Gates / nets / módulos infectados | produzido por `01_inventory.py` |
| Banco sequencial simulado | 128 bits / 14.233.878 ciclos |
| Estado inicial observado | `0x5adf01e748ef22e547ce8210c60e48ff` |
| Método | subgrafo HAL + Verilator; nenhuma recorrência reimplementada |
| Trigger | `CTF-BR{G1.d%fXN}` |
| FSM | 5 estados, 16 transições |
| Contador `jalr` | 5 bits; payload usa 2 |
| Offset | `0xb414` / 46100 |
| Comando | `BJPV@@@@` |
| Senha completa | `CTF-BR{G1.d%fXN}BJPV@@@@` |
