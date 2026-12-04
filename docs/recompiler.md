# The 68K recompiler (`tools/recompiler/`)

`generate.py` turns a Genesis ROM into C for genrecomp: one C function per
discovered entry point, every instruction a statement on `g_m68k` and the bus.
`analyze.py` does the discovery. Both need Python 3.10+ and `capstone`.

```
python tools/recompiler/generate.py rom.gen -o src/recomp -c recomp.json
```

The output is derived from the ROM, so it belongs in the title's gitignored
build tree and never in a repository. What a title commits is its
`recomp.json`: addresses and table descriptions, no code.

It started as Pigskin Footbrawl's generator and was generalised to get
General Chaos in game. Both titles build from it unchanged.

## Title config (`recomp.json`)

```json
{
  "title": "General Chaos",
  "seeds": { "0x0012E8": "sub_0012E8" },
  "offset_tables": [
    { "comment": "sound command handlers, dispatched at $0DFA2A",
      "table": "0x0DFA50", "base": "0x0DF2A4", "size": 4, "count": 108 }
  ]
}
```

| Key | Meaning |
|---|---|
| `title` | Printed in generated headers. |
| `code_ranges` | Where the heuristic scans may look for code (default: all of the ROM). Pigskin's code is all above `$0E0000`; the rest is data, and scanning it invents functions. |
| `seeds` | Entry points nothing else reveals: targets of computed jumps, pointers kept in data. |
| `offset_tables` | Dispatch tables: `count` signed entries of `size` bytes at `table`, each an offset from `base` (0 = absolute). Every target becomes an entry point. |
| `ram_code` | Opt-in, statically declared ROM-to-work-RAM code; see below. |
| `dispatch_tables` | Opt-in (`true`; default `false`): resolve indexed `JSR`/`JMP` through ROM tables. See [Indexed dispatch tables](#indexed-dispatch-tables-opt-in). |
| `dispatch_counts` | `{"HEX site": count}`: bound for a dispatch site the pass reports as deferred. Needs `dispatch_tables`. |

### RAM-resident code (`ram_code`)

For routines a title copies from ROM into work RAM and runs there (Altered Beast's DMA routines at `$FFF200`):

```json
"ram_code": [{
  "source":  ["450E", "456E"],
  "ram":     "FFF200",
  "entries": { "FFF200": "ram_dma_registers", "FFF214": "ram_dma_transfer" }
}]
```

`source` is the immutable ROM span `[lo, hi)`, `ram` the work-RAM address it executes from, `entries` the explicit
entry points (RAM address to C name). The span is translated *at its RAM address*, so PC-relative operands and
branches use the address the CPU executes from. Each entry is emitted as a guard registered at its RAM address: it
compares the live bytes of the entry's region with the ROM source (`bus_verify_ram_code`, no guest bus cycles) and
exits with a `RAM code mismatch` diagnostic before the body runs if they differ. The body is the ordinary translation,
so the raw 32-bit logical PC, call/return and shadow-stack behaviour are unchanged. Generate with the same timing flags
as the rest of the title.

Deliberately narrow: no automatic discovery, interpreter fallback or self-modifying-code support. Decoding starts at
the declared entries and never leaves the span; branches inside it are local, and any other static target must be a
declared entry or an ordinary ROM function. Invalid, misaligned, non-work-RAM or overlapping mappings, seeds inside a
source span, or certain ROM code (vectors, seeds, what they reach) running into one fail generation. Heuristic scans
skip the spans. Without a `ram_code` key the output is byte-for-byte unchanged. Tests: `tools/recompiler/test_ramcode.py`.

## Finding code (`analyze.py`)

1. **Descent** from the reset vector, every interrupt and TRAP vector, and the
   seeds, following branches, calls (including PC-relative `jsr $1826(pc)`)
   and compiled `switch` tables (below).
2. **Heuristic scans**, each followed by more descent: longword address
   tables, address loads (`lea`, `pea`, `move.l #`, absolute or PC-relative),
   and function prologues (`link`, `movem.l ...,-(sp)`). New instruction
   guesses are limited to `code_ranges`.
3. **Overlap resolution.** Two decoded instructions that overlap can't both be
   code. Each instruction gets the rank of the best source that reaches it
   through control flow (0 for vectors and seeds, then one per scan), and the
   worse one is dropped with any function entry on it. Without this, an
   "address" found in a table landed inside a `muls.w #6,d0`, turned the
   multiply into garbage, and a loop count overran a stack buffer (General
   Chaos, `$001870`).

Before the broad scans, the analyzer looks for `MOVE.L #addr,-(A7)` in decoded code. It follows
its decoded non-call paths, requiring an `RTS` and rejecting explicit stack/SR accesses and unknown
exits. An eligible ROM target becomes a function entry; the scan repeats to discover chained pushes.
New targets are limited by `code_ranges`. This is stronger evidence than an ordinary immediate load,
but does not prove the stack slot cannot be overwritten through an alias. Runtime `RTS` still pops
and validates the actual address. Computed pushes and more complex stack manipulation still need
configured entries when discovery cannot resolve them.

The longword table scan starts at bases referenced by already decoded code, such as `lea table,a0`
followed by an indexed load, or a PC-relative indexed `movea.l`. A run of three or more even, untagged
ROM pointers in `code_ranges` is a candidate. The run stops at known code, a declared RAM-code source
span, or an implausible target. Accepted table storage is not itself a heuristic code root. A reference
is evidence for where to look, not proof the table is used for control flow. Unreferenced runs are ignored:
data in both Titan *Overdrive* demos produced such runs with pointers into instruction operands. Use
`offset_tables` for tables whose base is computed or otherwise not visible to this scan. PC-relative word
switches recognized during recursive descent are unchanged.

The prologue scan guesses `LINK A5/A6` only with a zero or negative even displacement, and checks
that the whole four-byte prologue does not overlap known code, table storage or excluded ROM. This
is a discovery heuristic, not an instruction restriction. The PAL *Overdrive* V1.1 ROM has adjacent
`LINK` opcode patterns in sample data at `$14D7C0` and `$14D7C2`; neither is evidence of a stack frame.

To rerun the analyzer regressions on the exact PAL demo ROM revisions, pass `--overdrive ROM` and/or
`--overdrive2 ROM` to `python tools/recompiler/test_analyze.py`. The default tests use synthetic ROMs.

The reset vector, every retained vector, every seed and every `offset_tables` target is an
**authoritative root**. After step 1 each must have a complete decodable instruction, otherwise
generation fails and lists every offending address with its origin: no instruction, cut off by the end
of the ROM, odd, below `$000200` or outside the ROM. Fix the seed or table. A known-unused vector can be
dropped with `omit_vectors`; reset cannot. Targets from the heuristic scans are guesses, not roots: one
that does not decode is dropped without a diagnostic. (A vector whose value is zero or beyond the ROM
does not seed discovery at all, so this check does not apply to it.)

Capstone reports sized mnemonics (`bra.b`, `bsr.w`, `lea.l`, `link.w`).
Compare on `mnemonic.split('.')[0]`; several early bugs were an exact
comparison against `'bra'` or `'lea'` silently never matching.

The local Windows Capstone 5.0.6 DLL carries a narrow [BTST backport](../tools/recompiler/capstone-5.0.6-btst.patch).
The stock wheel decodes `013C AB01 4E71` as a six-byte instruction, swallowing the
`NOP`. Dynamic `BTST Dn,#imm` instead consumes one extension word and uses its low
byte (`$01` here); `NOP` starts at `PC+4`. See the Motorola M68000 Family
Programmer's Reference Manual, pp. 4-62–4-63, and Capstone's upstream
[length fix](https://github.com/capstone-engine/capstone/commit/55d1eef5b25c).
The local patch uses the byte reader only for this addressing form; other
5.0.6 decoding is unchanged by that patch.

The separate [branch patch](../tools/recompiler/capstone-5.0.6-branch-ff.patch)
fixes `$6xFF` (`BRA`, `BSR` and conditional branches). Stock 5.0.6 selects
the 68020 long-displacement handler even in 68000/68010 mode. Its CPU check
then rejects the instruction, emitting `dc.w` rather than decoding the signed
byte displacement −1. For example, at `$1000`, `66FF 0000 0004 4E71` should
start with a two-byte `bne.b $1001` on a 68000/68010, but a six-byte
`bne.l $1006` on a 68020. The patch preserves the long form in 68020 mode.

The [immediate high-byte patch](../tools/recompiler/capstone-5.0.6-imm-high-byte.patch)
covers `ANDI`/`ORI`/`EORI` to CCR and the static `BTST`/`BCHG`/`BCLR`/`BSET #n`
forms. These use only the low byte of their immediate word, but the 5.0.6
instruction table requires bits 15-8 to be zero (`BSET` also lets bit 8 through),
so `023C AB1F` returns no instruction. With the patch it decodes as the four-byte
`andi.b #$1f, ccr`; recorded instruction bytes are unchanged. The relaxation is
limited to those opcodes with a legal effective address, in 68000 mode, with the
immediate word present in the buffer. Word immediates (including the SR forms),
invalid effective addresses and 68010/68020 decoding are unchanged. The evidence is
the 68000 [vector sweep](cpu-validation.md#broad-68000-isa-sweep-check_cpupy---suite-isa),
which is emulator-derived; 68010 behaviour was not checked.
A stock-wheel install includes none of these patches.

#### Capstone setup

The ROM analyser and RAM-code discovery construct their Capstone M68K decoders through
`analyze.new_disassembler()`. It decodes `013C AB01 4E71` and raises `CapstoneCompatibilityError` unless
the result is a four-byte `btst` followed by a `nop` at +4, so `analyze.py`,
`generate.py` and RAM-code discovery refuse to run on a stock 5.0.6 wheel instead of
mis-sizing code. This start-up check probes only the BTST fix. Run
`python -m unittest test_capstone` from `tools/recompiler/` to check an environment;
it checks `$6xFF` in 68000, 68010 and 68020 modes and the immediate high-byte forms,
as well as the BTST patch's scope and the build helper's safety checks.

To build a patched library locally (Windows; MSVC x64, CMake, Ninja and git), use a
git checkout of Capstone tag `5.0.6` (commit `accf4df62f1fba6f92cae692985d27063552601c`)
and run:

```powershell
pwsh -NoProfile -File tools/recompiler/build-capstone-btst.ps1 `
    -Source <capstone-checkout> -OutDir <new-empty-dir> [-Cmake <cmake.exe>]
$env:PYTHONPATH = '<new-empty-dir>'   # before running the recompiler tools
```

Before writing anything the script requires `-Source` to be a clean git repository root
at exactly the pinned commit (a plain source tree cannot be verified and is rejected), and
`-OutDir` to be empty or absent and neither equal to, inside, nor containing `-Source`
(links and junctions are resolved). It builds from `git archive` of the pinned commit, so
the checkout is never modified, applies all three patches, and writes a copy of the Python bindings
with the patched `capstone.dll` under
`<OutDir>/capstone/`. No installed Capstone is touched. The DLL is not bit-for-bit
reproducible across build directories, so check behaviour (`test_capstone`), not the hash.
The helper's `-ExpectedCommit` and `-ValidateOnly` options are test hooks; overriding the
commit bypasses the normal source pin. Standalone validation runners construct their own
decoders and do not use this gate.

### Indexed dispatch tables (opt-in)

With `"dispatch_tables": true`, discovery also resolves indirect `jsr/jmp (An)` and `jsr/jmp T(pc,Dn.w)` in
decoded code whose target comes from ROM tables, up to three levels deep (for example a state table of pointers
to per-object handler tables). For each site the analyzer interprets up to `$80` bytes of decoded code before it,
joining paths at merges. It models `moveq`, `clr.w`/`.l`, `move`, `ext.w`/`.l`, `lea`, `adda.w (An),An` (entry-relative words), `adda.l #`,
`andi`, `add Dn,Dn`, `lsl`/`asl #`, and `cmpi`/`tst` with `bcc`/`bcs`/`bhi`/`bls`/`beq`/`bne`. Calls clobber
everything. `addi`/`subi`/`addq`/`subq.w #k` keep a bounded index only when it provably cannot wrap. A
`cmpi.w #k,d(An)` guard followed by a conditional branch bounds that memory word, and a later `move.w d(An),Dn`
reloads the bound. Any memory write (including `pea` and `link`), any instruction that writes `An` (decided
from its operands, not from the value, so a reload with another unknown value counts) or any call drops the
bound. Interrupt handlers that rewrite the word in between are not modelled. Word operations change only the low
word: `add.w`/`lsl.w` results that may wrap are widened to the whole word, and `move.w`/`.b` of a register or
immediate keeps the rest of the destination. A `cmpi.b` does not bound a word. A `cmpi.l` gives a lower bound
only when the upper word is known to be zero. A word index whose every value is `$8000` or more is negative and
is not used. A branch into the window that is not modelled (for example `jmp abs.l` or a call) makes its target
start from an unknown state. SoR2 `$0049DC`-`$0049FA` bounds an object type to `$8C`-`$94`,
then indexes a five-entry table with `subi.w #$8c`. It recognizes absolute longword tables, entry-relative word tables (`lea T(pc,Dn),An; adda.w (An),An`),
base-relative word tables (`move.w T(pc,Dn),Dm; jsr T(pc,Dm)`, the `JSR` form of a compiled switch) and arrays of
`BRA.W`/`JMP` slots.

Indexes are assumed non-negative. A word access through an even base at an odd index would be an address error,
so such indexes are taken to be even.

Each table starts at the lowest index and is bounded:
- by `andi` masks, by compares, or by a `dispatch_counts` entry;
- by decoded code, a RAM-code source span, or another accepted table of a different shape;
- by a sibling subtable, or by any address the same level points to;
- for the last of three or more equally spaced siblings, by their common size;
- for longword tables, by a value that cannot address the ROM.

Leading slots of a biased base that are already code (SoR2 `$DDF0`) are skipped, and they count against the
index bound.

Every target must decode straight to a terminator or known code without splitting an instruction.

An odd or undecodable entry is not a structural end. Neither is the first non-slot instruction in a
`BRA.W`/`JMP` array, nor the scan cap. Without an index bound or a structural end, the site is
*deferred*: nothing is accepted, and the site is reported for a `dispatch_counts` bound.

Accepted targets are guesses. They get their own overlap rank, between pushed continuations and the broad scans.
Table storage is never decoded or used as a root. Code reached only through these tables is never evidence for the
address-load or table-base scans: on Sonic 1 its data pointers otherwise became false code roots.

The generator prints every indirect site as `resolved`, `deferred`, `ambiguous` (different tables on merging paths,
or a table starting in another table's storage), `unresolved` (no table load found) or `unsupported` (operand
forms such as `(An,Dn)` that are not modelled). Unresolved sites still need `seeds` or `offset_tables`; at runtime an
unregistered target is still a fatal dispatch miss.

Generation fails on an invalid `dispatch_tables`/`dispatch_counts` value, or on a count for an address that is
not a resolved indirect site. It also fails on a count that a structural end contradicts, and if accepted table
storage is later decoded as code. Without the key, discovery and output are unchanged. Tests: the
`test_dispatch_*` functions in `test_analyze.py` and `test_generate.py`.

### Indexed extension words

A 68000 has one index format, the one-word brief extension, and ignores its bits 10-8. Capstone
5.0.6 applies 68020 rules to them even in 68000 mode: it adds a scale, loses `d8`, or takes the
following instructions as displacements. `analyze.decode_instruction()` is the only decode path for
ROM and RAM code:

1. `indexed_layout()` reads the opcode and returns the instruction length and the position of each
   `d8(An,Xn)` / `d8(PC,Xn)` word in a legal 68000 instruction, including after immediates, bit
   numbers and MOVEM masks, and both positions of a `MOVE`.
2. Bits 10-8 of those words are cleared in a private copy for Capstone. Recorded instruction bytes
   are always the original ROM bytes, and the emitters that read them ignore the same bits.
3. A decode whose length or indexed operands differ from the layout, and any scaled or
   memory-indirect operand, is rejected.

Any instruction longer than the available bytes (end of the ROM or of a RAM-code span), indexed or not,
is rejected as well. Capstone would otherwise invent the missing operand bytes and report a length that
fits, so it is given a zero-padded copy and the reported length is compared with the real input.

When the decoder rejects an instruction, ROM discovery stops there. Falling through into it or a static
transfer to it fails generation, as does an authoritative root on it; declared RAM code fails at once.

Limits: the sanitising covers index words only. Without the immediate high-byte patch, a CCR immediate
or static bit instruction with bits 15-8 of its immediate word set does not decode (except `BSET` with
only bit 8 set), so it is rejected too. Capstone also still accepts a few
non-indexed 68020 encodings (`CAS2`, and `BFTST` with a register or non-indexed memory operand); the
translator rejects those.

`TAS` follows the Mega Drive behaviour used by Genesis Plus GX: the data-register
form sets bit 7 of the low byte, while the memory form reads once without writing
back. Both set N/Z from the original byte, clear V/C and preserve X. Memory
addressing still performs normal predecrement or postincrement, including A7's
two-byte step.

### Address keys and control-flow operands

Discovered code, labels, vectors, configured seeds and explicit offset-table
targets use physical 24-bit keys. The ROM object's initial SP/PC words remain
raw 32-bit metadata. Heuristic longword-table and `MOVE.L #imm` scans still
require untagged ROM-range values: arbitrary VDP commands or data must not become
code pointers merely because their low 24 bits happen to point into the ROM.

`decode_control_operand()` reads the original 68000 encoding for branches,
DBcc, JSR and JMP. `decode_control_target()` takes its low 24 bits for discovery. Absolute-short targets sign-extend before physical selection;
PC displacements use opcode PC + 2. An/indexed control operands remain indirect:
Capstone's overlapping operand-union `imm` field is not evidence of a static
target. Analyzer discovery and generated control flow share this decoder.
EA arithmetic remains 32-bit, with unsigned additions/index scaling to avoid
host signed overflow. A register loaded by LEA or a value pushed by PEA is not
bus-masked. This is not new support for later-CPU scaled addressing forms.

Regenerate title sources after these changes. Translated control flow retains
32-bit logical PCs alongside 24-bit dispatch keys. Relative targets keep the
full sum until the logical bias is added; PC-relative operands and return words
also use the bias. See `recomp-runtime.md` for limits.

## Emitting C (`generate.py`)

- **Fall-through regions.** Functions that run into each other form a region.
  Every entry point is emitted with the whole region's code and starts with a
  `goto` to its own label, so every branch inside the region is a `goto`.
  Loops whose head is some other function's entry would otherwise be
  recursive C calls.
- **Calls** are `func_table_jsr(target, return_address)`: the real return
  address is pushed on the 68K stack. **RTS** is `func_table_rts()`, which pops
  it and follows it if the code arranged its own continuation. See
  `recomp-runtime.md`.
- **Jumps out of a region** (BRA, JMP, fall-through) are tail jumps,
  `{ func_table_tail(x); return; }`, so looping jump chains don't grow the C
  stack.
- **Compiled switches** (`move.w T(pc,dN.l),dN; jmp T(pc,dN.w)`, a table of word
  offsets from T right after the JMP) become a C `switch` with a `goto` per
  case. Cases outside the region become tail jumps to registered entries.
- **68000 details that bit:** byte-sized `-(a7)`/`(a7)+` move SP by 2; MOVEM
  with the address register in its own list stores its initial value
  (`-(An)`) and ignores the loaded one (`(An)+`); `.b`/`.w` ALU operations keep
  the register's upper bits; ABCD/SBCD/NBCD have macros in `m68k.h`.
- **Fail closed:** unsupported instructions/addressing forms, unresolved branch
  operands, empty functions and missing instruction records stop generation with
  exit status 1. Diagnostics include the instruction address, mnemonic/operands
  and raw bytes. Data decoded as code (`dc.w`) is rejected too: fix the analysis
  or `code_ranges`, rather than silently omitting it. Late entry promotion uses
  only instruction starts that survived analysis, without decoding more bytes.
  Remaining overlaps, missing fall-through instructions and static transfers
  that cannot reach a local label, a registered ROM entry or a declared RAM
  entry fail generation.
- **Target inventory:** `recomp_control_flow.json` lists static branch/call
  sites and computed `JMP`/`JSR` sites, including those in declared RAM code.
  Targets are physical 24-bit addresses. Unresolved indirect sites remain
  runtime dispatches; switch cases are recognized candidates, not proof that
  the default dispatch path is unreachable.
- **Output safety:** sources are held until translation succeeds, so translation
  failures do not delete or overwrite existing output or leave partial new chunks.
  Build scripts must honour the exit status; previous output can remain after a
  failed generation. Successful generation replaces only generated C files,
  the header and the target inventory.
  This does not make publication transactional against filesystem/I/O errors.

## Getting a new title to run

The loop that got General Chaos from black screen to battles:

1. Generate with an empty config, build, and run headless beside the reference
   runner with the same `--press` script (`recomp-runtime.md`, Tooling).
2. **Dispatch misses** (`genrecomp: fatal dispatch error: no function at $0E053E`)
   terminate the process with exit status 1 and print CPU context/registers plus
   the shadow call stack. They are entry points the analyzer didn't find.
   Even ROM addresses become `seeds`. If many come through one dispatcher, find its table and add an
   `offset_tables` entry instead. Odd or huge addresses are fallout from an
   earlier error; fix that first.
3. **`RTS to $000000`** means a return address was overwritten. Find the
   writer with `GENRECOMP_WATCH=FFFEE1` (any hex address), which logs every
   write to that byte with the shadow call stack. In General Chaos that was
   the `muls` decoded as garbage (step 3 of Finding code).
4. **The game runs but decides differently** (skips a menu, takes another
   path): dump RAM from both runners (`--ram-dump`), find the variable the
   decision reads, and trace back to where it diverges. A game's timers can
   look fast only because loading takes fewer frames in the recomp; compare
   frame counters, not screens.
5. Unit-test a suspect routine in isolation: call it with
   `func_table_jsr(addr, 0)` from `main` on a guarded buffer, before the game
   starts. That separated a correct memset, modulo and qsort from the real
   bug.

## Address errors (vector 3): narrow support matrix

Only these forms are emitted with checked accessors (`m68k_read16/32`, `m68k_write16/32`,
`m68k_read16_program`, `m68k_read16_postinc/predec`) and per-access metadata
(`m68k_insn_meta_phys(stacked PC, opcode)`); everything else still uses raw `bus_*` and
silently accepts odd addresses. `M68KTranslator.checked_access = False` restores raw emission.

| Instruction | EAs | Stacked PC (instruction + n) | Evidence |
|---|---|---|---|
| `ASL/ASR/LSL/LSR/ROL/ROR/ROXL/ROXR.W <ea>` (memory) | `(An)` `(An)+` `d16(An)` `d8(An,Xn)` +2; `-(An)` abs.w +4; abs.l +6 | by EA mode | SST `ASL.w` (279) + `LSL.w` (262); WinUAE identical prologues across all 8 families |
| `DIVS.W`, `DIVU.W`, `MULS.W`, `MULU.W <ea>,Dn` | the same, plus `d16(PC)` `d8(PC,Xn)` +2 (program FC 2/6) | by EA mode | SST `DIVS` (982), `DIVU` (954), `MULU` (999), `MULS` (952); WinUAE identical prologues |
| `ADD/SUB/CMP/AND/OR/EOR` (`.W`/`.L`, reg/mem/imm), `ADDA/SUBA/CMPA`, `ADDQ/SUBQ`, `NEG/NEGX/NOT/CLR/TST`, `CMPM`, `ADDX/SUBX`, `CHK.W`, `MOVE SR` | word/long memory EAs (`.L` `-(An)` +2; `ADDI/SUBI/CMPI/ANDI/ORI/EORI` add +2/.W or +4/.L) | by EA mode & size | SST `ADD.w`/`ADDI.w` (947), `ADD.l`/`ADDI.l` (936), `NEG.w`, `CLR.w`, `TST.w`, `CHK`, `ADDX.w`, `MOVEfromSR`, `MOVEtoSR`; WinUAE |
| `MOVE.W/L`, `MOVEA.W/L` | all memory source and destination EAs | source by EA mode & size; `Dn,(An)` write +4 | SST `MOVE.w` (1,487), `MOVE.l` (1,487), `MOVEA.w` (842), `MOVEA.l` (845); WinUAE `cputester` |
| `MOVEM.W/L` | all store and load EAs (checked before first transfer), including zero-mask loads | `(An)`/`(An)+`/`-(An)` +6; `d16`/`idx`/`abs.w`/PC +8; `abs.l` +10 | SST `MOVEM.w` (1,182), `MOVEM.l` (1,196); zero mask: WinUAE `genmovemel` source |
| `LINK An,#d16`, `UNLK An`, `PEA <ea>` | odd `A7`/`An` long push/pop | `UNLK` +4; `LINK` +6; `PEA` length + 2 (`abs.w`/`abs.l`: length) | SST `UNLINK` (1,115); source review: WinUAE `i_LINK`/`i_PEA`, MAME 68000 microcode |
| `JSR <ea>` (all control EAs), `BSR.B/.W` | odd `A7` long push | `JSR` instruction length (the return address); `BSR` +2 | source review: WinUAE `i_JSR`/`i_BSR`, MAME 68000 microcode |
| `RTS`, `RTR` | odd `A7` pop | +2 | source review: WinUAE `i_RTS`/`i_RTR`, MAME 68000 microcode |

Bus errors are not wired. Odd byte accesses themselves are valid.

**Odd instruction targets:** emitted `BRA/Bcc`, `DBcc`, `BSR`, `JMP`, `JSR`
and guest `RTS/RTR/RTE` raise a program-space read address error before
dispatching to an odd PC. An odd static destination needs no translated entry.
The stacked PC follows the MC68000 cycle-exact paths in WinUAE `e99268e4`:
instruction +2 for `BRA/Bcc`, `JMP` and returns, odd target +2 for `DBcc`, and the
odd target itself for `BSR`. `JSR` stacks instruction +2 for displacement and
indexed EAs based on `An` or `PC`; other forms stack the opcode PC plus the
instruction length. `DBcc` faults before decrement, `BSR` pushes before
faulting, `JSR` faults before pushing, and returns apply the pop and any
restored status before faulting.
The failed fetch is not issued on the bus. See the [WinUAE source audit](cpu-validation.md#odd-target-stacked-pc-audit)
for the two stacked-PC disagreements between SingleStepTests and WinUAE. Exact
stacked-PC behaviour is not established on a physical Mega Drive. Exception/IRQ
adapter returns and odd handler vector entries are not covered by this change.

Odd-stack calls and returns:

- `JSR`/`BSR` fault as a data write with `A7` already `A7 - 4`, which is also the fault address.
  `RTS`/`RTR` fault as a data read at `A7`, with `A7` (and for `RTR` the CCR) unchanged. Nothing is
  pushed or popped.
- In supervisor mode the vector-3 frame would be built on the same odd stack, so these end in the
  "double fault: odd SSP" diagnostic. Only an odd user stack reaches the guest handler.
- Generated code makes the check, before any `--instrument-call-timing` interval opens.
  `func_table_jsr()` and `func_table_rts()` themselves stay raw for hand-written callers.
- A real `JSR` fetches from its target before pushing. Generated code checks the target before the
  stack write, so an odd target takes precedence over an odd `A7`. `BSR` pushes first.
- SingleStepTests has no odd-stack vectors for these four instructions. The rules come from reading
  [WinUAE `gencpu.cpp`](https://github.com/tonioni/WinUAE/blob/1e9ce6adfb9850e2c67aedd15cd09ee88f62e44d/gencpu.cpp)
  and [MAME `m68000-sdf.cpp`](https://github.com/mamedev/mame/blob/b5404bc7e8f87628750dc20b5275da74f6fdb2ff/src/devices/cpu/m68000/m68000-sdf.cpp),
  which agree; neither was executed for these cases. Older WinUAE generator snapshots stack `PC + 0`
  for `RTS`/`RTR`.

A zero-mask `MOVEM` load transfers no registers, but a 68000 still reads a word at the EA, so an odd
EA raises vector 3 with every register (including an `(An)+` base) unchanged. That extra read is not
emitted on an even EA, as for any other `MOVEM` load. A zero-mask store performs no access and does
not fault.

Known MC68000 reference disputes:
- **`MOVE.W/L Dn,(An)` write faults**: both WinUAE (real-Amiga `cputester`) and SingleStepTests (MAME microcoded 68000) stack `PC + 4` and leave CCR untouched on a faulting `MOVE.L Dn,(An)` write (while setting CCR on `MOVE.W Dn,(An)`). Pinned GPGX/Musashi stacks `PC + 2` and updates CCR before `MOVE.L`. `genrecomp` aligns with WinUAE + SST/MAME; Motorola MC68000UM §6.2.5 calls the stacked PC on address errors unpredictable; the 2–10 byte description in §6.3.9.1 is not an odd-target address-error rule.
- **`(An)+` on faulting word reads** (Dispute B): `genrecomp` follows WinUAE. Every `(An)+` address error leaves `An` unchanged; on an aligned address `An` still advances after the access. Motorola's MC68000UM and M68000PRM do not specify the register update of an aborted cycle, so the choice rests on emulator evidence, strongest first:
  1. WinUAE's cycle-exact MC68000, validated on a physical Amiga 500 with Toni Wilen's `cputester`, deliberately leaves `An` unchanged on an address error (`MOVE.W`, `DIVS.W`, `DIVU.W`, `ASL.W`, `ADD.W`, `CLR.W`, `MOVE SR`, `CMPM.W`). It does add 2 to `An` on a bus error; that is a different exception, and bus errors are not modelled here.
  2. SingleStepTests is generated by MAME's microcoded 68000, not captured from silicon. It expects `An + 2` on a faulting 16-bit `(An)+` read, and agrees with WinUAE (`An` unchanged) on 32-bit `(An)+` reads and all `(An)+` writes.

  The fixtures are used unmodified. `tools/validation/check_address_error.py` and the CHK control-flow runner report `known_sst_postinc_disagreements` separately from `passed` and `failed`. A case is counted there only if its EA mode is `(An)+`, `An` (or USP for `(A7)+` in user mode) is unchanged where SST expects `+2`, and every other register, stack bank, frame byte, vector, SR, return and bus check matches. Any other mismatch is a failure and gives a non-zero exit. Remaining limitation: a direct physical capture of the exact instruction on a Mega Drive 68000 has not been made and would give definitive confirmation.
- **`CLR.W/L` and `MOVE SR,<ea>`**: on an odd EA these fault as a read (matching real MC68000 dummy-read-before-write in SST and WinUAE) without adding an extra bus read on aligned accesses.
- **Omitted dummy/trailing reads**: aligned `CLR.B/W/L`, `MOVE SR,<ea>`, `Scc <memory>`, and `MOVEM.W/L` loads omit the 68000's extra read (matching pinned GPGX for `CLR`/`MOVE SR`/`Scc`); read-sensitive I/O targets would miss that extra read side effect.
- **`MOVE.L <ea>,-(An)`**: faults at `An - 2` with `An` unchanged (low word written first, matching SST 108/108 and WinUAE `op_2100`).

`RTE` is emitted as the privilege guard plus one seam, `{ m68k_rte(); return; }`. The generator
does not decide what the `RTE` means; the runtime does, by dispatch activation:

- **Vector-3 owner.** The activation owning a pending vector-3 frame pops it and resumes the same
  dispatch frame at the stacked PC, which must be a registered entry.
- **Exact return anchors.** Every other activation returns to C code only when a pop consumes its
  anchor: one stack slot, compared as a 24-bit address plus supervisor/user bank, never by address
  range. A `func_table_call` activation or a legacy interrupt adapter returns on an `RTE` with A7
  exactly at its entry A7, and a synchronous exception handler on an `RTE` at or above its frame.
  None of these reads the frame there: the host keeps SR and A7, and an adapter restores its own.
- **Subroutines.** In a JSR/BSR activation, an `RTE` whose popped PC is the expected return goes
  back to the caller with the popped SR (`move.w #sr,-(sp) ; rte`). An `RTE` that consumes an older
  activation's anchor unwinds to it, which covers a handler leaving through a BSR'd shared exit.
- **Transfers.** Any other `RTE` (a `func_table_enter` activation has no anchor of its own) is the
  architectural instruction: pop SR and PC, save SSP, apply SR and continue at PC in the same
  activation.
- **Fail closed:** `RTE` outside dispatch; user mode or an odd stack on a path that reads the frame;
  an odd or unregistered continuation; a frame overlapping a host, interrupt or exception anchor; an
  unwind across host/adapter C code or a pending vector-3 frame; and a pending vector-3 frame
  returned by an activation that does not own it, unless that A7 is the entry anchor of a younger
  activation (an interrupt taken after the handler skipped the extra 8 bytes).

The full `RTS`/`RTR`/`RTE` rules and known limits are in
[recomp-runtime.md](recomp-runtime.md#returns-from-activations-without-a-frame). See
`include/genrecomp/address_error.h` for the vector-3 frame layout and lifecycle. Not claimed:
frame-write bus order or SSW details beyond the local evidence.

## Synchronous exceptions: supported set and limits

Supported (emitted through `m68k_sync_exception` or `m68k_sync_privilege` in
`src/address_error.c`, which builds a six-byte frame and dispatches the handler in a fresh frame):

| Source | Vector | Stacked PC | Notes |
|---|---|---|---|
| `TRAP #n` | 32 + n | next instruction | |
| `ILLEGAL` (`$4AFC` only) | 4 | the `ILLEGAL` instruction itself | resuming it inline would loop, so a handler must redirect |
| `DIVU.W` / `DIVS.W` by zero | 5 | next instruction | source read once (checked: an odd EA is vector 3 instead); C cleared (see below) |
| privileged op in user mode (`MOVE <ea>,SR`, `ANDI/ORI/EORI #,SR`, `MOVE USP`, `RTE`) | 8 | the privileged instruction | no operand access or EA update before entry |
| `CHK.W <ea>,Dn` | 6 | next instruction | see "CHK" below |

Contract: on entry the CPU is in supervisor mode with T cleared, the old SR and the stacked PC are
pushed on the supervisor stack, and the handler must end with `RTE` (`m68k_rte()`). If the popped PC
equals `inline_pc` the generated function carries on inline. Vector 8 can also retry inline if RTE
restores the faulting PC, even when that instruction has no registered entry. The privilege check is
reapplied before any operand access. Other PCs are dispatched as tail jumps and must be registered
entries. Logical-PC alias bits (for example `$AB00xxxx`) are carried through the stacked PC and the
redirect.

Fail-closed (stderr diagnostic, exit 1; covered by the `sync_exception_*` CTest cases): no dispatch
activation or an unwind barrier, odd SSP, odd or unregistered handler vector, a handler that returns
without `RTE`, and an odd or unregistered `RTE` continuation. An `RTS` that pops at or above the
exception frame and an `RTE` overlapping it from below are also fatal (`return_ownership_*` CTest
cases). `RTE` inside a JSR/BSR subroutine is not refused as such: it follows the ownership rules
above. Nested exceptions, a handler that JSRs into code that traps, a tail-jumping handler, a
TRAP inside an IRQ handler activation, an address error inside a sync handler, a sync exception
inside a vector-3 handler and a handler that edits the stacked SR were probed with the runtime and
behaved correctly (probes in the Scratch investigation, not all promoted to tests).

Not supported:

- `TRAPV`, `RESET`, `STOP`: rejected at generation ("unsupported instruction or operand form").
- Line A (`$Axxx`) and undecodable opcodes: Capstone does not decode them, so analysis stops the
  function there. Generation normally then fails with a non-adjacent fall-through error. That exact
  outcome is not covered by a test; do not treat it as a supported exception path.
- Line F (`$Fxxx`): rejected at generation (decoded as `dc.w`).
- Trace (T bit): the flag is cleared on entry and preserved in the stacked SR, but no trace
  exception is ever raised.
- Address errors outside the narrow matrix above, and bus errors. `DIVU.W` and `DIVS.W` share the
  checked source read, so an odd memory source raises vector 3 before the zero-divisor test (no
  vector 5) for every wired EA. `MULU`/`MULS` memory sources use the same checked read.
- Exception entry/exit cycle costs and IRQ timing relative to the instruction stream are not
  modelled. The only IRQ rule covered here is the critical-section deferral described below.

CHK.W: traps when `Dn.w` is negative (N set) or when `Dn.w` is greater than the bound, compared as
signed words (N cleared). The negative test comes first. A negative bound always causes a trap:
N is set if `Dn.w` is negative, otherwise it is cleared. The bound is read exactly once
(`(An)+` and `-(An)` update once, and `CHK Dn,Dn` aliasing is well defined: it traps only when `Dn` is
negative). The stacked PC is the next instruction (extension words included) and the stacked SR
carries the new N with the original system byte and X. After the handler's `RTE` the function resumes
inline at that PC, or tail-jumps to a handler-written PC exactly like the other sources, so a
redirect works.

Indexed bounds, `d8(An,Xn)` and `d8(PC,Xn)`, use the shared 68000 brief-extension decoding; see
[Indexed extension words](#indexed-extension-words). Exodus also ignores extension bits 10-8
(source review).

Evidence: `test_chk_executes_through_the_runtime` runs the generated code against the production
runtime in both privilege modes, plain and with a `$AB` logical-PC alias, from varied initial T,
interrupt mask, X and N, with register, immediate, indirect, `(A7)+`, `-(A7)`, displacement,
indexed, PC-relative and absolute bounds. The expected state follows Exodus
(`Devices/M68000/CHK.h`, source review only, not executed). The unmodified GPGX Musashi core agrees
**only partly**: it never clears N when `Dn.w` is greater than the bound. In a replay of the test's
inputs (3776 runs, no logical-PC alias), the only differences in compared state were stacked and
restored N in the 912 above-bound runs that started with N=1. Agreement above the bound with initial
N=0 is therefore no evidence that N is cleared; that behaviour rests on the Exodus source (whose own
comments ask for more flag testing), not on a differential result. An earlier 60-run GPGX comparison
started every case with N=0 and has the same limitation.

Only the defined state is claimed: Z, V and C are undefined on a 68000 and the generated code leaves
them untouched (both references clear V and C but disagree on Z: GPGX sets it when `Dn.w` is zero,
Exodus when `Dn.w` is negative, so Z is not a settled value), and N is left alone when no trap is
taken. T is only checked as stacked, cleared for the handler and restored: trace exceptions are not
modelled here and are disabled in the GPGX build. Cycle cost is not modelled. An odd bound address
enters vector 3 before the bound read or comparison, with the original SR. PC-relative EAs use
program space; all others use data space. The [control-flow suite](cpu-validation.md#control-flow-and-traps-check_control_flowpy)
checks all 977 CHK operand faults in the pinned SingleStepTests corpus. Its 166 `(An)+` differences
are the known postincrement dispute above, not hardware captures or failed vector-3 deliveries.

Divide-by-zero flags: the 68000 manual defines C as cleared and N, Z and V as undefined (X is
unaffected). The generated code clears C and leaves N, Z and V as they were before the divide.
That is one arbitrary choice for the undefined flags, not a validated hardware behaviour, and no
reference comparison backs it: the repo has no divide-by-zero cases in its reference corpora (see
`docs/cpu-validation.md`). The runtime test pins stacked SR `$0014` from `$0015`, which only
documents this implementation. Guest handlers must not depend on N, Z or V after a divide trap.

An independent source review compared stacked-PC conventions with BlastEm and Exodus. The
comparison is source-level evidence, not a hardware test.

IRQ delivery and exception frames: the bus clock (`bus_deliver_queued` in `src/bus.c`) does not
start a pending, unmasked IRQ while `g_m68k_bus_critical` is non-zero, the same rule the VBlank
callback and `bus_insn_drain` already follow. This covers the stack/vector traffic of synchronous
exception entry and RTE (`m68k_sync_exception`) and of vector-3 frames. The request stays in
`g_m68k_irq_pending` and is eligible at a subsequent bus tick once the other delivery guards and
interrupt mask allow it, with the frame
complete (entry) or the SR/A7 restored (return). Outside a critical section delivery is unchanged.
Production-bus regression tests (`test_address_error_bus`, `check_sync_irq`) put a level-4 request
at mask 3 across sync-frame entry and RTE and check that the IRQ handler runs once, with
`g_m68k_bus_critical == 0` and a consistent frame/SP; both fail if the guard is removed. Only the
synchronous TRAP path is exercised by those clock-driven tests.

Direct requests: `recomp_m68k_interrupt()` itself also queues while `g_m68k_bus_critical` is
non-zero (as it already does during a live timed instruction or the boundary callback). The
request is recorded in `g_m68k_irq_pending`, keeping the highest level, and the handler is not run
against a half-built or half-popped frame. Outside a critical section the call behaves as before:
an unmasked level runs immediately, a masked one is held. `test_address_error_bus`
(`check_direct_requests`) drives direct requests from inside the sync-TRAP and vector-3 frame build
and RTE pop through the production bus, and fails if the guard is removed. Limitations:
- Queuing keeps one level. Requests 4, 6, 5 made in one critical section leave only 6 pending; the
  lower ones are not replayed afterwards.
- Delivery after the section waits for the next bus tick or timed-instruction boundary. A path
  that reaches neither leaves the request pending.
- Level 7 is non-maskable on every delivery path. All paths (`recomp_m68k_interrupt`, the bus clock
  `bus_deliver_queued` and the instruction boundary `bus_insn_drain`) share one predicate,
  `recomp_m68k_irq_eligible()`: levels 1-6 need level > SR mask, level 7 is always eligible, 0 is no
  request. A deferred level 7 is therefore taken at mask 7 at the next tick or boundary, once;
  levels 1-6 at mask 7 stay pending. `g_m68k_irq_pending` holds a requested level, which is not the
  physical IPL pins: this runtime has no IPL line model, and the stored level only keeps the highest
  request (no replay of lower ones). `test_address_error_bus` covers direct, clock, critical-section
  deferral, instruction boundary, duplicate prevention and levels 1-6 at mask 7. Not claimed:
  hardware-accurate IPL edge/level-sensitive behaviour. The legacy `recomp_m68k_exception()`
  frame path no longer has a generated caller (CHK now uses `m68k_sync_exception`); it still does
  not use the frame critical guard and remains outside this fix.

User-mode RTE as the last instruction of a function: the privilege handler may resume at the next
PC, which `m68k_sync_privilege` reports as an inline continuation. The generator now emits a checked
tail to that PC after a terminal RTE, so execution dispatches there instead of silently returning
to the caller. A next PC with no registered entry is fatal. Covered end-to-end by case `0x1800` in
`test_synchronous_exceptions_execute_through_the_runtime`.
