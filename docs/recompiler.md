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
   and function prologues (`link`, `movem.l ...,-(sp)`). They only look at
   bytes descent didn't decode, inside `code_ranges`.
3. **Overlap resolution.** Two decoded instructions that overlap can't both be
   code. Each instruction gets the rank of the best source that reaches it
   through control flow (0 for vectors and seeds, then one per scan), and the
   worse one is dropped with any function entry on it. Without this, an
   "address" found in a table landed inside a `muls.w #6,d0`, turned the
   multiply into garbage, and a loop count overran a stack buffer (General
   Chaos, `$001870`).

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
5.0.6 decoding is unchanged by the patch. A fresh stock-wheel install does not
include the backport.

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
| `ASL.W <ea>` (memory) | `(An)` `(An)+` `d16(An)` `d8(An,Xn)` +2; `-(An)` abs.w +4; abs.l +6 | by EA mode | local SingleStepTests `ASL.w` (279 faults) |
| `DIVS.W <ea>,Dn` | the same, plus `d16(PC)` `d8(PC,Xn)` +2 (program FC 2/6) | by EA mode | local SingleStepTests `DIVS` (982 faults) |
| `MOVE.W/L (An),Dn`, `MOVE.W/L Dn,(An)` | only these two forms | +2 | GPGX fixture only |

Not wired: DIVU, MULS/MULU, ADD (its offsets are mixed per direction), LSL/ASR/... memory,
MOVE with any other EA, byte accesses, odd instruction targets/fetches. Do not reuse the offset
table outside ASL/DIVS. SST shows `(An)+` already `+2` and `-(An)` already `-2` when the fault is
taken, D registers and CCR unchanged, and no RMW write. For `(An)+` the aligned path still adds
after the read. A faulting MOVE write stacks the CCR already updated from the source
(GPGX-observed); a faulting read leaves registers and flags untouched.

`RTE` is emitted as the privilege guard plus one seam, `{ m68k_rte(); return; }`: the owner of a
pending vector-3 frame pops it and resumes the same dispatch frame at the stacked PC (which must be a
registered entry); a `func_table_call`-entered activation that owns nothing (the legacy IRQ/TRAP
adapters' handler activations) behaves exactly like the old `return;`; a JSR/BSR subroutine or
code outside dispatch is fatal. See `include/genrecomp/address_error.h` for frame layout and
lifecycle. Not claimed: frame-write bus order or SSW details beyond the local evidence.
