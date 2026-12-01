# CPU validation

CPU tests exercise emitted C and the register/flag/bus model without a ROM or
VDP. Passing these checks is not full 68000 conformance or proof that a game
works. The external control-flow runner checks the next PC and `CHK`/`TRAP`
exception entry; prefetch state, trace entry and cycle timing remain out of scope.
Trace-bit storage is tested separately; trace-exception delivery is not implemented.

## Reference policy

- Follow WinUAE for generic 68000 instruction semantics and exception behaviour.
- Report conflicting SingleStepTests results separately. Do not count them as
  passes or change the implementation just to match the vectors.
- Follow Mega Drive hardware for platform-specific behaviour, such as memory
  `TAS` write suppression. Use Genesis Plus GX and BlastEm as references, not
  substitutes for hardware evidence.
- Do not use WinUAE as an oracle for Mega Drive bus timing.

## Native and generator regressions

With the normal CMake prerequisites installed, from the repository root:

```bash
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
python tools/recompiler/test_analyze.py
python tools/recompiler/test_generate.py
```

The Python tests need Python 3.10+ and a Capstone 5.0.6 that carries the
[BTST backport](../tools/recompiler/capstone-5.0.6-btst.patch). The recompiler tools
check this at start-up and fail closed on the stock wheel, so a plain
`pip install capstone==5.0.6` is not enough for `test_analyze.py`,
`test_generate.py` or the generator itself. Build a patched copy into a new local
directory with `tools/recompiler/build-capstone-btst.ps1` and put it first on
`PYTHONPATH`; see "Capstone setup" in [recompiler.md](recompiler.md#capstone-setup).
The helper also applies the
[branch](../tools/recompiler/capstone-5.0.6-branch-ff.patch) and
[immediate high-byte](../tools/recompiler/capstone-5.0.6-imm-high-byte.patch) patches.
`python -m unittest test_capstone` (from `tools/recompiler/`) confirms the environment.
The `tools/validation/check_*.py` runners construct Capstone directly and do not
perform this check.

CTest includes sized-register/dispatch checks, fatal-dispatch subprocess tests,
a closed-form ASL oracle with 9,659,548 comparisons, and directed ABCD/DIVS
regressions. The ASL oracle uses a top-bit-prefix formula instead of the runtime's
per-bit sign-change loop. Division regressions include signed remainder packing
and `INT32_MIN / -1`, which must set guest overflow rather than invoke C UB.
The generator tests cover unsupported-code diagnostics, output preservation,
absolute-short sign extension, BCD temporaries/A7 and indexed instruction sizes.

The standalone shift/rotate oracle adds **1,060,420 result/CCR checks** for
LSL/LSR/ASR/ROL/ROR/ROXL/ROXR at byte, word and long widths. It covers all byte
values, bit/sign boundaries, deterministic random word/long values, counts 0-63,
count-mask wrap, count/destination aliases, preserved upper register bits and
one-bit word temporaries. Initial C and X include opposite states, exposing stale
carry on whole extend-rotation cycles. Expected rotates use a 64-bit packed ring;
expected ASR uses floor division rather than signed right shifts. ASL retains its
separate closed-form oracle above.

A standalone sanitised build on GCC/Clang can check C undefined behaviour without
building the hardware backend (from the repository root):

```bash
mkdir -p build
cc -std=c17 -O1 -g -fsanitize=undefined -fno-sanitize-recover=all \
    -Iinclude tests/test_shifts.c -o build/test-shifts-ubsan
build/test-shifts-ubsan
```

If GCC's UBSan runtime is unavailable, replace `-fno-sanitize-recover=all` with
`-fsanitize-undefined-trap-on-error`. This needs no sanitizer runtime, but failures
produce a CPU trap instead of a diagnostic. Neither oracle establishes exception,
instruction timing or full-machine correctness.

## 24-bit address-selection regressions

`tests/test_dispatch.c` checks all 256 upper-byte aliases, registration
replacement/capacity, direct/tail/JSR/RTS paths, aliased zero, bit-0 distinction,
full-width A7 and pushed return words. Fatal aliased misses also run through the
existing diagnostic/exit-status subprocess checker.

`tests/test_bus_address.c` exercises the production bus/GPGX map with synthetic
handlers and direct-base memory. It checks all upper-byte aliases for each
8/16/32-bit API, callback addresses/values and `$FFFFFE -> $000000` long-word
wrap, including 32-bit overflow from `$FFFFFFFE`. The test prevents scanline
advancement and does not claim timing, alignment-fault or peripheral coverage.

Generator tests independently check all 65,536 absolute-short words for both
JSR and JMP, static versus indirect target decoding, authoritative aliased
vectors/seeds/tables and rejection of arbitrary tagged data as heuristic code
pointers. Compiled emitted C uses the production dispatcher, preserving high
register/stack bits; LEA/PEA and indexed EA arithmetic also run under UBSan trap
mode. A negative control before dispatcher integration failed at `$AB000300`.
`test_logical_pc_propagates_through_emitted_control_flow` runs emitted C through the
dispatcher for alias entries `$AB000300`/`$FF000300` versus canonical: PC-relative
LEA/PEA, nested BSR return words, absolute/indirect JSR re-basing, caller-context
restoration, redirected RTS and 32-bit wrap. Separate compiled tests exercise
forward and backward targets across the 24-bit boundary and RTS continuations
whose popped return word changes the alias but not the physical entry. These
are logical-PC translation regressions, not exception/prefetch PC conformance (see
`recomp-runtime.md`).

## Status and stack banks

`cpu_status` exhausts all 65,536 SR input words starting in both modes, and all
256 CCR bytes in several control states. It checks the 68000 SR mask `0xA71F`,
reserved-bit reads, trace-bit storage, unchanged control bits on CCR writes,
same-mode A7 preservation and live USP/SSP bank switching. It also links the
production CPU adapter against a stub bus to test reset, exception-frame SR
restoration and interrupt entry from both modes. A separate subprocess verifies
the legacy fail-closed privilege helper, which is no longer emitted.

Compiled generator regressions cover CCR/SR moves and immediate logic, word-sized
operand accesses (including A7 updates before an SR bank switch), full-width
USP transfers without CCR changes, and privilege guards before operand accesses.
MOVE from SR remains legal in user mode on the 68000; MOVE from CCR is not a
68000 instruction and fails generation. User-mode SR writes, USP transfers and
RTE raise vector 8. Compiled tests exercise the six-byte frame, logical-PC aliases,
and handler RTE that skips, redirects or retries the faulting instruction. Retry
is tested at an unregistered instruction for a handler that promotes the saved SR
(exactly one source read and postincrement), and one that returns to user mode
(faults again without reading or updating the operand). `RESET` and `STOP` are
still unsupported at generation time.

A7 is authoritative for the active stack bank. The `usp`/`ssp` fields hold saved
bank values and can be stale for the active bank until S changes. Internal
`m68k_set_sr()` performs the switch but is not itself a privilege check, allowing
reset/state initialisation and exception restoration to use it in either mode.
These tests do not turn the existing exception/interrupt adapters into complete
68000 exception machinery; see [recomp-runtime.md](recomp-runtime.md).

## Instruction-level GPGX differential probe

`tools/validation/check_differential.py` is an optional, standalone proof of
concept. It compiles the existing GPGX Musashi core and our actual translator
output in separate translation units. It does not link the production runtime,
SDL, VDP or Z80, and needs no game ROM or external vector data. It requires the
checked-out GPGX submodule, Python/Capstone and a GCC/Clang-compatible C compiler
(the compiler CLI is not MSVC-compatible).

```bash
python tools/validation/check_differential.py
python tools/validation/check_differential.py --families ADD SUB CMP --seed 0x68000 --random-per-op 8
python tools/validation/test_differential.py
```

As with the other runners, `--genrecomp`, `--output` and `--cc` override checkout,
artifact directory and compiler. Default artifacts are ignored under
`build/validation/differential/`. All inputs are synthetic; the fixed-seed corpus
covers every D destination, neighbour sources and aliases, byte/word/long widths
where applicable, boundary values, varied initial CCR and random full registers.
Families are ADD/SUB/CMP, ADDX/SUBX, immediate/quick arithmetic, NEG/NEGX,
MULU/MULS, DIVU/DIVS and valid-digit ABCD/SBCD/NBCD. This is not an exhaustive
operand or opcode matrix.

Each backend receives identical D/A registers, PC, SR and stack-bank values.
GPGX uses its normal fetch/dispatch loop with a one-master-tick budget and an
execution hook which rejects a second instruction **before it is fetched**.
The adapter also checks one dispatch, the decoded opcode, positive cycle use,
ordinary PC advancement and initial-state round trips. Prefetch is initialised
from native-endian instruction words; operand reads/writes, unexpected interrupts
and exception accesses fail the probe rather than reaching Genesis hardware.
The generated backend executes one emitted instruction block, not handwritten
substitutes. No expected final values are injected into either backend.

Comparison checks D0-D7 and defined CCR bits. Address registers, stack banks and
SR control bits must remain unchanged on both sides. Native PC is not maintained
per instruction, so PC, prefetch and cycle counts are not compared for equivalence.
BCD N/V are excluded; division-overflow N/Z are excluded using an independent
input-based quotient calculation, not GPGX's returned V flag. Excluded flag
changes are logged separately. Divide-by-zero cases are explicitly skipped;
invalid BCD digits and memory/address-register operands are outside this pilot.

Outputs are `inputs.jsonl`, `mismatches.jsonl`, `undefined-flags.jsonl`,
`skipped.jsonl`, `summary.json`, build commands/logs and emitted C. Records include
instruction bytes/text, complete inputs, both output states, expected/reference
and actual differing values, masks and dispatch/cycle diagnostics. The summary
records compiler/Python/Capstone versions and source SHA-256s. Build/input/adapter
errors exit 2; defined disagreements exit 1; agreement exits 0 (inspect executed
and skipped counts, since skips are not passes). Replay records independently
of corpus seed/order; masks are always recomputed:

```bash
python tools/validation/check_differential.py --replay build/validation/differential/mismatches.jsonl --output build/validation/differential-replay
```

Self-tests include independent arithmetic anchors and compiled negative controls:
corrupted defined flags/an untouched D register, ignored BCD flags, forbidden data
access and an oversized GPGX budget caught before a second instruction executes.

Initial default run: **26,560 inputs, 560 encodings, 26,304 executed, 256
zero-divisor skips, 26,272 matches and 32 defined disagreements**. All disagreements
are signed `INT32_MIN / -1`: GPGX explicitly produces zero and clears V, whereas
our helper retains the dividend and sets V. This was not automatically treated
as a verdict against either implementation; the focused WinUAE milestone below
now supplies executed corroboration for our handling. The available
SingleStepTests DIVS file has no register/immediate example for that exact corner.
Excluded-flag differences occur in 409 cases: 377 otherwise match and 32 overlap
with the DIVS disagreements. These counters are not disjoint. No CPU implementation
was changed as part of this probe.

The reference is not infallible, and its original configuration/legacy C have
limitations of their own. Keep independent oracles and external/hardware evidence.
Memory, SR-changing instructions, exceptions, trace, interrupt timing and bus
cycles need explicit adapter/comparison extensions, not merely a wider opcode
allowlist. The neutral snapshot and isolated callbacks leave room for those later.
The reference binary is **non-commercial**: it compiles unchanged GPGX sources
in place, preserving GPGX and Karl Stenerud/Musashi notices (see [NOTICE](../NOTICE)
and the submodule's `core/m68k/readme.txt`). No GPGX instruction implementation is
copied into the MIT helper library.

## Focused WinUAE DIVS corpus

`tools/validation/check_winuae.py` imports an **external**, version-16 WinUAE
cputest JSONL export and uses the existing generated-C/GPGX runner once. It
compares WinUAE vs generated C, WinUAE vs GPGX, and GPGX vs generated C. It does
not compile or link WinUAE into that binary.

```bash
python tools/validation/check_winuae.py --corpus /path/to/corpus.jsonl --output build/validation/winuae
python tools/validation/test_winuae.py
```

The external build/export recipe lives at
`Tools/megadrive-toolkit/winuae-cputest/README.md` in the companion workspace. It pins `emoon/m68k_cpu_tester_api` revision
`025b999239800357e95065fe5b9a15ea5b300fa7`, using its **matching bundled generator
and reader**, not current WinUAE's different data format. The small milestone
selects `DIVS.W D1,D0`, forces critical operands and nearby overflow/remainder
boundaries, and exports all 32 initial CCR combinations. No game ROM is used.

Validated corpus: **512 records, 16 operand pairs, all 32 initial CCR values**.
WinUAE and generated C agree on all 512 defined-state comparisons. GPGX differs
in 32, all `INT32_MIN / -1`: WinUAE retains `0x80000000`, sets V and clears C,
agreeing with genrecomp rather than this pinned GPGX result. The three-way run
therefore exits **1**. An independent wide-integer arithmetic check also agrees
with all 512 WinUAE D0/defined-CCR expectations (256 ordinary, 256 overflow).
Excluded-flag differences are 192 WinUAE/native, 144 WinUAE/GPGX and 136
GPGX/native; these overlapping pairwise counts are not defined failures. Actual
CLI replay reproduces all 32 GPGX/native disagreements. This is bounded emulator
and arithmetic evidence, not new hardware verification or full CPU conformance.

Each record has `schema: 1`, a normal differential `input`, an `expected` full
D/A/PC/SR/USP/SSP snapshot, `exception: 0`, and producer/revision/data-version/CPU
`provenance`. Source/data/binary hashes and forced operands accompany the export.
The importer rejects empty, malformed, wrong-version, non-register DIVS,
zero-divisor and exception inputs before building. Expected values are never
instruction operands. All three snapshots, comparison masks, excluded-flag
differences and per-record provenance remain in `results.jsonl`; defined
failures also enter `mismatches.jsonl`. `summary.json` includes corpus and runner
source hashes. Exit codes are 0 agreement, 1 defined disagreement, 2 invalid
input/build/harness failure. Re-run the same corpus with a new `--output` to
reproduce it independently of a seed or generation order.

Masks are always recomputed from the input using the existing DIVS policy:
`0x13` for quotient overflow, `0x1f` otherwise. The exporter retains original
expected flags; neither WinUAE's undefined-flag mask nor another backend's V
selects the comparison. Native PC is not maintained, and upstream test
termination may include a neutral NOP, so expected PC remains diagnostic only.
USP/SSP are carried through as preservation invariants for this register-only
slice, not observations of a stack-bank transition. No timing, exception-frame,
memory-EA or hardware-validation claim is made.

The old portable reader is a narrowly adapted offline exporter, not a general
68000 test runner. Keep UAE/GPL tooling, its notices and generated data external
to the non-commercial GPGX executable. The wrapper's MIT licence does not
relicense vendored UAE code; generated-data redistribution terms have not been
established. Do not bundle the corpus in this repository.

## External instruction vectors

The optional runners use [SingleStepTests/m68000](https://github.com/SingleStepTests/m68000),
MIT licensed, tested at commit `64b253116a3de04aaac4346c43680960dc9b67e5`.
Keep its LICENSE when redistributing its data. No test data is bundled here.
Its results are generated from MAME's microcoded core, not direct hardware
captures; bugs can be inherited. Upstream specifically warns about TAS/TRAPV.

Use an existing checkout or fetch the small subset currently exercised:

```bash
git clone --filter=blob:none --sparse https://github.com/SingleStepTests/m68000.git build/m68000-tests
git -C build/m68000-tests checkout 64b253116a3de04aaac4346c43680960dc9b67e5
git -C build/m68000-tests sparse-checkout set --no-cone /LICENSE /README.md /decode.py \
    /v1/ADD.w.json.bin /v1/ASL.b.json.bin /v1/ASL.w.json.bin \
    /v1/ASL.l.json.bin /v1/ABCD.json.bin /v1/DIVS.json.bin
```

With Capstone and a GCC/Clang-compatible compiler available, run:

```bash
python tools/validation/check_registers.py --tests build/m68000-tests
python tools/validation/check_asl_memory.py --tests build/m68000-tests
python tools/validation/check_cpu.py --tests build/m68000-tests
python tools/validation/check_cpu.py --tests build/m68000-tests --suite isa --jobs 8
```

`--tests` is required and accepts any external checkout containing `decode.py`
and the selected `v1/*.json.bin` files. Paths supplied on the CLI are relative
to the current directory. Defaults for generated C, executables, JSON summaries
and sample failures are under this repository's ignored `build/validation/`.
Use `--output DIR`, `--cc COMPILER`, or `--genrecomp OTHER_CHECKOUT` as needed.
`check_cpu.py` defaults to `ABCD DIVS`; `--families ...` selects specific files,
and `--suite isa` (or `--all`) runs the 112-family non-control-flow 68000 ISA
sweep (`--jobs N` parallelises builds/runs). Nothing is fetched or installed by
the runners, and no neighbouring workspace projects are needed. These external
runners currently use GCC/Clang flags, not MSVC's compiler CLI; the CMake-native
tests are separate.

## Current coverage

### Default pilot (`check_registers.py`, `check_asl_memory.py`, `check_cpu.py`)

| Runner/family | Available | Passed | Explicit exclusions |
| --- | ---: | ---: | --- |
| Register ADD.w | 2500 | 233 | 2267 outside the register-only pilot |
| Register ASL.b | 2500 | 2500 | None |
| Register ASL.w | 2500 | 1890 | Memory cases handled separately below |
| Register ASL.l | 2500 | 2500 | None |
| Memory ASL.w | Same ASL.w file | 331 | 279 address-error exception cases |
| ABCD | 2500 | 2500 | None: 1256 register + 1244 memory |
| DIVS | 2500 | 1518 | 982 address-error exception cases |

**11,472 selected pilot vectors pass**, with no mismatches or unexpected
coverage losses.

### Broad 68000 ISA sweep (`check_cpu.py --suite isa`)

Sweeps 112 non-control-flow `v1/*.json.bin` families (**280,000 vectors**;
`ADDQ`, `SUBQ`, and `CMPM` sit inside the upstream `ADD`, `SUB`, and `CMP`
files):

Measured with genrecomp `2422b04` plus the immediate high-byte patch and Mega
Drive `TAS` changes, on Windows x64 with UCRT64 GCC 16.2.0, Python 3.12.10 and
Capstone 5.0.6 with the BTST, branch and immediate high-byte patches. The
SingleStepTests decoder and vector files matched the pinned Git blobs.

| Group | Files | Passed | Failed | Skipped (addr / priv / platform) | Coverage errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| BCD (`ABCD`, `SBCD`, `NBCD`) | 3 | 7,500 | 0 | 0 / 0 / 0 | 0 |
| Mul/div (`MULU`, `MULS`, `DIVU`, `DIVS`) | 4 | 6,113 | 0 | 3,887 / 0 / 0 | 0 |
| ALU & extended (`ADD`/`SUB`/`NEG` + `A`/`X`/`Q`) | 22 | 40,800 | 0 | 14,200 / 0 / 0 | 0 |
| Compare & test (`CMP`, `CMPA`, `CMPM`, `TST`) | 8 | 14,473 | 0 | 5,527 / 0 / 0 | 0 |
| Logic (`AND`, `OR`, `EOR`, `NOT`) | 12 | 21,821 | 0 | 8,179 / 0 / 0 | 0 |
| CCR/SR immediate (`ANDI`/`ORI`/`EORI`) | 6 | 11,270 | 0 | 0 / 3,730 / 0 | 0 |
| Shift & rotate (all 8 families `.b/.w/.l`) | 24 | 57,752 | 0 | 2,248 / 0 / 0 | 0 |
| Bit ops (`BTST`, `BSET`, `BCLR`, `BCHG`) | 4 | 10,000 | 0 | 0 / 0 / 0 | 0 |
| Move & misc (`MOVE`, `MOVEM`, `MOVEP`, `LINK`, `UNLK`, `PEA`, `Scc`, etc.) | 28 | 53,715 | 0 | 12,562 / 3,723 / 0 | 0 |
| `TAS` | 1 | 392 | 0 | 0 / 0 / 2,108 | 0 |
| **Total** | **112** | **223,836** | **0** | **46,603 / 7,453 / 2,108** | **0** |

The sweep exits 0. Skips are not passes:

- **Address-error (46,603) and privilege-violation (7,453) skips:** out of scope
  for the ordinary instruction runner; operand-side vector-3 faults are covered
  separately by `check_address_error.py` and `test_generate.py`, and vector 8 by
  the opt-in [privilege suite](#privilege-violation-vector-8). There are no
  divide-by-zero exception cases in the upstream `DIVU`/`DIVS` files (divide-by-zero
  vector 5 is covered by native/generator tests).
- **Memory `TAS` (2,108 platform skips):** the generic reference writes bit 7
  back to memory, while genrecomp follows the Mega Drive behaviour in pinned
  Genesis Plus GX and suppresses the write. The runner verifies the reference's
  read and write shape before reporting `platform_tas_writeback`. Compiled generator
  tests separately check the Mega Drive form across all memory EA types, all 256
  input bytes and all 32 initial CCR values, including a single read, no write
  and A7's two-byte increment/decrement. The 392 register vectors run normally.
  A separate differential probe against pinned GPGX matched registers, SR and
  operand accesses across 209 encodings and 13,697,024 synthetic inputs. This
  checks architectural behaviour, not cycle timing or physical hardware.

The [immediate high-byte patch](../tools/recompiler/capstone-5.0.6-imm-high-byte.patch)
accounts for 8,575 of these passes. All 17,500 vectors in `ANDI`/`ORI`/`EORI to CCR`
and static/dynamic `BTST`/`BSET`/`BCLR`/`BCHG` pass with it. The same seven files with
only the BTST and branch patches give 8,925 passes and 8,575 coverage errors
(7,470 CCR immediates and 1,105 bit operations), because Capstone returns no
instruction when the ignored upper byte of the immediate word is non-zero. The
validation runners do not work around the decoder.

### Control-flow and traps (`check_control_flow.py`)

From the repository root, use the same pinned SingleStepTests checkout as above.
If you used the non-cone sparse checkout above, add the ten control-flow files:

```bash
git -C build/m68000-tests sparse-checkout add \
    /v1/Bcc.json.bin /v1/DBcc.json.bin /v1/BSR.json.bin /v1/JMP.json.bin \
    /v1/JSR.json.bin /v1/RTS.json.bin /v1/RTR.json.bin /v1/RTE.json.bin \
    /v1/CHK.json.bin /v1/TRAP.json.bin
python tools/validation/check_control_flow.py --tests build/m68000-tests --jobs 8
```

The runner defaults to all ten families. It writes `report.md`, `totals.json`,
`summary.json`, and per-family diagnostics under `build/validation/control-flow/`
(or `--output DIR`). It exits with status 1 for test failures (including synthetic
cases), coverage errors or a family which did not run, so check the report to
distinguish them. The known decoder limitation below is reported separately and
does not by itself cause a failure exit.

Baseline: genrecomp `5c6e9a7` plus the odd-target PC corrections and CHK operand
fault validation, on Windows x64 with UCRT64 GCC 16.2.0, Python 3.12.10 and
Capstone 5.0.6 with all three patches. The SingleStepTests
decoder and all ten vector files matched the pinned Git blobs.

| Family | Vectors | Passed | Odd targets run | Failed | Skipped (privilege) | SST PC / postinc disagreements | Known decoder limitation | Coverage errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Bcc` | 2,500 | 2,500 | 670 | 0 | 0 | 0 / 0 | 0 | 0 |
| `DBcc` | 2,500 | 1,868 | 632 | 0 | 0 | 632 / 0 | 0 | 0 |
| `BSR` | 2,500 | 2,500 | 1,271 | 0 | 0 | 0 / 0 | 0 | 0 |
| `JMP` | 2,500 | 2,500 | 1,228 | 0 | 0 | 0 / 0 | 0 | 0 |
| `JSR` | 2,500 | 1,738 | 1,159 | 0 | 0 | 762 / 0 | 0 | 0 |
| `RTS` | 2,500 | 2,500 | 1,237 | 0 | 0 | 0 / 0 | 0 | 0 |
| `RTR` | 2,500 | 2,500 | 1,215 | 0 | 0 | 0 / 0 | 0 | 0 |
| `RTE` | 2,500 | 1,214 | 614 | 0 | 1,286 | 0 / 0 | 0 | 0 |
| `CHK` | 2,500 | 2,334 | 0 | 0 | 0 | 0 / 166 | 0 | 0 |
| `TRAP` | 2,500 | 2,500 | 0 | 0 | 0 | 0 / 0 | 0 | 0 |
| **Total** | **25,000** | **22,154** | **8,026** | **0** | **1,286** | **1,394 / 166** | **0** | **0** |

- `DBT` translation recovered all 158 previous `DBcc` coverage errors. All
  611 synthetic `DBcc` counter-expiry cases also passed (`Dn.w` goes from `$0000`
  to `$FFFF` and falls through); these are not included in the reference totals.
- The [Capstone branch patch](../tools/recompiler/capstone-5.0.6-branch-ff.patch)
  recovers six previously unexecuted, untaken `Bcc.B` vectors with displacement
  `$FF` (−1 on the 68000). All six pass in both dispatch and local variants.
  Without the branch patch, a matching `dc.w` decode still appears as a known
  limitation in the JSON results and `Bcc/limitations.json`, not a pass.
- That fallback classification requires all of: a `Bcc` vector with a conditional branch
  opcode (not `BRA` or `BSR`) and displacement `$FF`; the exact two-byte `dc.w`
  decode of that opcode; and reference confirmation that it was not taken
  (condition false, PC advanced by 2, no register, SR or RAM change, and only one
  instruction fetch on the bus). Anything else which does not decode or translate
  remains a coverage error. If the decoder understands the form, the vector is
  tested normally.
- Each vector runs actual emitted C and must pass all applicable variants,
  including local targets for `Bcc`, `DBcc` and static `JMP`. The harness checks
  the next PC, transfer route, exception vector, registers, stack pointers,
  defined flags, SR control bits, sparse memory (including stack and exception
  frames), and per-byte operand access counts. For `CHK`, only X is defined
  in bounds, and X and N when trapping.
- Odd targets exercise production vector-3 entry. The runner checks the raw
  address, program-space read status, full exception frame and any stack or
  register effects before the failed fetch. It tests returns from a frameless
  guest entry, not host adapter returns. An odd static target has no local-goto
  variant; an untaken branch with such a target still runs.
- **CHK operand faults:** all 977 previously skipped vectors now run, across all
  nine memory EA modes (55 PC-relative program-space reads). 811 match in full.
  The other 166 are the known word-read postincrement disagreement: SST expects
  `An + 2`, while genrecomp leaves `An` unchanged. Only that exact difference
  is classified separately, and only if the fault route, complete 14-byte frame,
  all other state, and the vector reads and stack writes match. These are not
  counted as passes or skips; see `CHK/sst-postinc-disagreements.jsonl`. The
  bound is not fetched and vector 6 is not taken, so all five CCR bits are
  checked against the pre-fault SR. Local generated-C tests also cover odd
  user-stack `(A7)+` and `-(A7)` operands, absent from this corpus.
- Skips are not passes. This suite does not validate the skipped fault paths,
  trace entry, prefetch state, access order, cycles, timed emission, or
  analyzer-discovered jump tables. These are single-instruction tests, not
  multi-instruction call/return or gameplay tests.

### Odd-target stacked PC audit

Scope: a failed instruction fetch at an odd branch, jump, call or return target.
This is not the odd A7 push/pop path, an odd operand, or an odd exception vector.
`P` is the opcode address; `T` is the odd target, stored separately as the access
address. The table compares the pinned SingleStepTests frames, the older
cputest snapshot `025b999`, and the native reference, WinUAE master at
[`e99268e4`](https://github.com/tonioni/WinUAE/tree/e99268e4fa8dc09004e22efdf16f141c04fd84fe).
WinUAE results here come from reading the MC68000 cycle-exact generated
[`_14_ff` handlers](https://github.com/tonioni/WinUAE/blob/e99268e4fa8dc09004e22efdf16f141c04fd84fe/cpuemu_13.cpp)
and following the
[exception helpers](https://github.com/tonioni/WinUAE/blob/e99268e4fa8dc09004e22efdf16f141c04fd84fe/newcpu.cpp#L7861-L7925)
through to the frame, not from running WinUAE or a console.

| Faulting transfer | SST stacked PC | Older WinUAE cputest | WinUAE MC68000 cycle-exact / native | SST vectors that differ from current WinUAE |
| --- | --- | --- | --- | ---: |
| Taken `BRA` / `Bcc`, byte or word | P+2 | P | P+2 | 0 |
| `DBcc`, condition false, odd speculative target | P+4 | T | T+2 | 632 |
| `BSR`, byte or word | T | T | T | 0 |
| `JMP`, all seven control EAs | P+2 | P | P+2 | 0 |
| `JSR (An)`, absolute short/long | P+2/4/6 respectively | P | P+2/4/6 respectively | 0 |
| `JSR d16(An)`, `d8(An,Xn)`, `d16(PC)`, `d8(PC,Xn)` | P+4 | P | P+2 | 762 |
| `RTS`, `RTR`, supervisor `RTE` with an odd popped PC | P+2 | P | P+2 | 0 |

For current WinUAE, `exception3_read_prefetch` advances the MC68000 PC by two;
`exception3_read_prefetch_only` does not. `DBcc` has already loaded T before the
former helper, whereas `BSR` backs up by two so the helper stacks T. `JSR`
faults before pushing a return address in all seven modes; `BSR` has already
pushed it. The four differing `JSR` modes account for 329, 344, 41 and 48
vectors respectively. Both references fault `DBcc` before decrement in the
observed cases. WinUAE also reaches the fault with a zero counter when the
condition is false; that specific odd-target case is absent from the SST cohort.

[Motorola's M68000 User's Manual](https://datasheets.chipdb.org/Motorola/68000/MC68000UM.9.pdf),
§6.2.5 (printed p. 6-11), calls the PC stacked for bus and address errors
**unpredictable**. §6.3.10 (p. 6-19) specifies the odd-access exception and its
frame, but does not promise a restart PC. The 2–10 byte discussion in the bus
error section is not a per-instruction rule for odd instruction fetches. An
architectural non-guarantee does not establish that different MC68000 masks
actually differ; there is no physical Mega Drive capture for these paths here.

The runtime uses the stacked PC as frame data, not to select the exception
handler or identify the frame's owner. After the handler skips eight bytes,
`RTE` reads the SR and PC from the frame as it then exists. A handler that
supplies its own even, registered continuation is unaffected by changing the
initial saved PC. `DBcc` saves an **odd** PC, so a checked `RTE` that leaves
it alone raises a fresh vector 3. The four `JSR` forms save the address of the
extension word, not normally a registered entry, so an unedited `RTE` there
fails closed. This is not automatic
fault retry: neither `RTE` nor changing the frame PC rolls back a push, pop or
other effect. The MC68010's suspended-instruction continuation is a different
mechanism; genrecomp's separate vector-8 inline retry is unchanged.

The runner reports the 1,394 SST stacked-PC disagreements separately from
passes and failures. It requires the WinUAE PC for those cases and compares all
other state and accesses against SST. `test_generate.py` also executes emitted
instructions and checks both edited and unedited returns, the full frame,
logical aliases, 32-bit wrap, and a zero-count `DBcc` fault. Only the two
stacked-PC rules changed; the dispatch and return policy did not.

### Privilege violation (vector 8)

Use the same pinned vectors and patched Capstone as for the default control-flow
suite. For a sparse checkout, add the privilege families:

```bash
git -C build/m68000-tests sparse-checkout add \
    /v1/RTE.json.bin /v1/MOVEtoSR.json.bin /v1/MOVEtoUSP.json.bin /v1/MOVEfromUSP.json.bin \
    /v1/ANDItoSR.json.bin /v1/ORItoSR.json.bin /v1/EORItoSR.json.bin
python tools/validation/check_control_flow.py --tests build/m68000-tests --suite privilege --jobs 8
```

**8,739 of 17,500 vectors passed**: RTE 1,286; MOVE to SR 1,290; MOVE to USP
1,226; MOVE from USP 1,207; ANDI/ORI/EORI to SR 1,207/1,301/1,222. The other
8,761 start in supervisor mode and are skipped. No failures or coverage errors.
These are separate from the historical default control-flow and ISA totals.

The runner executes generated C and stops at the production vector-8 handler
entry. It checks the vector target, six-byte frame (original SR and faulting PC),
S set and T cleared, the USP/SSP banks, register preservation, and exactly the
vector reads and frame writes, not an operand access. The expected inline PC
(next instruction) is checked separately from the stacked PC. RTE from the
privilege handler is covered by the compiled generator regressions above, not
this vector suite. This does not validate bus order, cycle timing or prefetch.

### Runner comparison rules

- The register pilot compares D0-D7 and all five CCR flags for selected ADD/ASL
  forms; it does not compare memory or address registers.
- The ASL memory runner compares D0-D7/A0-A7, CCR, effective addresses, the
  resulting word and exactly one read/write on an isolated word bus.
- The sparse-bus runner (`check_cpu.py` / `vector_runner.c`) populates an
  isolated byte bus only from initial RAM. It checks D/A registers, final `USP`
  and `SSP` (poisoning the stale active-bank field before execution so bank
  switches are verified), implemented trace/supervisor/interrupt-mask bits,
  defined flags, every resulting RAM byte and per-byte operand read/write
  counts. Unknown addresses, reads without initial data, or unexpected
  exceptions fail the vector. Instruction-fetch transactions (including the
  extra refetch on SR/CCR writes) are excluded from operand counts; access
  ordering and timing are not compared.
- **Documented omitted dummy/trailing reads:** `CLR.b/w/l`, `MOVE SR,<ea>`,
  `Scc <memory>`, and `MOVEM.w/l` loads omit the 68000's extra read (matching
  pinned GPGX for the first three). `check_cpu.py` verifies the exact dummy-read
  shape in the reference log and allows either the full read count or the exact
  count minus that omitted read (8,903 passes across the ISA sweep rely on this;
  register forms stay strict).

`ABCD`/`SBCD`/`NBCD` leave N/V undefined (`0x15` comparison mask). `DIVU`/`DIVS`
quotient overflow leaves N/Z undefined (`0x13` comparison mask); ordinary
successful division compares all five flags (`0x1F`). Differences in excluded
flags are reported separately, not treated as failures (e.g. 723 `ABCD` and 874
`DIVS` cases differ from the reference on those undefined flags). This is not a
claim of reproducing every undocumented flag.

The binary decoder expands RAM words into bytes. Test PCs use MAME's next-prefetch
convention: instruction start is initial PC minus four. The runners use actual
translator output, not handwritten substitutes. The sparse bus never returns
expected final values as instruction inputs. These vectors exposed ASL overflow,
BCD carry/temporary/A7, absolute-short sign-extension and 68000 brief-index
issues; dedicated regressions retain those fixes.
