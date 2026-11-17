# CPU validation

CPU tests exercise emitted C and the register/flag/bus model without a ROM or
VDP. Passing these checks is not full 68000 conformance or proof that a game
works. Exception entry, PC/prefetch state, trace and cycle timing remain outside
the external runners' current scope. Trace-bit storage is tested separately;
trace-exception delivery is not implemented.

## Native and generator regressions

With the normal CMake prerequisites installed, from the repository root:

```bash
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
python tools/recompiler/test_analyze.py
python tools/recompiler/test_generate.py
```

The Python tests need Python 3.10+ and Capstone (tested with 5.0.6). Use your
existing Python environment, or create one with
`python -m venv build/validation-venv`. Activate it with
`source build/validation-venv/bin/activate` on Linux/macOS, or
`build\validation-venv\Scripts\Activate.ps1` in Windows PowerShell. Then run
`python -m pip install capstone==5.0.6` inside that environment.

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

## Status and stack banks

`cpu_status` exhausts all 65,536 SR input words starting in both modes, and all
256 CCR bytes in several control states. It checks the 68000 SR mask `0xA71F`,
reserved-bit reads, trace-bit storage, unchanged control bits on CCR writes,
same-mode A7 preservation and live USP/SSP bank switching. It also links the
production CPU adapter against a stub bus to test reset, exception-frame SR
restoration and interrupt entry from both modes. A separate subprocess verifies
that privilege failures terminate with a diagnostic.

Compiled generator regressions cover CCR/SR moves and immediate logic, word-sized
operand accesses (including A7 updates before an SR bank switch), full-width
USP transfers without CCR changes, and privilege guards before operand accesses.
MOVE from SR remains legal in user mode on the 68000; MOVE from CCR is not a
68000 instruction and fails generation. User-mode SR writes, USP transfers and
RTE fail closed: architectural privilege-violation delivery is not implemented.

A7 is authoritative for the active stack bank. The `usp`/`ssp` fields hold saved
bank values and can be stale for the active bank until S changes. Internal
`m68k_set_sr()` performs the switch but is not itself a privilege check, allowing
reset/state initialisation and exception restoration to use it in either mode.
These tests do not turn the existing exception/interrupt adapters into complete
68000 exception machinery; see [recomp-runtime.md](recomp-runtime.md).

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
```

`--tests` is required and accepts any external checkout containing `decode.py`
and the selected `v1/*.json.bin` files. Paths supplied on the CLI are relative
to the current directory. Defaults for generated C, executables, JSON summaries
and sample failures are under this repository's ignored `build/validation/`.
Use `--output DIR`, `--cc COMPILER`, or `--genrecomp OTHER_CHECKOUT` as needed.
`check_cpu.py --families ABCD` (or `DIVS`) selects one family. Nothing is fetched
or installed by the runners, and no neighbouring workspace projects are needed.
These external runners currently use GCC/Clang flags, not MSVC's compiler CLI;
the CMake-native tests are separate.

## Current coverage

| Runner/family | Available | Passed | Explicit exclusions |
| --- | ---: | ---: | --- |
| Register ADD.w | 2500 | 233 | 2267 outside the register-only pilot |
| Register ASL.b | 2500 | 2500 | None |
| Register ASL.w | 2500 | 1890 | Memory cases handled separately below |
| Register ASL.l | 2500 | 2500 | None |
| Memory ASL.w | Same ASL.w file | 331 | 279 address-error exception cases |
| ABCD | 2500 | 2500 | None: 1256 register + 1244 memory |
| DIVS | 2500 | 1518 | 982 address-error exception cases |

**11,472 selected architectural vectors pass**, with no mismatches or unexpected
coverage losses. Skips are not passes. There are no divide-by-zero exception
cases in the fetched DIVS file; division-by-zero handling is still incomplete.
Other instruction families and broader exception/control-flow coverage remain.

- The register pilot compares D0-D7 and all five CCR flags for selected ADD/ASL
  forms; it does not compare memory or address registers.
- The ASL memory runner compares D0-D7/A0-A7, CCR, effective addresses, the
  resulting word and exactly one read/write on an isolated word bus.
- The ABCD/DIVS runner uses an isolated sparse byte bus populated only from
  initial RAM. It checks D/A registers, unchanged saved USP/SSP fields,
  implemented trace/supervisor/interrupt-mask bits, defined flags, every resulting
  RAM byte and per-byte operand read/write counts. Unknown addresses or reads
  without initial data fail. Instruction-fetch transactions are excluded from
  operand counts; access ordering and timing are not compared.

ABCD's N/V flags are undefined: its comparison mask is X/Z/C (`0x15`). DIVS
quotient overflow leaves N/Z undefined: overflow cases compare X/V/C (`0x13`);
ordinary successful division compares all five flags. Differences in excluded
flags are reported separately, not treated as failures: currently 723 ABCD and
874 DIVS cases differ from the reference on those undefined flags. This is not
a claim of reproducing every undocumented flag.

The binary decoder expands RAM words into bytes. Test PCs use MAME's next-prefetch
convention: instruction start is initial PC minus four. The runners use actual
translator output, not handwritten substitutes. The sparse bus never returns
expected final values as instruction inputs. These vectors exposed ASL overflow,
BCD carry/temporary/A7, absolute-short sign-extension and 68000 brief-index
issues; dedicated regressions retain those fixes.
