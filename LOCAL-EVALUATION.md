# Local Windows evaluation

## Checkout and build

- Upstream: `b3900079c4ebb9d7f383bef3cd6d05e496667599`.
- Genesis Plus GX submodule: `c3df2d2b439c84d4ab4d2c58fb65101853485305`.
- Windows x64, MSYS2 UCRT64 GCC 16.2.0, project-local CMake 4.4.5 and installed Ninja.
- Capstone 5.0.6 reused from `MegaDrive/Altered_Beast/tools/python`; no duplicate install.
- No setup scripts, global installs, system configuration changes or external ROM downloads.

From the workspace root, in Git Bash:

```bash
UCRT64_BIN=/c/msys64/ucrt64/bin bash MegaDrive/genrecomp/build-local.sh
```

Outputs are under `build/local/`: the static libraries, `genrecomp_ref.exe`, `genrecomp_test_runtime.exe`, `genrecomp_test_asl.exe`, and `genrecomp_minimal.exe`, with local runtime DLLs.

The local build fix removes `SDL2::SDL2main` from targets whose sources define ordinary C `main()`. MinGW otherwise fails to link with an unresolved `SDL_main`. `platform_init()` calls `SDL_SetMainReady()` explicitly. The standalone minimal example has the same link fix.

## What actually passed

1. All native targets built.
2. CTest: 13/13 passed, including the upstream runtime check, the independent ASL oracle (9,659,548 comparisons), directed ABCD/DIVS arithmetic regressions, isolated dispatch/RTS success paths and nine fatal-dispatch subprocess tests. This is not a full CPU conformance suite. The old RTS helpers in `tests/test_runtime.c` remain uncalled; the new isolated dispatcher test exercises those continuation scenarios.
3. Python synthetic analyser self-check passed in the earlier evaluation. The generator suite now passes nine tests, including unsupported forms, contextual diagnostics, CLI failure, preservation of previous output, unresolved static calls, absolute-short addressing, BCD temporaries/A7 and division brief-extension decoding.
4. The **interpreter-backed reference runner** completed 120 headless frames of our original `Framework/build/hello.bin`.
5. The generator produced 16 C functions for that ROM, with no TODO markers. The generated C compiled. Function count includes heuristic discoveries and is not a claim that every inferred function is genuine code.
6. `tools/evaluation/framework_main.c` ran that generated C through the dispatcher for 120 frames, **without running the 68000 interpreter**. It is a fixture-specific host, not a finished generic title launcher. The Framework frame counter advanced (117 at the 120th presentation).
7. At checkpoint 119 (the 120th presentation), its VDP registers, CRAM, VSRAM and VRAM matched the reference runner byte-for-byte. Combined VDP-state SHA-256: `cc8ae23d3ee178c56c8646e0f09e3740aa19c93e518bf16b56c3f79e4cda01e1`.
8. Work RAM differed in six bytes: one frame-counter byte (`$FF0003`, reference 107 vs recomp 117) and five bytes near the top of the stack. This is **not** full state/behaviour equivalence. Startup timing and comparison-point alignment need investigation for a rigorous harness.

No commercial game has been recompiled or validated in this evaluation. Audio fidelity and graphical correctness beyond state equality have not been verified.

## Reproducing the Framework probe

All commands below run from the workspace root. Keep generated code and snapshots in ignored build/scratch directories.

```bash
export PATH="/c/msys64/ucrt64/bin:$PATH"  # invoking shell only
export PYTHONPATH="$(pwd -W)/MegaDrive/Altered_Beast/tools/python"
python MegaDrive/genrecomp/tools/recompiler/test_analyze.py
python MegaDrive/genrecomp/tools/recompiler/test_generate.py
python MegaDrive/genrecomp/tools/recompiler/generate.py \
    MegaDrive/Framework/build/hello.bin -o MegaDrive/genrecomp/build/hello-recomp

gcc -O2 -std=c17 -I MegaDrive/genrecomp/include \
    -I MegaDrive/genrecomp/build/hello-recomp \
    MegaDrive/genrecomp/tools/evaluation/framework_main.c \
    MegaDrive/genrecomp/build/hello-recomp/*.c \
    MegaDrive/genrecomp/build/local/libgenrecomp.a \
    MegaDrive/genrecomp/build/local/libgenplusgx_hw.a \
    -lSDL2 -lm -o MegaDrive/genrecomp/build/local/framework-hello-recomp.exe

mkdir -p Scratch/genrecomp-ref Scratch/genrecomp-recompiled
MegaDrive/genrecomp/build/local/genrecomp_ref.exe --headless --frames 120 \
    --ram-dump Scratch/genrecomp-ref:119 MegaDrive/Framework/build/hello.bin
MegaDrive/genrecomp/build/local/framework-hello-recomp.exe --headless --frames 120 \
    --ram-dump Scratch/genrecomp-recompiled:119 MegaDrive/Framework/build/hello.bin
```

Dump files contain work RAM (65536 bytes), VDP registers (32), CRAM (128), VSRAM (128), then VRAM (65536). RAM uses GPGX's byte-swapped layout; byte addresses are XORed with 1 on little-endian hosts. Dump directories must already exist; failed opens are silently ignored upstream.

## Assessment and next steps

**A useful, functioning starting point, not a universal converter.** The main CPU logic becomes C; GPGX still emulates the hardware and Z80. The runtime does not provide a 68000 interpreter fallback for missing translated functions.

Important limitations found in source/docs:
- Unsupported instructions/addressing forms now fail generation with address/opcode diagnostics, before modifying existing output. Empty/missing instruction records and unresolved static ROM targets also fail. This detects unsupported code, not mistranslation of supposedly supported code: semantic coverage is still required.
- Indirect branches and dispatch tables still need title-specific seeds/configuration. RAM-resident code needs special handling; Altered Beast's DMA routines run at `$FFF200`/`$FFF214` after copying from ROM, so it is not a zero-configuration target.
- Timing is estimated from bus accesses, not actual instruction execution. DMA completes instantly, frames render at their end, and level-4 H-interrupts are not generated. Raster-sensitive behaviour needs work.
- The function table holds 4096 entries. A full table, null registration, missing dispatch target, unresolved rewritten RTS continuation or exhausted shadow stack now terminates with target/register/call-stack diagnostics. The former task-switch RTS fallback is intentionally removed; affected titles need proper continuation entries.
- The 68000 macro layer is not comprehensively verified. For example, division-by-zero does not raise the real exception. ASL's previously observed overflow defect has been fixed and tested only within the documented pilot's scope.
- The reference runner is a good baseline but shares GPGX with the runtime. Keep BlastEm as an independent check.
- The minimal example is a lifecycle sketch, not a ready-made per-title host. Use the working title projects and `docs/recomp-runtime.md` when adding a real game.

A subsequent SingleStepTests pilot confirmed an ASL V-flag defect: 1727 of 1890 selected word cases failed when ASL was translated as LSL. The arithmetic fix passes 2500 byte, 1890 word-register and 2500 long vectors, plus 233 ADD.w controls. A deeper review additionally fixed ASL memory effective-address side effects/sign extension and Capstone's misdecoding of some 68000 indexed extensions. All 331 ordinary memory cases now pass, comparing registers, CCR, effective addresses and the written word. The 279 address-error cases remain explicitly untested; PC/prefetch and cycle behaviour are not verified. See `../../Tools/megadrive-toolkit/68K-VALIDATION.md` for the runners, independent oracle and negative control. A fresh Hello regeneration/recompile retained the same VDP-state match and six RAM-byte differences.

The fail-fast change was build/tested once, then Hello was freshly regenerated/compiled and completed a 120-frame smoke run (counter 117). No reference/state comparison was repeated for that change.

CPU-first expansion now passes all 2500 ABCD vectors (1256 register, 1244 memory) and all 1518 ordinary DIVS vectors through a new isolated sparse bus; 982 DIVS address-error exceptions remain skipped. Fixes cover invalid-digit ABCD carry, a generated BCD source-variable collision, A7 byte predecrement, shared absolute-short sign extension, DIVU/DIVS brief indexed decoding, and signed-division/remainder-packing host UB. The vector comparison deliberately excludes undefined ABCD N/V and DIVS-overflow N/Z flags and reports those differences separately. Together with the older selected ADD/ASL vectors, 11,472 architectural cases pass. See the toolkit validation document for commands and exact exclusions. No graphical test was used for this CPU batch.

Best next work: continue CPU-only instruction-family/addressing coverage, then exceptions and control flow. CPU correctness comes before VDP glitch investigation or per-title game work. The Framework probe can later become a repeatable differential integration test. Do not replace the hardware backend with Tilengine or rewrite into C# before establishing a working C recompilation.

The toolkit is MIT, but its GPGX dependency restricts commercial use. Original game rights remain separate. See `NOTICE` and the dependency licences before redistribution.
