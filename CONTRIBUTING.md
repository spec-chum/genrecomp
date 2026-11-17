# Contributing to genrecomp

This is spec-chum's customised fork of sp00nznet/genrecomp. Our priority is a
reliable reverse-engineering and static-recompilation workflow, retaining useful
upstream implementations without requiring compatible defaults. See the fork
direction in [README](README.md). No game data belongs in this repository.

## Setup

Run `Setup.cmd` (Windows) or `setup.sh` (Linux), or follow Getting Started in the
[README](README.md). Validate changes with:

```
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

For recompiler changes, also run the Python analyser/generator tests. CPU fixes
should include a focused regression and report external-vector coverage/skips
where relevant. Commands, data provenance and current limitations are in
[docs/cpu-validation.md](docs/cpu-validation.md); the optional external runners
live in `tools/validation/` and do not require game data.

## What helps most

- **Try it on a new title** and report where it stops. The most useful report
  is a pair of `--record` videos, one from your recomp and one from
  `genrecomp_ref` with the same `--press` script, plus the frame where they
  diverge.
- **Fixes found on a title.** Describe the behaviour generically ("DMA longer
  than one scanline never completes"), say which title hit it, and keep
  anything title-specific in the title's repo. The runtime gets the general
  mechanism: a hook, a flag or a callback.
- **Hardware notes.** When something takes a day to work out, add it to
  `docs/recomp-runtime.md`.

## Code style

- C17. It must build with MSVC 2022; GCC and Clang are checked in CI.
- 4-space indentation. Comments explain why, not what.
- Document deliberate behaviour/default changes and retain regression coverage.
  Strict diagnostics are intentional defaults in this fork, not compatibility
  options. Avoid unrelated refactoring or divergence without a workflow benefit.
- Keep CPU fixes and their tests identifiable in focused commits when approved.
  Potential upstream contributions are optional; do not prepare PR branches or
  restructure history for hypothetical submissions.

## Game data

Never commit ROMs, dumps, generated source, RAM dumps or recordings of
copyrighted audio. Tests must run without game data, or skip with a message
that says what is missing.

## Where your code comes from

Contributions must be your own work, or come from a source whose licence is
compatible with MIT (MIT, BSD, zlib, Apache-2.0, public domain).

- **Don't port code from GPL projects.** For the Genesis that means
  BlastEm, MAME's GPL drivers, Kega-derived code, PicoDrive's GPL parts, and
  other recompilers under the GPL. Rewriting line by line doesn't change that.
  Reading one to understand the hardware is fine; carrying its code or
  structure across is not.
- **Genesis Plus GX** is a dependency, used unmodified as a submodule under
  its own non-commercial licence (see `NOTICE`). Don't copy its code into
  `src/`.
- **If something came from elsewhere, say so in the PR**, with a link, and
  keep any copyright header.
- **AI-assisted contributions are welcome**, provided a human understood and
  verified the change. If generated code looks like it reproduces an existing
  project, check where it came from before submitting it.

## Where to ask

[The sp00nznet recomp Discord](https://discord.gg/CRpzGWZFcu).

## Licence

MIT. By submitting a contribution you agree that it is released under the
same licence.
