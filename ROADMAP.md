# Roadmap

## Next

- **Fix timed full-frame presentation order.** In [SoR2](docs/timing.md#streets-of-rage-2-checkpoint), drawing after a queued VBlank ISR brings the timed build back to legacy image agreement. Preserve interrupt deferral, handle masked/disabled IRQ6 and coalesced VBlanks, and keep scanline captures separate.
- **Improve CPU/device timing.** The [timing trace and standalone H/V probe](docs/timing.md) now separate nominal instruction cycles from reference bus-refresh waits. Expand instruction coverage, validate bus/IRQ phases, and validate opt-in VDP slots and refine shared-bus contention. The Titan demos still have translation blockers before native timing comparison.
- **Hear the audio.** The Z80 and sound chips run and mix every frame, but
  nobody has listened to a windowed run yet, and `--record` writes video only.
  Add the audio track to `--record`.
- **Conformance harness (house style §9).** The reference runner is the
  ground truth. A harness should run each title's scripted input on both
  runners, compare RAM and VDP state at checkpoints, and report a pass/fail
  count in CI and in this README. The ROMs can't be redistributed, so it
  skips with a message when they are absent.
- **Fewer seeds.** General Chaos still needs ~15 hand-found entry points and one
  declared dispatch table. Base-plus-offset tables (`lea base(pc); lea
  table(pc); ...; adda; jsr (a0)`) could be recognised like compiled
  switches are.
- **Return points as entry points.** Task switchers return into another
  task's saved PC mid-function; those RTSes fall back to a plain return
  today. Making every call's return address an entry point would handle
  them, at a large cost in code size.
- **Validate title raster splits.** The runtime delivers scanline-granular
  level-4 H-interrupts, and the native suite checks a CRAM split in line-render
  mode. The patched Sonic Labyrinth Zone regression checks the effect during gameplay; extend coverage to other titles.

## Deferred

- Hardware-accurate DMA and mid-frame raster effects that depend on it. DMA
  completes immediately by default; the experimental timing modes still have limits
  (see [runtime notes](docs/recomp-runtime.md#dma-timing-bus_finish_dma)).
- Exact HBlank IRQ phase and hardware interrupt frame timing.
- Recompiling the Z80. It runs on GPGX's Z80 core; it only drives audio.
- Linux and macOS as tested platforms. CI builds on Linux; no one has
  played a title there.

## Out of scope

- A 68K interpreter fallback in title builds. The reference runner uses
  GPGX's interpreter for comparison only; titles run recompiled code only.
- Sega CD, 32X and Master System modes, although GPGX supports them.
- Commercial use. Genesis Plus GX's licence forbids it (see `NOTICE`).
