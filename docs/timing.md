# Timing validation

The timed recompiler is still opt-in. It models **nominal instruction totals** for supported forms, not a full physical 68000 bus schedule. A few absolute-long MOVE forms charge the leading fetch time before the operand; most leftover cycles are charged at the end. Neither this nor GPGX's interpreter puts every fetch or operand beat at its hardware time. In particular, do not treat a trace match against GPGX as console conformance.

## Capture a trace

- Generate a native title with `--trace-timing` to include instruction markers. Separately, use `--instrument-timing` to enable nominal timing, or `--require-timing` to reject translations with missing nominal rules (and enable call/return timing). Neither timing flag is needed to trace legacy timing.
- Set `GENRECOMP_TIMING_TRACE` to an output filename and run either the native title or `genrecomp_ref` as usual. Tracing is off when unset. The file is overwritten, so use a fresh path per capture. For example:

  ```bash
  GENRECOMP_TIMING_TRACE=reference.jsonl GENRECOMP_TIMING_TRACE_LIMIT=12000 \
    build/genrecomp_ref --headless --frames 1 rom.bin
  ```

`GENRECOMP_TIMING_TRACE_LIMIT` defaults to 1,000,000 records. A limit footer means the capture is a bounded prefix; the emulator continues normally. The [schema](../include/genrecomp/timing_trace.h) lists which observations each side can produce. IRQ line/acknowledge observations in the reference require a linker with `--wrap`. Raw timestamps are master-clock counts and are rebased across frames. `line`/`hclk` describe the backend's current line and time relative to it; they are not hardware H/V port reads. The latter are recorded as bus events at `$C00008`.

`tools/validation/compare_timing.py REF.jsonl NATIVE.jsonl` reports the source lines and records for the first difference. Filter to shared `--events` if either capture says some events are unavailable. Useful options:

- `--start-pc 0x... --stop-pc 0x... --relative` compares a bounded guest execution window against a common initial event without assuming both schedulers start in the same raster phase.
- `--events insn --ignore-refresh` compares nominal CPU timing, subtracting only separately recorded reference `cpu_wait` refresh events. Do **not** subtract refresh when checking elapsed console time.
- `--phase` compares `line` and `hclk`; `--ignore-ticks` compares event identity/order only. The reference normally charges an instruction as a whole, so multiple operand beats can share a tick.

Trace exit codes are 0 for selected agreement, 1 for a divergence and 2 for an invalid input/window. Agreement under a filter is not proof of agreement on other events. Clock-driven callbacks and interrupts restore caller PC attribution on the native side. Exception and adapter paths, and native titles not built with instruction markers, do not establish a precise faulting PC for every bus event.

## Standalone H/V ROM

The builder emits an original ROM, not a redistributed game or emulator ROM. It unlocks TMSS where required, selects blanked H32 Mode 5, runs the 152-cycle register-only loop, and records eight V-counter changes with the sampled H bytes in work RAM. Pass `--pal --h40` to the builder for the PAL/H40 variant, in a separate directory. The ROM can also be loaded on a console. It's a probe, not a pass/fail specification for a particular VDP revision.

From the repository root, using the normal patched Capstone environment:

```bash
p=build/timing-probe
python tools/validation/make_timing_rom.py "$p"
python tools/recompiler/generate.py "$p/timing-hv.bin" -c "$p/recomp.json" -o "$p/legacy" --trace-timing
python tools/recompiler/generate.py "$p/timing-hv.bin" -c "$p/recomp.json" -o "$p/timed" --trace-timing --require-timing
cmake -S . -B build -DGENRECOMP_TIMING_PROBE_DIR="$p"
cmake --build build --config Release
python tools/validation/run_timing_probe.py "$p" --reference build/genrecomp_ref \
  --legacy build/genrecomp_timing_legacy --timed build/genrecomp_timing_timed --verify-repeat
```

Use the appropriate executable paths for the build configuration (e.g. `.exe` on Windows and `build/Release/` for a Visual Studio Release build). Each run leaves traces, console logs and RAM dumps in a fresh `run-*` subdirectory. It requires the expected loop output and all eight H/V samples, checks each of the 23 loop instruction markers against the interpreter, and requires the timing-off negative control to diverge. It also checks the timed absolute-long H/V read completes 84 master clocks into the instruction, which runs for 112 in total. It reports H/V values separately without demanding a match. In the UCRT64 baseline the reference charged **1,078 master clocks**, of which **14** were a bus-refresh wait; the recompiled loop charged **1,064** with timing on and **0** with timing off. That accounts for the nominal loop, not the hardware wait or the H/V differences.

The runner checks that all three builds enter the first instruction at the same tick and raster phase. The runtime reuses the reset vectors already fetched by GPGX instead of charging four extra bus beats (112 master clocks). In both regional probes that correction puts the initial timed read back on the reference's V line. The reference still samples at instruction start, while the timed runtime samples after the operand beat. Two 14-clock refresh waits in the reference make the measured gap **56 master clocks** rather than 84: NTSC `$9F7C` at hclk 3256 versus `$9F7F` at 3312; PAL `$849A` at 3258 versus `$849E` at 3314. The bus test checks these counter words at fixed phases, including reads whose operand beat crosses the line boundary. Later polling samples still differ because the loops sample at different phases. Don't apply a constant H-counter offset or use refresh-normalized timestamps for this comparison.

For a separate nominal timing-table check, run `python tools/validation/check_cpu_timing.py --tests PATH` with the pinned [SingleStepTests data](cpu-validation.md#external-instruction-vectors) for `MOVE.b`, `MOVE.w`, `MOVE.l`, `LEA` and `EOR.w`. This compares the tables to **non-faulting** instruction durations and, for the timed absolute-long MOVE subset, the start offsets of the operand beats. It reports unmodelled and address-error vectors separately.

## Opt-in VDP timing

Call `bus_set_dma_line_timing(true)` to let 68000-source DMA stall the guest CPU while the bus scheduler advances the VDP, Z80 and audio clocks. DMA fill and copy also use the line scheduler: they keep the CPU running and expose the VDP busy flag until the scheduled end. The default still drains transfers without accounting for their full elapsed time. Active display uses GPGX's per-line transfer budget; VBlank uses a single batch through the start of the last blanking line. The bridge temporarily translates VBlank-relative timestamps for the backend, then restores the runtime's clock origin.

`ctest --test-dir build -R dma_timing --output-on-failure` checks the legacy control, active and blanking budgets, wrapping into a new frame, deferred callbacks, final VRAM and fill/copy compatibility. The line model is not slot scheduling: a batch's data becomes visible at batch start, and Z80 contention is not yet qualified.

`bus_set_fifo_timing(true)` makes the scheduler account for line crossings before a stalled 68000 data-port write returns. Both modes use GPGX's existing FIFO slot table and charge the same stall; the default catches up at the next clock tick. The `bus_timing` test checks H32 and H40 with four unstalled writes followed by a stall on the current line and another that crosses into the next. Runtime traces record `cpu_wait` with `src: "vdp_fifo"` at the **end** of each observed wait, even when this option is off. This does not delay VRAM/CRAM visibility until a FIFO entry drains or implement exact mid-line rendering.

Set `GENRECOMP_VDP_TIMING=1` when launching a recomp to enable both options. For a repeatable comparison, run the H/V fixture steps above in a separate directory and add `--vdp-burst` to the builder. It prepends an active-display 32-word ROM-to-VRAM DMA and 12 CPU data writes. The runner automatically adds an opt-in capture, checks for the multi-line DMA stall and positive FIFO waits, and reports the interpreter's trigger-instruction duration separately:

| Region / width | VDP timing off | VDP timing on | GPGX reference | Runtime FIFO waits (on) |
| --- | ---: | ---: | ---: | ---: |
| NTSC / H32 | 388 mclk | 14,068 mclk | 14,012 mclk | 7 / 1,696 mclk |
| PAL / H40 | 386 mclk | 12,546 mclk | 12,504 mclk | 5 / 1,406 mclk |

All runtime columns use timed 68000 instructions. The reference trace does not separately expose FIFO waits; the DMA durations include the command instruction itself. These are integration measurements, not console baselines.

Use `--local-dma` instead of `--vdp-burst` for an active-display VRAM fill and copy probe. It checks that first status reads report busy with VDP timing on and clear with it off, that the CPU can poll while the transfers run, and that the final fill and copy byte patterns match the reference. In NTSC/H32 the option changed trigger-to-done times from 588/588 to **10,822/41,524** mclk (reference 10,976/41,412); in PAL/H40 the timed results were **9,870/37,002** mclk (reference 9,786/37,058). These totals include software polling.

## Experimental DMA slot visibility

Build with `-DGENRECOMP_BUILD_DMA_SLOTS=ON`, then set `GENRECOMP_DMA_SLOTS=1` when launching the recomp. This includes line timing and FIFO stall accounting. It replaces eager batches for 68000-started **VRAM fill and copy**, and for standard Mega Drive **68000-source ROM/RAM DMA**. The adapter hooks a build-directory copy of the pinned GPGX source; the submodule is unchanged and the reference never installs the hook.

- In active display, fill bytes become visible on individual GPGX H32/H40 table slots after two startup accesses. The initial CPU data-port seed word still uses the existing write path.
- A copy latches the source byte on one access and writes the destination on the next. The latch survives scanline and frame boundaries. The CPU can continue running and the busy flag lasts through the final destination write.
- Blanking slots are evenly distributed from the GPGX line budget, not a measured blanking slot table. DMA starts by the Z80, CRAM/VSRAM fill, I/O sources, SVP and Mega CD remain on existing paths. Z80 scheduling is still scanline-based and does not order every bus transaction against VDP slots.

For 68000-source transfers, the CPU is held through the last slot. VRAM words use two accesses; CRAM and VSRAM words use one. Source data is sampled at the word commit, not on a separate cartridge-bus phase. Earlier FIFO writes retain their ordering. The `--vdp-burst` ROM with `--verify-cpu-dma --verify-repeat` checks the final 32-word payload and the separate `vdp_dma68k` wait event. Measured trigger-instruction durations were 13,698 mclk in NTSC/H32 and 12,490 in PAL/H40, compared with 14,012 and 12,504 in GPGX's line-batch model.

The native `dma_timing` test checks bytes immediately before and at slot boundaries, including a copy whose source changes after the read slot. Use `--verify-slots --verify-repeat` with the `--local-dma` ROM to also compare busy polling and final bytes. The observed slot-mode fill/copy times were 11,060/41,048 mclk (NTSC/H32) and 9,870/36,764 mclk (PAL/H40). GPGX uses batches and is not the oracle for individual slot timestamps.

## Experimental FIFO data visibility

With the same slot-enabled build, set `GENRECOMP_FIFO_VISIBILITY=1` to defer active-display Mode 5 writes to VRAM, CRAM and VSRAM. GPGX still computes FIFO status and CPU stalls. The data word, destination and address increment are recorded at acceptance, but the memory, palette and sprite-cache effects happen at the scheduled drain slot. The test checks VRAM byte swapping, CRAM and VSRAM writes, and a full-FIFO stall across a scanline.

Run the `--vdp-burst` ROM with `--verify-fifo --verify-repeat`. Runtime `fifo_commit` records have both `slot_tick` (the modeled drain time) and `tick` (when the CPU-driven scheduler observed it, which can be later). Both NTSC/H32 and PAL/H40 probes produce 12 ordered commits with the expected final bytes. The reference does not expose FIFO commit events.

This does not implement VDP read-side FIFO waits, FIFO arbitration with DMA or the Z80, or new mid-line rendering. Ordinary blanking writes and fill seed writes keep the eager path. Where the modes meet, pending writes flush before DMA or another eager data write so writes are not reordered; those flushes are not slot-timed.

## Z80 contention during slotted DMA

For slotted 68000-source DMA, the backend now checks that a Z80 banked or VDP access actually falls after the DMA command before applying its DMA wait. A request inside the window retains the existing GPGX behavior: it parks the Z80 through successive scanlines and releases it when the last DMA word commits. Requests before the command still pay the ordinary Z80 shared-bus cost, but not the DMA wait.

The native `dma_timing` test uses real Z80 instructions to issue two cartridge-bank reads on either side of the trigger, then checks that a mailbox write waits until release. For a trace, run `genrecomp_test_dma_timing --z80-contention-trace` with `GENRECOMP_TIMING_TRACE` set. In the H40 fixture, the DMA command lands at tick 34,520, the in-window request at 34,635 parks at the line deadline 37,620, and the final word releases the CPU at 45,280. `z80_dma_wait` distinguishes the request timestamp from that line deadline and the later observation tick. The backend still executes the stalled read handler immediately and advances the Z80 by scanline, so these results do not establish per-cycle arbitration, data ordering within the line, or measured hardware wait states.

## Streets of Rage 2 checkpoint

The stock USA ROM ran scripted Stage 1 inputs as Axel and Blaze. The opt-in
recompiler config used for the native replay smoke tests is:

```json
{
  "code_ranges": [],
  "dispatch_tables": true,
  "dispatch_counts": {"017864": 9, "021FF8": 7, "02204E": 6, "022102": 7, "022F94": 7}
}
```

The four counts starting at `$021FF8` and above bound branch-slot arrays whose
ends cannot be inferred safely. With these counts, all 50 indirect sites resolve.

When the inputs are aligned to the end of the scripted walk-in, sampled player position, state,
health, score and enemy spawn/despawn events match GPGX over 2,402 samples per
character. The legacy frame captures match at 769/801 (Axel) and 766/801 (Blaze).
This is a bounded gameplay comparison, not full-game, audio or hardware validation.

In a separate no-input startup check, the first intro transition occurs at
presented frame 156 in GPGX, 35 in legacy native, and 153 in native with
`--instrument-timing --instrument-call-timing`. Enabling VDP timing alone leaves
it at 35. The flags cover most of the startup offset, not all CPU timings.

The timed full-frame renderer can draw before the VBlank ISR updates the VDP.
`bus_insn_drain()` delivers the callback with IRQs deferred; the callback requests
IRQ6 and calls `genrecomp_end_frame()` before the queued IRQ runs. In a 301-frame
Axel probe, all 187 mismatched timed captures had IRQ6 still pending at draw time.
A scratch host that drew after normal IRQ6 service improved exact RGB matches
from 114/301 to 292/301 (legacy: 291/301), with identical event traces between the
two timed runs. This was a proof of ordering, not a runtime fix. Do not force IRQ
service early or apply a fixed shift to this path: some frames already service
IRQ6 before drawing.

Scanline capture has a separate labeling difference: it captures the active frame
that just ended, while the reference host associates its capture with the VBlank
that preceded that frame. Comparing the correct neighbors yielded 296/300 timed
scanline matches. That offset is for comparing captures, not shifting guest input.

## Overdrive checkpoint

At `9faec02`, the PAL hardware build of *Overdrive* and PAL *Overdrive 2* both ran 600 reference frames and produced repeatable bounded traces. Neither produced a native build. The initial decode overlaps were `$000242` and `$0003E6`, respectively. *Overdrive 2* also uses the SSF mapper; its bank-switching support is deferred.

On the original hardware V1.1 ROM (3,946,282 bytes, SHA-256
`8c093b911a154d0fc8767724ca2bca16ed4c3383c2115b3fe366c471b6015f70`), referenced-table and
`LINK` prologue filtering remove the false roots at `$000242` and `$14D7C2`.
With the exact ASCII-art TRAP vectors omitted and heuristic roots scoped to the two boot entries,
the analyzer discovers `$303230` → `RTS` at `$303274` → `$303276`, then `$303276` → `RTS` at
`$303334` → `$30370A`, without seeding either target. Its 16,144 instructions include all 650
unique PCs in the bounded reference trace. This is static coverage of that trace, not native execution.
With unrestricted guesses the expanded discovery still overlaps data at `$0500EA`. Scoped generation
fails closed instead at `$FFFC00`, called from `$3A3284` and `$3A3470`. The demo constructs the
RAM routine from ROM code, variable NOP padding and a patched displacement (`$3A31EA`–`$3A323E`);
it is not a byte-identical copy that the current `ram_code` guard can declare. There is still no
native/reference timing comparison.

## Next hardware milestones

1. Expand timing to more opcodes, starting with data-dependent shifts and multiply/divide. Then validate placement of fetch, operand, dummy and stack beats, with bus-refresh waits kept distinct from nominal CPU cycles.
2. Measure the H/V transitions and split IRQ assertion from acceptance on a common device timeline. Model real IRQ entry and stack-frame return, plus shared Z80 bus waits. The existing IRQ adapter and scanline scheduling do not implement these timings.
3. Verify VDP waits against ROMs and hardware, schedule individual transfer slots, and validate mid-line visibility. The ignored `test_roms/` directory may contain `VDPFIFOTesting`, `Direct-Color-DMA`, `vctest` and `cram flicker`; they are not required for CI.
4. Qualify the original hardware build of *Overdrive*, then *Overdrive 2* in PAL/50 Hz. Compare GPGX for integration; use BlastEm as a second emulator and a named hardware revision for claims about the console. Capture actual mid-line effects and audio, not just boot or framebuffer output at the end of a frame. See [Kabuto's hardware notes](https://plutiedev.com/mirror/kabuto-hardware-notes) for DMA/FIFO contention and board-specific effects.
