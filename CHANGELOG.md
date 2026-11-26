# Changelog

All notable changes to genrecomp. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer](https://semver.org/).

## [Unreleased]

### Added
- `--headless`, `--record out.mp4`, `--frames N`, `--press F:BTN[:LEN]` and
  `--ram-dump DIR[:N]` for every title via `platform_parse_args()`. (#2)
- `genrecomp_ref`: the reference runner, which plays a ROM on GPGX's 68K
  interpreter with the same flags, as ground truth to diff a recomp against. (#2)
- `func_table_dump_stack()`: a shadow call stack of 68K addresses. (#2)
- Scanline clock: bus accesses advance time, each line runs the Z80, VBlank
  calls an optional title callback, and each frame mixes audio. (#3)
- `func_table_tail()`: a tail-jump trampoline, so looping JMP/BRA chains don't
  grow the C stack. (#4)
- `tests/test_runtime.c`, run by `ctest`. (#1, #4)
- `docs/recomp-runtime.md`, `NOTICE`, `CONTRIBUTING.md`, `ROADMAP.md`, CI,
  and `Setup.cmd` / `setup.sh`. (#5)
- `func_table_jsr` / `func_table_rts`: calls push real return addresses and
  RTS follows the 68K stack, including into pushed continuations. (#6)
- `recomp_m68k_interrupt` / `genrecomp_vblank_irq`: interrupts with the
  full context restored, SR masking and VDP IE0. (#6)
- `tools/recompiler/`: the shared 68K recompiler (from Pigskin's generator)
  with per-title `recomp.json`, compiled-switch recognition, overlap
  resolution, PC-relative call following, and CMPM/MOVEP/CHK/BCD
  translation; `docs/recompiler.md`. (#7)
- `M68K_ABCD`, `M68K_SBCD`, `M68K_NBCD`. (#7)
- `GENRECOMP_WATCH=<addr>`: log every write to an address with the call
  stack. (#7)
- `func_table_enter()`: the reset/top-level activation. It never returns, and
  every RTS/RTR/RTE without a JSR/BSR frame follows the guest stack.
- `func_table_call_interrupt()` (runtime-internal): the activation used by
  `recomp_m68k_interrupt` and `recomp_m68k_exception`; only an RTE at its
  entry A7 returns to the adapter.
- `tests/test_return_ownership.c` and generator-level ROM regression tests for
  return ownership.

### Changed
- Return ownership is decided by one exact anchor per dispatch activation (a
  24-bit stack slot plus supervisor/user bank), not by whether the activation
  has a JSR/BSR frame. Only a pop that consumes an anchor returns to C code.
  Any other RTS/RTR/RTE is a guest transfer in the current activation, and one
  that consumes an older activation's anchor unwinds to it.
- `func_table_call()` now returns to the host only on an RTS/RTR or RTE at its
  entry A7 (or one that unwinds to it), not on any RTS/RTE without a JSR/BSR
  frame. Code that never returns, such as the reset entry, should be started
  with `func_table_enter()`.
- RTE in a JSR/BSR subroutine is no longer refused outright: it can return to
  the caller with a new SR, unwind to a handler's anchor or transfer.
- A synchronous exception handler that moves its frame to a lower or other-bank
  stack before RTE is now a transfer inside the handler (normally fatal) instead
  of returning to the exception adapter.
- New fatal paths:
  - `RTS return word straddles the host call's entry stack`
  - `RTS popped the interrupt/exception entry stack` (the running handler) and
    `RTS popped an interrupt/exception entry stack` (an older one)
  - `RTE frame straddles the host call's entry stack`, `... the exception entry
    stack`, and `RTE does not match the interrupt entry stack`
  - `unresolved RTE continuation`, `RTE would unwind across a native barrier`
    and `... a pending vector-3 frame`
  - `RTE executed in user mode`, `odd RTE stack` and `odd RTE continuation` on
    the new popping path
  - `vector-3 RTE outside the activation that owns the frame`
  - `top-level activation returned to the host`
  - `unresolved RTS continuation` now also applies to activations without a
    JSR/BSR frame, which used to drop the popped word and return
- Three fail-closed CTests are still fatal but expect new diagnostics and read
  counts, replacing `RTE in a JSR/BSR subroutine activation`:
  `address_error_rte_sub`, `address_error_rte_wrong_frame` and
  `sync_exception_rte_in_subroutine`.

### Fixed
- Continuations pushed by reset, host-called or handler code were dropped, and
  every RTE outside a subroutine or vector-3 owner was treated as a plain
  return.
- 8/16-bit ALU macros cleared the upper bits of the destination register. (#1)
- Large VDP DMAs never completed, and the VDP dropped writes behind them. (#3)
- Stale FIFO timestamps and unmapped accesses skipped hundreds of frames. (#3)
- No controller input reached games: `input.system` was set after
  `system_init()`. (#3)
- Mid-frame H32/H40 switches were ignored. (#3)
- Stale pixels were left at the right edge after switching from H40 to H32. (#5)
- Interrupts clobbered the interrupted code's flags and ran while masked. (#6)

### Removed
- Unused VDP/YM2612/PSG/Z80 wrapper modules, the debug framework and its
  GDB "stub" (which only printed), the debug runner, and the unused ymfm
  submodule. (#5)
- `io_read`, `io_write`, `genrecomp_io_init` and `genrecomp_io_shutdown`.
  Recompiled code reaches the I/O chip through the bus. (#5)

## Initial implementation - 2026-03-15 (untagged)

M68K CPU context, bus over the GPGX memory map, function table, SDL2
platform layer.
