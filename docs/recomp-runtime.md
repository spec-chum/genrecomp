# Running recompiled code on GPGX hardware

Recompiled 68K code never runs `m68k_run()` or `system_frame_gen()`, but every
piece of Genesis Plus GX hardware it talks to was written assuming both do. This
file is the list of places where that assumption broke a real title, what
genrecomp does instead, and where the code is. The original workarounds were
found on Pigskin Footbrawl (sp00nznet/pigskin) by diffing against the reference
runner.

## The clock (`src/bus.c`, `bus_tick_cycles`)

Each bus access adds 28 master cycles to `m68k.cycles` (about one 68K memory
cycle). Whenever a scanline's worth (3420) has accumulated, the line advances,
mirroring `system_frame_gen()`:

- the Z80 runs to the end of the line (`z80_run`), so a sound driver drains the
  68K's mailbox and plays;
- at the first VBlank line the VBlank flag is set, the Z80 IRQ is raised for
  one line, and the recomp's VBlank callback is queued for delivery;
- the VDP H-interrupt counter advances at scanline boundaries and can latch a
  level-4 request;
- at the end of the frame the sound chips are mixed (`audio_update`) and every
  counter is rebased: `m68k.cycles`, `Z80.cycles`, `mcycles_vdp`,
  `dma_endCycles`, `fifo_cycles[]`, and `input_end_frame()`.

**Clock advance is separate from guest delivery.** The line loop (`bus_account_lines`) runs on
every bus clock advance, including the accesses guest code makes inside a VBlank callback or IRQ
handler, so `m68k.cycles` never runs more than a line ahead of `mcycles_vdp` and the FM/PSG buffers
are flushed once per frame. A VBlank callback can raise level 6 before the clock
delivers an HInt on the same scanline boundary. Delivery runs outside the
accounting loop, at an instruction boundary or a bus tick outside a protected
instruction. The clock never starts a delivery while another one is running
(`s_delivering` or `s_insn_draining`). Those guards cover clock-driven delivery only:
an explicit `recomp_m68k_interrupt()` call made by an untimed callback (for example
through `genrecomp_vblank_irq()`) keeps its legacy behaviour. A VBlank that crosses
while delivery is blocked by a guest instruction, a callback or IRQ already running,
or an exception-frame critical section is queued and coalesced. Any number of crossings
produces one callback, delivered at the first boundary or bus tick that allows it.
The clock never nests it and the extra crossings are not replayed. A callback
spanning several frames therefore sees the hardware clock, frame flushes and rebases happen underneath it.
Previously the loop was skipped while a callback ran: a long Z80 upload from VBlank (Altered Beast, on
Start) left `m68k.cycles` 154 lines ahead, and the next YM2612 sync asked `fm_buffer` for 619 samples with
524 slots left.

Rebasing, not zeroing, matters: GPGX stores absolute timestamps. A stale
`fifo_cycles[]` entry made one VDP data write stall the CPU "until" a timestamp
hundreds of lines ahead, and hundreds of frames went by inside that one write.

**Time never runs backwards.** An access to an unmapped address makes GPGX
"lock up" the CPU with `m68k.cycles = m68k.cycle_end`, which is 0 here.
`cycles - mcycles_vdp` is unsigned, so it wrapped and the line loop raced
through thousands of frames. The tick clamps and warns once per occurrence:

```
bus: cycle counter went backwards (last access $BC8F08) -- unmapped access?
```

That warning means the recompiled code built a bad pointer; real hardware would
hang there. Chase it with the reference runner.

### Default instruction-boundary delivery

Generated bus-accessing instructions defer guest callbacks and IRQs until the
instruction completes. Stack operations, SR writes that unmask an IRQ, and returns
from synchronous exceptions also have delivery boundaries. An IRQ raised between
two beats of a read-modify-write therefore sees the completed write. A pending IRQ
unmasked by a handler's `RTE` can run before an inline continuation or a retried
privileged instruction. An address fault clears the deferral flag and protects
its own exception-frame traffic separately.

This changes delivery, not time accounting: the default clock still advances on
bus accesses and does not charge nominal cycles to register-only instructions.
The IRQ handler still runs through the legacy adapter described below.

### Opt-in instruction clock pilot

`bus_insn_begin(logical_pc)` and `bus_insn_end(next_logical_pc, extra_cpu_cycles)`
let a caller bracket a complete instruction. Existing data beats still cost four
CPU cycles; the caller supplies only the remaining cycles (seven master clocks
per CPU cycle). VBlank accounting continues during the instruction, but the
callback and eligible IRQs run at a boundary. An address error abandons the
interval without charging completion cycles; earlier data beats still count.

The generator emits these cycle-accounting brackets only with opt-in timing flags.
`--instrument-timing` covers general MOVE (not MOVEA or special-register moves),
LEA, MOVEQ, ADDQ.W #imm,Dn, DBRA, Bcc.B/.W and BRA.B/.W, ANDI.B/.W #imm,Dn,
EOR.W Dn,Dn, CLR.W (An)+ (12 cycles), CMPA.L #imm,An (14), and ADD.W (An)+,Dn
(8 cycles, including the existing word-read beat). Taken Bcc costs 10 CPU cycles;
not taken costs 8 (byte) or 12 (word). CLR on memory is emitted as a write only; the
real 68000 also does a dummy read first, so its 4 cycles are charged as time, not as an access.
Both paths close the interval with the full logical PC before transferring control.
`--instrument-call-timing` brackets JSR (xxx).L (20 CPU cycles), BSR.B/.W (18) and RTS (16)
through `func_table_jsr_timed` / `func_table_rts_timed`. Each uses two existing 16-bit stack
beats (8 cycles), so only 12 / 10 / 8 further cycles are charged at the interval end. Other
JSR/BSR forms (abs.w, PC-relative, register-indirect) and RTR use default deferral
without a nominal timing rule. The timed intervals close at the stack-operation
boundary, not at the end of the generated statement:

- A call closes after the full return longword is pushed and A7 updated, before the callee's
  dispatch frame exists. A queued callback or IRQ sees the finished push and the raw 32-bit
  target as the boundary PC; no callee code has run.
- A return closes after the full longword is popped and A7 updated, before any dispatch state
  changes (queued work may run guest code through `dispatch_call`, which rewrites the tail and
  return-bias state). The boundary PC is the raw popped word, for an inline resume, a rebased
  alias and a redirected dispatch alike. An unresolved continuation still fails closed first.

Callback and IRQ vector-fetch clocks are charged outside the instruction totals. The pilot does
not implement instruction fetch timing, hardware IRQ frames, or cycle tables for the full ISA.
Instructions without a nominal timing rule use default bus-driven accounting and
delivery deferral. Use `--require-timing` to enable both timing flags and fail
generation on missing nominal rules.
See [Timing validation](timing.md) for raw traces, the H/V fixture and timing limitations.

**Full-frame presentation caveat:** inside a timed instruction's boundary callback,
`genrecomp_vblank_irq()` can queue IRQ6 rather than run its handler synchronously.
Calling `genrecomp_end_frame()` immediately can then draw from the previous sprite
and palette state. Preserve IRQ deferral at instruction boundaries; presentation
ordering needs a separate fix with a clear outcome when IRQ6 is masked or disabled.
Scanline mode snapshots an already-completed active frame, so it has different
capture semantics. See the [SoR2 timing checkpoint](timing.md#streets-of-rage-2-checkpoint).

## DMA timing (`bus_finish_dma`)

The default drains DMA after a VDP write without advancing through the full
transfer. `GENRECOMP_VDP_TIMING=1` schedules GPGX batches instead: 68K-source DMA
stalls the CPU, while fill and copy run alongside it. The experimental slot
mode goes further for VRAM fill/copy and standard 68000-source transfers. See [VDP timing](timing.md#opt-in-vdp-timing)
for configuration, supported cases, and remaining raster limitations.

## Display width (`genrecomp_end_frame`)

GPGX defers an H32/H40 switch made during active display to the next frame
boundary inside `system_frame_gen()`. genrecomp renders the whole frame at the
end, so it takes the width from VDP register 12 at that point.

## Input (`genrecomp_load_rom`)

`input.system[]` must be set *before* `system_init()`: its `io_init()` binds the
port handlers from it. Set afterwards, both ports stay on dummy handlers and no
button ever reaches the game, in the recomp and the reference alike.

## Sized ALU macros (`include/genrecomp/m68k.h`)

`.b` and `.w` operations on a data register change only its low byte or word.
Every 8/16-bit macro used to write the full 32 bits back, so `ror.w #8,d1;
swap d1` lost d1's upper word; in Pigskin that sent a sprite-table DMA to ROM
instead of RAM and the screen went black after the SEGA logo. The macros now
merge: `(dst) = ((dst) & ~0xFFFFu) | (uint16_t)result`, which is also correct
for the sized temporaries generated for memory operands.

## CCR, SR and stack banks (`include/genrecomp/m68k.h`)

CCR writes affect only X/N/Z/V/C. The 68000 SR implements T/S/I2-I0 and CCR
(mask `0xA71F`); reserved bits read as zero. T is stored and cleared on handler
entry, but trace-exception delivery is not implemented.

A7 is canonical for the active stack. The saved `usp`/`ssp` fields can be stale
for that bank while A7 changes. An S transition saves the live A7 into the old
bank and loads the other bank; same-mode SR writes must not reload a stale SP.
Use `m68k_set_sr()` or `m68k_set_supervisor()` for transitions, not a direct S
assignment. The SR setter is an internal state operation, not a privilege check.

Generated SR writes, USP transfers and RTE check supervisor mode before operand
access. A user-mode attempt enters vector 8 with the faulting logical PC and old SR
on the supervisor stack. RTE may retry the faulting instruction inline, skip it,
or redirect to a registered entry. An unchanged user-mode frame faults again.
MOVE from SR is legal in user mode on the 68000, whereas MOVE from CCR requires a
later CPU and fails generation. MOVE to CCR consumes a word operand but changes
only the low five bits; USP moves are full-width address-register transfers and
do not change CCR. Regenerate and rebuild title code to pick up inline retry;
rebuilding the runtime library alone is insufficient.

The synchronous exception adapter saves SR before clearing T/selecting SSP. It
pops the entire supervisor frame before restoring SR, so a return to user mode
does not overwrite saved SSP with USP. An RTE that returns from the handler goes
back to that C adapter; one that does not is a guest transfer (see "Returns from
activations without a frame" below). Precise fault PCs, trace delivery and
instruction-boundary exception timing remain incomplete.

## 24-bit selection, 32-bit register values

The 68000's external bus selects only A23-A0; address-register values and
arithmetic are not globally truncated. The bus accepts full 32-bit effective
addresses and masks each byte/word beat. Long accesses can therefore cross
`$FFFFFF` into `$000000`. LEA/PEA, A7 and saved stack-bank values retain all
32 bits. Absolute-short `$8000.w` is `$FFFF8000` internally, selecting `$FF8000`.

Every dispatcher API uses a canonical low-24-bit key. Registering an upper-byte
alias replaces the same entry instead of allocating another slot. Lookup,
direct/indirect calls, tail jumps, expected returns and redirected RTS targets
agree on this selection; zero and bit 0 are not discarded. JSR still writes the
full 32-bit supplied return word and adjusts A7 in 32-bit arithmetic. Diagnostic
targets/shadow-stack keys are canonical, but register dumps retain raw values.

**Logical PC:** code is translated once at its physical address, but the
dispatcher tracks a bias (`raw_entry - canonical_entry`) for the running
function. PC-relative effective addresses (operands, LEA/PEA) and BSR/JSR return
words are emitted as `func_table_logical_pc(physical)` (physical + bias, 32-bit
wrap). Relative BRA/BSR/Bcc/DBcc/`(d,PC)` targets pass such a logical value and
keep the context; absolute (`JSR/JMP xxx`) and register-derived targets pass
their own raw address and replace it; redirected RTS passes the raw popped word;
a normal RTS resumes the caller at its bias plus (popped raw - expected raw), so an exact
return restores it and a same-physical alias rebases it. Relative control targets keep the
unmasked 32-bit physical sum until the bias is added. Entry, tail, interrupt/exception handler
calls and switch cases derive it from the raw target. Dispatch keys, labels and
shadow-stack entries stay canonical 24-bit. Generated transfers to odd guest PCs raise vector 3
as described in `docs/recompiler.md`. Not covered: vector-3 faults outside that matrix,
exact prefetch/exception PCs
(`g_m68k.pc` is still not maintained per instruction), executable banking, timing, and an RTE
that returns to a C adapter
(the adapter, not the dispatcher, applies the popped PC and its bias).

## Tail jumps (`src/func_table.c`, `func_table_tail`)

68K code jumps between routines with `JMP`/`BRA` and loops through such chains
indefinitely. Emitted as `func_table_call(x); return;` each jump nests a C call,
and a loop through two routines grows the native stack every iteration until the
depth guard aborts (depth 501 after ~10 seconds of Pigskin gameplay). Generated
code should emit `{ func_table_tail(x); return; }`: the dispatcher runs the
target after the current function returns, in the same C frame. Anything a game
calls directly (its entry point, its VBlank handler) must go through the
dispatcher too, or a pending tail jump is never taken: `func_table_enter` for the
reset entry, `func_table_call` for routines that return to the host.

## Calls and returns follow the 68K stack (`func_table_jsr`, `func_table_rts`)

JSR and BSR push the real return address on the 68K stack, and RTS pops it,
exactly as the hardware does. Two kinds of code depend on this:

- **Compiled C.** A C function reads its arguments at `8(a6)` after
  `link a6`, above the return address. With no address pushed, every
  argument is off by four bytes (General Chaos).
- **Code that returns somewhere it chose.** Compiled runtimes push a
  continuation and branch (`pea cont(pc); bra div; ... rts`), and assembly
  pushes a return address and jumps through a register. `func_table_jsr`
  records the address it pushed; `func_table_rts` compares what it pops. If
  they differ it continues at the popped address, as a tail jump in the same
  C frame, rather than returning to the C caller. Activations without a
  JSR/BSR frame follow the same principle through their anchor (see below).
  If the popped address isn't an entry point (a task switcher returning into another task's
  saved PC, as Pigskin does), the local runtime now stops with
  `unresolved RTS continuation` instead of inventing a plain C return. Such a
  title needs an explicit translated continuation before it can run correctly.

  **Returning to an older frame.** A callee may drop its own return word
  (`lea 4(a7),a7 ; rts`) so the RTS returns from its caller's frame. Each
  JSR/BSR frame also records the stack slot its return word was pushed to. An RTS
  that pops an older frame's slot with that frame's expected return unwinds to that
  frame, which returns to its caller once; the skipped callers never resume and
  dispatch depth drops back. A word pushed in a different slot, a rewritten or aliased
  word in the frame's own slot, and PEA/RTS continuations are not matched and keep
  the paths above. An unwind that would cross a native barrier (host, adapter, bus
  clock or interrupt delivery code) or a pending vector-3 frame is refused with a
  fatal diagnostic even if the address is also a registered entry. A timed RTS drains
  its boundary first.

  An RTS to `$000000` means the return address was overwritten: find the
  writer with `GENRECOMP_WATCH=<address>` (see the recompiler doc).

### Returns from activations without a frame

Host calls, the reset entry, interrupt handlers and synchronous exception handlers
have no pushed return word. Each activation instead has at most one **anchor**: a
stack slot compared as the bus sees it (24 bits, so `$FFFF8000` and `$00FF8000`
are the same slot) together with the stack bank (S). A JSR/BSR activation's anchor
is its return word's slot. Only a pop that consumes an anchor returns an activation
to C code. The dispatcher does not guess from address ranges, so code may move its
stack above, below or onto the other bank.

| Activation | Entry point | RTS / RTR | RTE |
|---|---|---|---|
| Host call | `func_table_call` | PC slot = anchor: return (A7 + 4, word discarded). Overlapping it: fatal. Otherwise follow the word | A7 = anchor: return, A7 and SR untouched. Overlapping it: fatal. Otherwise pop |
| Reset / top level | `func_table_enter` (never returns) | always follow | always pop |
| Legacy interrupt adapters | `recomp_m68k_interrupt`, `recomp_m68k_exception` | at, above or overlapping the entry A7: fatal. Below it, or on the other bank: follow | A7 = entry A7: return to the adapter. Overlapping it: fatal. Otherwise pop |
| Synchronous exception | `m68k_sync_exception` | at, above or overlapping the frame: fatal. Below it, or on the other bank: follow | A7 at or above the frame: return, and the adapter pops at the current A7. Overlapping from below: fatal. Otherwise pop |

"Follow" continues at the popped PC as a tail jump in the same activation. "Pop"
is the architectural RTE: read SR and PC (under the vector-3 critical section),
save SSP, apply SR (which may select USP) and continue at PC. Either way the PC
needs a registered entry, or the runtime stops with `unresolved RTS continuation`
or `unresolved RTE continuation`. "Overlapping" means the popped bytes (4 for RTS,
6 for RTE) start within one pop length of the anchor but not on it.

A pop in a younger activation can consume an older one's anchor:

- A subroutine anchor needs the matching value, as before. RTE matches it through
  the frame's PC slot (A7 + 2), so `move.w #sr,-(sp) ; rte` returns from a
  subroutine with a new SR. As with RTS, the running subroutine also returns when
  the popped PC equals its expected return, unless the slot belongs to an older
  frame.
- A host-call anchor matches on slot and bank, so a nested subroutine can
  `addq.l #4,sp ; rts` back to the host.
- RTE can unwind to an interrupt or exception handler's anchor, which covers a
  handler that leaves through a BSR'd shared exit. An RTS that consumes such an
  anchor is fatal.

Every activation other than a subroutine is an unwind barrier: younger frames may
unwind to it, never past it.

A pending vector-3 frame can be returned only by the activation that owns it;
another activation's RTE at that A7 is fatal, unless A7 is that activation's own
entry anchor (an interrupt taken after the handler skipped the extra 8 bytes).

Known limits: an interrupt handler that never returns (a soft reset by `jmp`) is
not detected and keeps clock-driven delivery blocked. A handler that moves its
stack **above** its entry A7 can pop there with RTE, but not with RTS. A
synchronous exception handler that relocates its frame to a lower or other-bank
stack and RTEs there is treated as a guest transfer, so it cannot resume inline
after the trapping instruction. Task switching works only when the resumed PC is a
registered entry, and the interrupted C frames never resume.

## Fail-fast dispatch diagnostics

Missing direct/nested/tail targets, null registrations, a full 4096-entry table,
unresolved RTS or RTE continuations, refused older-frame unwinds, pops that overlap or consume a protected
anchor, a `func_table_enter` activation that returns and the 512-frame call-depth limit print
an error and terminate with `EXIT_FAILURE`. The diagnostic includes the target,
context PC, SP, SR, D0-D7/A0-A7 and shadow call stack. The context PC is not an
exact faulting-instruction PC: generated code does not maintain it per instruction.
There is no permissive dispatch mode or interpreter fallback.

`func_table_lookup()` remains a nonfatal probe. The call APIs keep their `bool`
return type for source compatibility, but return true on success; a dispatch
failure never returns to a caller that might ignore false. Address zero is a
real tail target, not an empty-tail sentinel.

## Interrupts (`recomp_m68k_interrupt`, `genrecomp_vblank_irq`)

Generated bus instructions defer VBlank callbacks and eligible IRQs to an
instruction boundary. `recomp_m68k_interrupt` still saves and restores the whole
CPU context. It does not build a hardware interrupt frame or support task switching.
Handler entry selects SSP, clears T and raises the interrupt mask; restoration
reinstates the original mode and stack-bank state along with the rest of the context.
A masked level is held pending until delivery is allowed. Because no frame is pushed,
the handler must leave with an RTE at its entry A7 (directly or through a shared exit).
A bare RTS or a skewed RTE is fatal. `recomp_m68k_exception` does push a frame but follows the same
rule, and pops that frame itself. `genrecomp_vblank_irq()` raises level 6 only if
VDP register 1's IE0 bit is set. Titles call it from their VBlank callback
instead of calling the handler directly.

### Horizontal interrupt (level 4)

The bus uses GPGX's HInt counter and keeps a separate latch for the recompiled
CPU. On each active line, zero latches an HInt and reloads from VDP register 10.
A nonzero counter decrements.
The first VBlank line can latch one final request if the counter is zero.
Counting then pauses and the counter reloads on the last blanking line, ready
for line 0. A reload value of `$00` requests every active line, `$05` every six
lines, and `$DF` first requests at line 223 of a 224-line display. A mid-frame
`$8ADF` write takes effect at the next reload. An interval already loaded can
still expire first.

Register 0 bit 4 (IE1) gates delivery of the latched request. The latch can
coalesce underflows while IE1 is clear, while SR masks level 4, or while dispatch
is deferred. The bus selects the higher of the asserted HInt and the existing
CPU request. A level-6 or level-7 delivery leaves the HInt latch intact.
Level 4 acknowledges the latch before reading autovector 28 and uses the
existing RTE return anchor. The generator seeds discovery from the vector.
If the handler dispatches through a pointer, include its computed targets in
the title's code ranges and seed them where required.

Titles can enable `genrecomp_set_line_render(1)` to see CRAM changes made by a
handler on subsequent scanlines. GPGX can also remap the current line for a
CRAM write in its HBlank window. Interrupt scheduling is scanline-granular.
Exact HBlank IRQ phase and hardware interrupt frame timing remain deferred.

## Tooling

All take the same flags (`platform_parse_args`, `include/genrecomp/platform.h`):

| Flag | Effect |
|---|---|
| `--headless` | No window, no audio device, no frame pacing. Works over RDP. |
| `--record out.mp4` | Pipe every presented frame to ffmpeg (must be on PATH). |
| `--frames N` | Exit after N presented frames. |
| `--press F:BTN[:LEN]` | Hold `BTN` (`START`, `A+RIGHT`, ...) from frame F for LEN frames (default 6). |
| `--ram-dump DIR[:N]` | Every N frames write RAM + VDP regs/CRAM/VSRAM/VRAM to `DIR/ram_<frame>.bin`. |

`genrecomp_ref` (`tools/ref_runner/main.c`) plays the ROM on GPGX's own 68K
interpreter with the same flags. It is the ground truth:

```
genrecomp_ref --headless --frames 1600 --ram-dump ref:10 rom.gen
pigskin       --headless --frames 1600 --ram-dump rc:10  rom.gen
```

Diff the two dumps and the first frame they disagree on is where the recompiled
code went wrong. The recomp runs a little ahead of the reference (its cycle
model is approximate), so align by content, not by frame number.
`func_table_dump_stack()` prints the shadow call stack; called from the VBlank
callback it shows where the game's main thread is blocked.

`tests/test_runtime.c` checks the macro-width and tail-jump behaviour.
`tests/test_dispatch.c` checks isolated dispatch/RTS success paths and
`tests/test_return_ownership.c` the anchor, transfer, unwind and RTE rules; separate
subprocess tests require exit status 1 and the expected fatal diagnostics
(`ctest -C Release` from the build directory).
