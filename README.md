# genrecomp

A static recompiler and runtime for Sega Mega Drive / Genesis games.

Instead of emulating the 68000 CPU at runtime, `genrecomp` disassembles a ROM's 68000 machine code ahead of time and translates it into native C. That generated C is compiled and linked against `genrecomp`, which provides the rest of the console (VDP, YM2612/PSG sound, Z80, controllers, windowing, and headless recording) via [Genesis Plus GX](https://github.com/ekeeke/Genesis-Plus-GX).

This is [spec-chum's fork](https://github.com/spec-chum/genrecomp) of [sp00nznet/genrecomp](https://github.com/sp00nznet/genrecomp) (original upstream README preserved at [docs/README-upstream.md](docs/README-upstream.md)). No ROMs, game assets, or generated game source are included in this repository — you supply your own ROM locally.

## What works

- **Verified Mega Drive games on this fork:**
  - **Altered Beast** — boots, plays, and passes scripted replay verification, including guarded RAM-resident DMA code.
  - **Fire Shark (USA)** — boots, plays, and passes multi-thousand-frame scripted replay verification.
  - **Sonic the Hedgehog** — reaches gameplay including Labyrinth Zone with live audio and mid-screen H-interrupt underwater palette splits.
- **Upstream titles** (verified on [sp00nznet/genrecomp](https://github.com/sp00nznet/genrecomp), not yet re-verified on this fork): **Jerry Glanville's Pigskin Footbrawl** and **General Chaos**.
- **Core capabilities:** 68000-to-C translation with fail-fast diagnostics, RAM-code support with runtime guards, synchronous exceptions and operand-side address errors, level-4 H-interrupts with opt-in per-line rendering, SDL2 window/gamepad/audio output, and an interpreter-backed reference runner (`genrecomp_ref`) for comparison.

## Prerequisites

- **Runtime & reference runner:** Git, CMake 3.16+, a C17 compiler (Visual Studio 2022 or MSYS2 UCRT64 GCC on Windows; GCC or Clang on Linux), and SDL2 2.x (`vcpkg` on Windows, `libsdl2-dev` on Linux).
- **Recompiler (`tools/recompiler/`):** Python 3.10+ with Capstone 5.0.6 patched with `tools/recompiler/capstone-5.0.6-btst.patch` (see [docs/recompiler.md](docs/recompiler.md)).
- **Optional:** `ffmpeg` on `PATH` for `--record`.
- **Your own Mega Drive / Genesis ROM.**

## Build

Clone with the Genesis Plus GX submodule:

```bash
git clone --recursive https://github.com/spec-chum/genrecomp.git
cd genrecomp
```

If you already cloned without `--recursive`, run `git submodule update --init`.

### Quick setup scripts

- **Windows:** double-click `Setup.cmd` (checks prerequisites, asks before installing anything, builds, and runs tests).
- **Linux:** `./setup.sh` (or `./setup.sh --yes path/to/rom.gen`).

### Manual build

**Windows (MSVC + vcpkg):**

```pwsh
C:\vcpkg\vcpkg.exe install sdl2:x64-windows
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

**Windows (MSYS2 UCRT64 + Ninja, from Git Bash):**

```bash
UCRT64_BIN=/c/msys64/ucrt64/bin bash build-local.sh
```

**Linux:**

```bash
sudo apt-get install -y build-essential cmake libsdl2-dev
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Usage

### Reference runner

Run a ROM on the interpreter-backed reference runner (useful as a baseline when bringing up a title):

```bash
# Windowed
./build/genrecomp_ref path/to/your.bin

# Headless smoke test with video recording
./build/genrecomp_ref --headless --frames 600 --record smoke.mp4 path/to/your.bin
```

On Windows MSVC builds, the executable is `build\Release\genrecomp_ref.exe` (or `build\local\genrecomp_ref.exe` with `build-local.sh`).

### Generating C from a ROM

```bash
python tools/recompiler/generate.py path/to/your.bin -o build/my-game -c path/to/recomp.json
```

Link the generated C files and a small host `main.c` against `genrecomp` (see [examples/minimal/main.c](examples/minimal/main.c) and [docs/recompiler.md](docs/recompiler.md)).

### Common runtime flags

Both `genrecomp_ref` and recompiled title binaries accept:

```text
--headless              no window, audio device, or frame pacing
--record out.mp4        pipe video frames to ffmpeg
--frames N              exit after N frames
--press F:BTN[:LEN]     hold BTN (e.g. START, A+RIGHT) from frame F for LEN frames
--ram-dump DIR[:N]      dump RAM and VDP state every N frames
```

## Limitations

- **Not zero-config:** Every title still needs a small `recomp.json` config for indirect jump tables, unreached entry points, and any RAM-resident code.
- **Approximate timing:** Instruction timing is estimated from bus accesses and DMA completes immediately. Cycle-exact DMA and mid-frame raster tricks that depend on exact bus timing are not modelled.
- **Unsupported rare 68000 features:** `STOP`, `TAS`, `TRAPV`, `RESET`, Trace mode, bus errors (vector 2), and odd instruction-fetch faults are not implemented. Cooperative task switchers that `RTS` into unregistered mid-function addresses fail closed.
- **Recording is video-only:** Live audio plays in windowed runs, but `--record` only writes video.
- **No 68000 interpreter fallback:** Recompiled titles run generated C only.

## Documentation

- [docs/architecture.md](docs/architecture.md) — system layout and frame data flow
- [docs/recompiler.md](docs/recompiler.md) — recompiler usage, Capstone patch setup, title configs, and exception/address-error matrix
- [docs/recomp-runtime.md](docs/recomp-runtime.md) — runtime behaviour, H-interrupts, line rendering, and timing notes
- [docs/memory_map.md](docs/memory_map.md) — Mega Drive 68000 address space
- [docs/cpu-validation.md](docs/cpu-validation.md) — native regressions and external 68000 test vector runners
- [ROADMAP.md](ROADMAP.md) — upcoming work and deferred items

## License

`genrecomp`'s own code is [MIT](LICENSE) licensed. It links against Genesis Plus GX, whose licence forbids selling or commercial use, so **any binary built with `genrecomp` is non-commercial**. See [NOTICE](NOTICE) for full third-party licence details.

## Credits

- **Original project:** [sp00nznet/genrecomp](https://github.com/sp00nznet/genrecomp)
- **Genesis Plus GX:** Charles MacDonald, Eke-Eke, and contributors
- **Musashi 68000 core** (reference runner / validation): Karl Stenerud
- **Nuked OPN2** (YM2612, inside Genesis Plus GX): Alexey Khokholov
- **WinUAE** (68000 cycle-exact reference & `cputester` used for CPU validation): Toni Wilen and contributors
- **SingleStepTests/m68000** (external 68000 instruction test vectors): [SingleStepTests/m68000](https://github.com/SingleStepTests/m68000)

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.
