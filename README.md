# genrecomp

A static recompiler for Sega Mega Drive / Genesis games.

Instead of emulating the Motorola 68000 CPU while a game is running, `genrecomp` translates the game's machine code into C ahead of time. That C is then compiled into a native executable.

The rest of the Mega Drive hardware, including graphics, sound, Z80 and controllers, is handled by [Genesis Plus GX](https://github.com/ekeeke/Genesis-Plus-GX).

This is my fork of [sp00nznet/genrecomp](https://github.com/sp00nznet/genrecomp). The original README is available in [docs/README-upstream.md](docs/README-upstream.md).

**Development is AI-driven**, with AI coding agents handling much of the implementation, testing and code review. The project is developed iteratively, with changes checked against Genesis Plus GX, WinUAE and other 68000 test suites, as well as real game testing.

## What works?

The following games have been tested on this fork:

- **Altered Beast** — Boots and plays, including RAM-resident DMA code.
- **Fire Shark (USA)** — Boots and plays, with extended replay testing.
- **Sonic the Hedgehog** — Patched Labyrinth Zone fixture with a repeatable checkpoint and H-interrupt water-palette regression.
- **Streets of Rage 2 (USA)** — Stock ROM builds with [opt-in indexed dispatch](docs/recompiler.md#indexed-dispatch-tables-opt-in). Scripted Axel and Blaze runs reach Stage 1; selected gameplay state matches GPGX with event-aligned inputs. [Video timing is not yet equivalent](docs/timing.md#streets-of-rage-2-checkpoint).

The original project also supports **Jerry Glanville's Pigskin Footbrawl** and **General Chaos**, although I haven't re-tested those on this fork.

There's also a reference runner that uses Genesis Plus GX's original 68000 emulator, which is useful for comparing behaviour against the recompiled games.

## Building

You'll need:

- Git, CMake 3.16+ and a C17 compiler.
- SDL2 development libraries.
- Python 3.10+ and a patched Capstone 5.0.6 for recompiling ROMs.
- Your own Mega Drive ROM files.

The Capstone patches are included in `tools/recompiler/`. See [docs/recompiler.md](docs/recompiler.md) for setup details.

Clone the repository, including its submodules:

```bash
git clone --recursive https://github.com/spec-chum/genrecomp.git
cd genrecomp
```

### Windows

Run `Setup.cmd` for guided setup, or build manually using Visual Studio 2022 with SDL2 installed through vcpkg.

For an MSYS2 UCRT64 build, use:

```bash
UCRT64_BIN=/c/msys64/ucrt64/bin bash build-local.sh
```

### Linux

Install the required build packages (Debian/Ubuntu example):

```bash
sudo apt-get install build-essential cmake libsdl2-dev
```

Then build:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

You can also use `./setup.sh` for guided setup.

## Running a ROM

The simplest way to try a game is with the reference runner:

```bash
./build/genrecomp_ref path/to/game.bin
```

For a headless test:

```bash
./build/genrecomp_ref --headless --frames 600 path/to/game.bin
```

On Windows, the executable location depends on your build configuration, typically `build/Release/genrecomp_ref.exe` or `build/local/genrecomp_ref.exe`.

### Recompiling a game

Once you've prepared a configuration for a ROM, generate the C code with:

```bash
python tools/recompiler/generate.py path/to/game.bin -o build/my-game -c path/to/recomp.json
```

The generated files can then be compiled and linked against the `genrecomp` runtime.

See [docs/recompiler.md](docs/recompiler.md) and [examples/minimal/main.c](examples/minimal/main.c) for more details.

**This isn't a drop-in solution for every Mega Drive game.** Each game currently needs some configuration to identify indirect code entry points and other things that can't reliably be discovered through static analysis.

## Current limitations

There's still work to do:

- Timing isn't cycle-perfect, particularly around DMA and certain raster effects.
- Some unusual 68000 features and exception cases aren't supported.
- Games using complex dynamic code or task switching may need additional work.
- Recording currently captures video only, although live audio works.
- Recompiled games don't fall back to a 68000 interpreter when they encounter unsupported code.

The aim is to improve compatibility as more games are tested, rather than claim that every Mega Drive ROM will work.

See [ROADMAP.md](ROADMAP.md) for what's planned.

## Documentation

More technical information is available in:

- [Architecture](docs/architecture.md)
- [Recompiler setup and usage](docs/recompiler.md)
- [Runtime behaviour](docs/recomp-runtime.md)
- [Mega Drive memory map](docs/memory_map.md)
- [CPU validation](docs/cpu-validation.md)

## Licence and credits

The original `genrecomp` code is MIT licensed. It uses Genesis Plus GX, which has non-commercial licensing restrictions. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for the relevant terms.

Thanks to the original [genrecomp](https://github.com/sp00nznet/genrecomp) author and the developers of the following projects:

- **Genesis Plus GX:** Charles MacDonald, Eke-Eke, and contributors
- **Musashi 68000 core** (reference runner / validation): Karl Stenerud
- **Nuked OPN2** (YM2612, inside Genesis Plus GX): Alexey Khokholov
- **WinUAE** (68000 cycle-exact reference and `cputester` used for CPU validation): Toni Wilen and contributors
- **SingleStepTests/m68000** (external 68000 instruction test vectors): [SingleStepTests/m68000](https://github.com/SingleStepTests/m68000)

No ROMs or commercial game assets are included. You'll need to supply your own.
