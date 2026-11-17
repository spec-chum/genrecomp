#!/usr/bin/env bash
# Windows x64 GCC build from Git Bash/MSYS2, using installed tools only.
# Usage: UCRT64_BIN=/path/to/ucrt64/bin bash build-local.sh [CMake configure args]
# Optional: BUILD_DIR, JOBS, CMAKE_PYTHON (Python environment containing CMake).
set -euo pipefail
cd "$(dirname "$0")"
if [[ -n "${UCRT64_BIN:-}" ]]; then
    export PATH="$UCRT64_BIN:$PATH"
fi
for tool in gcc ninja cygpath; do
    command -v "$tool" >/dev/null || { echo "build-local: $tool not found on PATH" >&2; exit 1; }
done
cmake_cmd=(cmake)
ctest_cmd=(ctest)
if [[ -n "${CMAKE_PYTHON:-}" ]]; then
    cmake_cmd=("$CMAKE_PYTHON" -m cmake)
    ctest_cmd=("$("$CMAKE_PYTHON" -c 'import cmake, os; print(os.path.join(cmake.CMAKE_BIN_DIR, "ctest.exe" if os.name == "nt" else "ctest"))')")
else
    for tool in cmake ctest; do
        command -v "$tool" >/dev/null || { echo "build-local: $tool not found; add CMake to PATH or set CMAKE_PYTHON" >&2; exit 1; }
    done
fi
build_dir="${BUILD_DIR:-build/local}"
bin_dir="$(dirname "$(command -v gcc)")"
prefix="$(cygpath -m "$bin_dir/..")"
"${cmake_cmd[@]}" -S . -B "$build_dir" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=gcc \
    -DCMAKE_PREFIX_PATH="$prefix${CMAKE_PREFIX_PATH:+;$CMAKE_PREFIX_PATH}" "$@"
"${cmake_cmd[@]}" --build "$build_dir" -j "${JOBS:-8}"
for dll in SDL2.dll SDL3.dll libiconv-2.dll libgcc_s_seh-1.dll; do
    if [[ -f "$bin_dir/$dll" ]]; then
        cp "$bin_dir/$dll" "$build_dir/"
    fi
done
"${ctest_cmd[@]}" --test-dir "$build_dir" --output-on-failure
