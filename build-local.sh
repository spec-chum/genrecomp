#!/usr/bin/env bash
# Windows x64 build using existing workspace tools, no installers.
# Usage: UCRT64_BIN=/c/msys64/ucrt64/bin bash build-local.sh
set -euo pipefail
cd "$(dirname "$0")"
workspace="$(cd ../.. && pwd)"
cmake_python="${CMAKE_PYTHON:-$workspace/Tools/native-build/Scripts/python.exe}"
if [[ -n "${UCRT64_BIN:-}" ]]; then
    export PATH="$UCRT64_BIN:$PATH"
fi
bin_dir="$(dirname "$(command -v gcc)")"
prefix="$(cygpath -m "$bin_dir/..")"
"$cmake_python" -m cmake -S . -B build/local -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=gcc -DCMAKE_PREFIX_PATH="$prefix"
"$cmake_python" -m cmake --build build/local -j "${JOBS:-8}"
for dll in SDL2.dll SDL3.dll libiconv-2.dll libgcc_s_seh-1.dll; do
    if [[ -f "$bin_dir/$dll" ]]; then
        cp "$bin_dir/$dll" build/local/
    fi
done
# Locate ctest inside the same project-local CMake Python distribution.
ctest="$("$cmake_python" -c 'import cmake; print(cmake.CMAKE_BIN_DIR + "/ctest.exe")')"
"$ctest" --test-dir build/local --output-on-failure
