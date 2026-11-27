#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cmake -S "$ROOT" -B "$ROOT/build" -DTW_BUILD_TESTS=ON
cmake --build "$ROOT/build" --config Release
ctest --test-dir "$ROOT/build" -C Release --output-on-failure

