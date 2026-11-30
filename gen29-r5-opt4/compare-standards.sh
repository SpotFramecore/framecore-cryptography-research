#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export FCR_BUILD_OPT=4
sh opt2/run.sh
sh benchmarks/aegis-open/run.sh "${1:?Path to pinned libaegis checkout}"
