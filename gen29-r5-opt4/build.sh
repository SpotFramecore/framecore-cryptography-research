#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
FCR_BUILD_OPT=4 exec sh opt2/build.sh "${1:-auto}" "${2:-gen29-r5-opt4/local}"
