#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
FCR_BUILD_OPT=3 exec sh opt2/check.sh "${1:-auto}" "${2:-opt3/local}"
