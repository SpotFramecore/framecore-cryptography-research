#!/bin/sh
set -eu
cd "$(dirname "$0")"
pandoc manuscript.md -o FCR029-manuscript.docx
python3 render.py FCR029-manuscript.docx
