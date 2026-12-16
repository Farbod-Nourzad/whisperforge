#!/bin/bash
# Build the DLL test host (tests/build/host.exe).
# Usage:  host.exe <dll> [export]   - loads the DLL and calls the export,
# the same LoadLibrary+GetProcAddress flow a real sideloading host performs.
set -e
cd "$(dirname "$0")/.."
[ -d "/home/agent/mingw-root/usr/bin" ] && export PATH="/home/agent/mingw-root/usr/bin:$PATH"
B=tests/build
mkdir -p $B
x86_64-w64-mingw32-gcc -O2 -o $B/host.exe tests/host.c
echo "host.exe: $(stat -c%s $B/host.exe) bytes"
