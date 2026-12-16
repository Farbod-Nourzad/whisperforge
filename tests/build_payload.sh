#!/bin/bash
# Rebuild the freestanding test payload (payload.bin) from payload_calccmd.c.
# Output: tests/build/payload.bin (raw .text, entry first)
# Then re-encrypt into build/payload.h (see whisperforge/builder.py crypto helpers).
set -e
cd "$(dirname "$0")/.."
[ -d "/home/agent/mingw-root/usr/bin" ] && export PATH="/home/agent/mingw-root/usr/bin:$PATH"
B=tests/build
mkdir -p $B
x86_64-w64-mingw32-gcc -c -nostdlib -O2 -ffunction-sections \
    -mno-sse -mno-sse2 -mno-sse3 -mno-mmx \
    -fno-asynchronous-unwind-tables -fno-ident -fno-stack-protector \
    tests/payload_calccmd.c -o $B/payload_calccmd.o
x86_64-w64-mingw32-ld -T tests/payload.ld -e wf_entry_point \
    $B/payload_calccmd.o -o $B/payload.elf
objcopy -O binary -j .text $B/payload.elf $B/payload.bin
echo "payload.bin: $(stat -c%s $B/payload.bin) bytes, entry at 0x0"
