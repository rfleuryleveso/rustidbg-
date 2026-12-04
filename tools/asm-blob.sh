#!/bin/bash
# Assemble a snippet with clang and print it as a Rust byte-slice constant.
# Used to regenerate crates/rustidbg-unicorn/tests/support/blobs.rs.
# Targets: a64 (AArch64), arm (ARM32 ARM state), thumb (ARM32 Thumb-2).
set -e
cd "$(mktemp -d)"
# usage: asm-blob.sh <target> <name> <asm...>   prints a Rust const with u32/u16 words
target=$1; name=$2; shift 2
extra=""
case $target in thumb) t=armv7a-linux-androideabi; extra="-mthumb -mcpu=cortex-a15";; arm) t=armv7a-linux-androideabi;; a64) t=aarch64-linux-android;; esac
printf '%s\n' "$@" > $name.s
[ "$target" = thumb ] && sed -i '1i .syntax unified\n.thumb' $name.s
[ "$target" = arm ] && sed -i '1i .syntax unified\n.arm' $name.s
clang --target=$t $extra -c $name.s -o $name.o || exit 1
llvm-objcopy -O binary --only-section=.text $name.o $name.bin
echo "// $(printf '%s; ' "$@")"
echo "pub const $name: &[u8] = &[$(od -An -v -tx1 $name.bin | tr -s " \n" " " | sed -e "s/^ //" -e "s/ $//" -e "s/\([0-9a-f][0-9a-f]\)/0x\1,/g" -e "s/,$//")];"
