#!/bin/bash
# Build the freestanding ELF fixtures used by rustidbg-elf and rustidbg-android tests.
# Needs clang and lld (any recent LLVM; no Android NDK required).
set -euo pipefail
python3 "$(dirname "$0")/gen-sysnr.py"
root=$(cd "$(dirname "$0")/.." && pwd)
src=$root/crates/rustidbg-elf/tests/fixtures/src
out=$root/crates/rustidbg-elf/tests/fixtures
bionic=$root/crates/rustidbg-android/libs/sdk23

common="-shared -nostdlib -ffreestanding -fPIC -O1 -fno-stack-protector -fuse-ld=lld -Wl,-z,max-page-size=4096 -Wl,--build-id=none"

build() { # abi target libdir extra...
    local abi=$1 target=$2 libdir=$3; shift 3
    local d=$out/$abi; mkdir -p "$d"
    local arm_state="" thumb=""
    if [ "$abi" = armeabi-v7a ]; then arm_state="-marm"; thumb="-mthumb"; fi
    clang --target=$target $common $arm_state -Wl,--hash-style=sysv -Wl,-soname,libfix_dep.so \
        -o "$d/libfix_dep.so" "$src/fix_dep.c"
    for variant in plain android relr; do
        local name=libfix_main.so pack=""
        case $variant in
            android) name=libfix_main_aps2.so; pack="-Wl,--pack-dyn-relocs=android" ;;
            relr) name=libfix_main_relr.so; pack="-Wl,--pack-dyn-relocs=relr" ;;
        esac
        clang --target=$target $common $thumb $pack -Wl,--hash-style=gnu -Wl,-soname,$name \
            -L"$d" -o "$d/$name" "$src/fix_main.c" -lfix_dep
    done
    clang --target=$target $common $thumb -Wl,-soname,libfix_dl.so -L"$d" -L"$bionic/$libdir" \
        -o "$d/libfix_dl.so" "$src/fix_dl.c" -lfix_dep -ldl
    for jni in fix_jni fix_jni_cover fix_threads fix_net fix_sys; do
        clang --target=$target $common $thumb -I"$src" -Wall -Wextra -Wl,-soname,lib$jni.so \
            -o "$d/lib$jni.so" "$src/$jni.c"
    done
}

build arm64-v8a aarch64-linux-android21 lib64
build armeabi-v7a armv7a-linux-androideabi21 lib
echo "fixtures written to $out"
