# Bundled Bionic libraries

`sdk23/lib` (armeabi-v7a) and `sdk23/lib64` (arm64-v8a) contain unmodified system
libraries from the Android Open Source Project, Android 6.0 (API level 23):

| File | Origin |
|---|---|
| `libc.so`, `libdl.so`, `libm.so` | AOSP `bionic` (BSD and Apache-2.0 licences, see AOSP `bionic/libc/NOTICE`) |
| `liblog.so` | AOSP `system/core/liblog` (Apache-2.0) |
| `libz.so` | zlib 1.2.8 (zlib licence) |
| `libc++.so` | LLVM libc++ as shipped in AOSP (MIT / University of Illinois NCSA) |
| `libstdc++.so` | AOSP `bionic/libc++` minimal C++ runtime (Apache-2.0) |

They were taken from the unidbg project
(https://github.com/zhkl0228/unidbg, Apache-2.0, commit
`5d875ee0c6d4250664a2a01705cf94e76c4c3951`, directory
`unidbg-android/src/main/resources/android/sdk23`). unidbg names two of them
`libcpp.so` and `libstdcpp.so`. Here they carry their real SONAMEs, `libc++.so` and
`libstdc++.so`, so that `DT_NEEDED` entries resolve.

`libcrypto.so` and `libssl.so` (BoringSSL) are not bundled, to keep the repository
small.
