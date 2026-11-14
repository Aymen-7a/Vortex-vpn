# Vortex VPN Native Core

This directory contains the Go source used to build `libvortexcore.so`, the native core packaged with the Android application.

## Build Requirements

- Android NDK 27.0.12077973
- Go 1.26.4
- Internet access to download Go modules

The build script can download and prepare its patched Go toolchain when invoked in patch mode.

## Build

From this directory, run:

```bash
./build.sh all patch
```

The default output directory is `../../app/build/generated/jniLibs/`. To choose another output directory, pass it as the third argument:

```bash
./build.sh all patch /path/to/jniLibs
```

Supported targets are:

| Target | Android ABI |
| --- | --- |
| `arm64` | `arm64-v8a` |
| `x86_64` | `x86_64` |
| `armv7a` | `armeabi-v7a` |

The root Gradle build invokes native compilation automatically when building the Android application.

## Source and Interface Notes

- [`IPC.md`](IPC.md) documents the native process IPC interface.
- [`UPSTREAM_SOURCE.md`](UPSTREAM_SOURCE.md) records the upstream source revisions, modifications, and third-party components.
- The applicable native-core license is retained in [`LICENSE`](LICENSE).
