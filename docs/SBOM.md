# wolfMQTT SBOM

wolfMQTT writes a CycloneDX 1.6 file and an SPDX 2.3 file. This repository does not contain the generator. The generator is the `tools/sbom` directory in a wolfSSL tree, which is a copy of [wolfssl-compliance-tooling](https://github.com/wolfSSL/wolfssl-compliance-tooling). `make sbom` reads it from `WOLFSSL_DIR/tools/sbom`, and `SBOM_TOOLKIT` is the override. The same two variables name the toolkit for the CMake build.

The SBOM records the build options and hashes `libwolfmqtt` when the build produces that library. When TLS is enabled, the SBOM names wolfSSL as a dependency. The licence expression is `GPL-3.0-or-later`. That matches the per-file headers. A commercial Autotools build sets `SBOM_LICENSE_OVERRIDE` before `make sbom`. A commercial CMake build sets `-DWOLFMQTT_SBOM_LICENSE=LicenseRef-wolfSSL-Commercial` and `LICENSE_TEXT` is required for a `LicenseRef-*` expression. Pass `-DWOLFMQTT_SBOM_LICENSE_TEXT=/path/to/licence.txt` in that case.

You need `python3` and `pyspdxtools` (`pip install spdx-tools`).

## Library builds

These two builds hash the installed library. They read `wolfmqtt/options.h`.

Autotools, including a MinGW cross build. The macro capture uses the host compiler `cc`, so the cross compiler does not change the option list. The library hash still names the binary you built.

    ./configure
    make sbom WOLFSSL_DIR=/path/to/wolfssl

When `WOLFSSL_DIR` has no `tools/sbom`, or when there is no wolfSSL tree, point `SBOM_TOOLKIT` at a checkout of wolfssl-compliance-tooling:

    make sbom SBOM_TOOLKIT=/path/to/wolfssl-compliance-tooling

Autotools reads the linked wolfSSL version from `<prefix>/include/wolfssl/version.h` under the configured prefix, even when `WOLFSSL_DIR` points to a separate toolkit tree. If the header is unavailable, the generator handles version discovery.

CMake, including the Visual Studio and Ninja generators:

    cmake -B build -DWOLFSSL_DIR=/path/to/wolfssl
    cmake --build build --target sbom
    DESTDIR="$PWD/stage" cmake --build build --target install-sbom

`-DSBOM_TOOLKIT=/path/to/wolfssl-compliance-tooling` is the override. A build with neither variable has no `sbom` target.

The `sbom` target is created only for a top-level build that installs the library. A parent project that adds wolfMQTT with `add_subdirectory()` keeps its own `sbom` target. `-DWOLFMQTT_CURL=yes` records no transport dependency because the generator does not yet report libcurl. A missing toolkit under `WOLFSSL_DIR` skips the target. An invalid explicit `SBOM_TOOLKIT` fails configuration for eligible builds. CMake checks `WITH_WOLFSSL`, then `WITH_WOLFSSL_TREE`, then package metadata before falling back to `WOLFSSL_DIR`. The vcpkg `find_package(wolfssl CONFIG)` path records `wolfssl_VERSION`.

Outputs:

- `wolfmqtt-<version>.cdx.json`
- `wolfmqtt-<version>.spdx.json`
- `wolfmqtt-<version>.spdx` (tag-value)
