# wolfMQTT SBOM

wolfMQTT writes a CycloneDX 1.6 file and an SPDX 2.3 file. The generator is the wolfssl-compliance-tooling snapshot in `tools/sbom/`. The pin is `tools/sbom/.wolfssl-compliance-tooling-rev`. Do not edit those files. To update the pin, run `wolfssl-compliance-tooling-sync` from a checkout of that repository:

    tools/wolfssl-compliance-tooling-sync --dest /path/to/wolfMQTT --prune

The SBOM records the build options and hashes `libwolfmqtt` when the build produces that library. When TLS is enabled, the SBOM names wolfSSL as a dependency. The licence expression is `GPL-3.0-or-later`. That matches the per-file headers. A commercial Autotools build sets `SBOM_LICENSE_OVERRIDE` before `make sbom`. A commercial CMake build sets `-DWOLFMQTT_SBOM_LICENSE=LicenseRef-wolfSSL-Commercial` and `LICENSE_TEXT` is required for a `LicenseRef-*` expression. Pass `-DWOLFMQTT_SBOM_LICENSE_TEXT=/path/to/licence.txt` in that case.

You need `python3` and `pyspdxtools` (`pip install spdx-tools`).

## Library builds

These two builds hash the installed library. They read `wolfmqtt/options.h`.

Autotools, including a MinGW cross build. The macro capture uses the host compiler `cc`, so the cross compiler does not change the option list. The library hash still names the binary you built.

    ./configure
    make sbom

Pass `WOLFSSL_DIR=/path/to/wolfssl` when the version should come from a wolfSSL source tree. With no `WOLFSSL_DIR`, the version is read from the prefix that `./configure` used (`--with-libwolfssl-prefix`, or the default prefix).

CMake, including the Visual Studio and Ninja generators:

    cmake -B build
    cmake --build build --target sbom
    DESTDIR="$PWD/stage" cmake --build build --target install-sbom

The `sbom` target is created only for a top-level build that installs the library. A parent project that adds wolfMQTT with `add_subdirectory()` keeps its own `sbom` target. `-DWOLFMQTT_CURL=yes` records no transport dependency because the generator does not yet report libcurl. The vcpkg `find_package(wolfssl CONFIG)` path records `wolfssl_VERSION`.

Outputs:

- `wolfmqtt-<version>.cdx.json`
- `wolfmqtt-<version>.spdx.json`
- `wolfmqtt-<version>.spdx` (tag-value)
