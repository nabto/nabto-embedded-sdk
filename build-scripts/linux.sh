#!/bin/bash
#
# Build one or more Linux targets via CMake presets. Per-target config
# (generator, build type, triplet, chainload toolchain, install location) lives
# in CMakePresets.json; this script is just a thin orchestrator.
#
# All targets use Bootlin musl cross toolchains instead of the host distro's
# toolchains, and link the executables fully statically (-static, set in the
# preset). The resulting binaries therefore carry no libc dependency at all and
# run on any kernel of the right architecture, regardless of which libc the
# target system uses. The toolchains are downloaded from our S3 asset bucket,
# extracted and relocated on demand, then wired into the build through a vcpkg
# overlay triplet that chainloads
# build-scripts/toolchains/bootlin.cmake (so both the vcpkg dependencies and the
# project itself are built with the bootlin compiler). bootlin.cmake reads the
# BOOTLIN_* environment variables this script exports — env (not -D cache)
# variables are used on purpose so they survive vcpkg's fresh sub-processes.
#
set -e

SCRIPT_DIR="$( cd -P "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
SDK_DIR="$( cd -P "$SCRIPT_DIR/.." && pwd )"

BUILD_ROOT="${SDK_DIR}/build"
TOOLCHAIN_CACHE="$BUILD_ROOT/toolchains"

# The tarballs are mirrored from toolchains.bootlin.com into our own asset
# bucket, so the builds do not depend on bootlin staying reachable. The mirror
# is flat, unlike bootlin's own per-architecture layout.
BASE_URL="https://nabto-build-assets.s3.eu-west-1.amazonaws.com/toolchains"

# The bootlin toolchain release all targets are pinned to, and the archive
# format it is published in (bootlin switched from .tar.bz2 to .tar.xz with the
# 2024.05 release). Bumping these is the only change needed to move to a newer
# toolchain, as long as the release provides a musl variant for every
# architecture in ALL_TARGETS.
TOOLCHAIN_VERSION="stable-2025.08-1"
TOOLCHAIN_ARCHIVE_EXT="tar.xz"

ALL_TARGETS=(
    linux_x86_64
    linux_aarch64
    linux_armv6_eabihf
    linux_armv7_eabihf
)

usage() {
    cat <<EOF
Usage: $0 <target> | all

Targets:
  all             Build every target below in sequence
$(printf '  %s\n' "${ALL_TARGETS[@]}")

Debug variants (not included in 'all'):
  linux_x86_64_debug

Each target installs into build/<target>/install, with CycloneDX SBOMs for
tcp_tunnel_device, udp_tunnel_device and thermostat_device in
build/<target>/install/sbom.

The SDK version is derived from git (see cmake-scripts/nabto_version.cmake)
unless NABTO_DEVICE_VERSION is set in the environment, e.g.
  NABTO_DEVICE_VERSION=5.16.1 $0 linux_x86_64
The release workflow builds this way, as the release tag does not exist yet when
the release is built. The script then checks that the version reached the
executables and the SBOMs.
EOF
    exit "${1:-1}"
}

# Map a target to its bootlin architecture and CMAKE_SYSTEM_PROCESSOR. Sets the
# globals ARCH, TARBALL and SYSPROC. ARCH is both the bootlin architecture
# directory and the tarball name prefix. The vcpkg triplet lives in the preset,
# so it is not set here.
target_config() {
    case "$1" in
        linux_x86_64|linux_x86_64_debug)
            ARCH="x86-64-core-i7"
            SYSPROC="x86_64" ;;
        linux_aarch64)
            ARCH="aarch64"
            SYSPROC="aarch64" ;;
        linux_armv6_eabihf)
            ARCH="armv6-eabihf"
            SYSPROC="arm" ;;
        linux_armv7_eabihf)
            ARCH="armv7-eabihf"
            SYSPROC="arm" ;;
        *)
            echo "Unknown target '$1'" >&2
            usage ;;
    esac
    TARBALL="${ARCH}--musl--${TOOLCHAIN_VERSION}.${TOOLCHAIN_ARCHIVE_EXT}"
}

# Download, extract and relocate the bootlin toolchain $tarball. Sets the
# globals TOOLCHAIN_ROOT, TOOLCHAIN_PREFIX and SYSROOT.
prepare_toolchain() {
    local tarball=$1
    local name="${tarball%.tar.*}"
    local root="$TOOLCHAIN_CACHE/$name"

    mkdir -p "$TOOLCHAIN_CACHE"

    if [ ! -f "$TOOLCHAIN_CACHE/$tarball" ]; then
        echo "==> Downloading $tarball"
        curl -fSL -o "$TOOLCHAIN_CACHE/$tarball" "$BASE_URL/$tarball"
    fi

    if [ ! -d "$root" ]; then
        echo "==> Extracting $tarball"
        # No -j/-J: let tar autodetect, so the archive format is not baked in here.
        tar xf "$TOOLCHAIN_CACHE/$tarball" -C "$TOOLCHAIN_CACHE"
    fi

    # Bootlin toolchains embed absolute paths from the build machine; their
    # relocate-sdk.sh rewrites those to the current location. Run it once.
    if [ ! -f "$root/.relocated" ]; then
        echo "==> Relocating toolchain $name"
        ( cd "$root" && ./relocate-sdk.sh )
        touch "$root/.relocated"
    fi

    # Discover the compiler prefix (e.g. arm-buildroot-linux-musleabihf-) from
    # the bin/<tuple>-gcc wrapper rather than hardcoding per-arch tuples.
    local gcc
    gcc=$(basename "$(find "$root/bin" -maxdepth 1 -name '*-gcc' | sort | head -n 1)")
    if [ -z "$gcc" ]; then
        echo "Could not find a *-gcc compiler under $root/bin" >&2
        exit 1
    fi
    TOOLCHAIN_ROOT="$root"
    TOOLCHAIN_PREFIX="${gcc%gcc}"
    SYSROOT="$("$root/bin/$gcc" -print-sysroot)"
}

# Configure, build and install one target using its CMake preset, after
# downloading/relocating its bootlin toolchain and exporting the BOOTLIN_*
# variables that build-scripts/toolchains/bootlin.cmake reads.
build_slice() {
    local preset=$1
    local build_dir="$BUILD_ROOT/$preset"
    local install_dir="$build_dir/install"

    target_config "$preset"

    echo "==> Building target=$preset"
    (
        prepare_toolchain "$TARBALL"
        export BOOTLIN_TOOLCHAIN_ROOT="$TOOLCHAIN_ROOT"
        export BOOTLIN_TOOLCHAIN_PREFIX="$TOOLCHAIN_PREFIX"
        export BOOTLIN_SYSROOT="$SYSROOT"
        export BOOTLIN_SYSTEM_PROCESSOR="$SYSPROC"

        cd "$SDK_DIR"
        # An empty value derives the version from git, and also clears a value
        # left in the cache by an earlier build with the override.
        cmake --preset "$preset" -DNABTO_DEVICE_VERSION="${NABTO_DEVICE_VERSION:-}"
        cmake --build   "$build_dir"
        cmake --install "$build_dir"

        python3 "$SCRIPT_DIR/generate_sbom.py" "$build_dir" "$TOOLCHAIN_ROOT"
    )

    file "$install_dir/bin/tcp_tunnel_device"

    if [ -n "${NABTO_DEVICE_VERSION:-}" ]; then
        check_version "$preset" "$install_dir"
    fi

    # Only the x86_64 binaries run on the (x86_64) build host. The ARM targets
    # would need qemu, so they are built but not tested.
    if [ "$preset" = "linux_x86_64" ] || [ "$preset" = "linux_x86_64_debug" ]; then
        echo "==> Running tests for $preset"
        "$install_dir/bin/embedded_unit_test" -l test_suite --detect_memory_leaks=0
    fi
}

# Check that the NABTO_DEVICE_VERSION override reached the released executables
# and their SBOMs.
check_version() {
    local preset=$1
    local install_dir=$2
    local exe out
    echo "==> Checking that $preset reports version $NABTO_DEVICE_VERSION"
    for exe in tcp_tunnel_device udp_tunnel_device thermostat_device; do
        if ! grep -aqF -- "$NABTO_DEVICE_VERSION" "$install_dir/bin/$exe"; then
            echo "$exe does not contain the version $NABTO_DEVICE_VERSION" >&2
            exit 1
        fi
        python3 - "$install_dir/sbom/$exe.cdx.json" "$NABTO_DEVICE_VERSION" <<'PY'
import json, sys
sbom = json.load(open(sys.argv[1]))
sdk = [c for c in sbom["components"] if c.get("bom-ref") == "nabto-embedded-sdk"]
versions = [sbom["metadata"]["component"]["version"]] + [c["version"] for c in sdk]
if not sdk or any(v != sys.argv[2] for v in versions):
    sys.exit("%s: expected version %s, found %s" % (sys.argv[1], sys.argv[2], versions))
PY
    done
    # Only the x86_64 executables run on the build host.
    if [ "$preset" = "linux_x86_64" ] || [ "$preset" = "linux_x86_64_debug" ]; then
        out=$("$install_dir/bin/tcp_tunnel_device" --version)
        echo "$out"
        if [ "$out" != "TCP Tunnel Device Version: $NABTO_DEVICE_VERSION" ]; then
            echo "tcp_tunnel_device --version does not report $NABTO_DEVICE_VERSION" >&2
            exit 1
        fi
    fi
}

main() {
    [ $# -ge 1 ] || usage
    local target=$1

    case "$target" in
        -h|--help|help)
            usage 0 ;;
        all)
            for t in "${ALL_TARGETS[@]}"; do build_slice "$t"; done ;;
        *)
            build_slice "$target" ;;
    esac
}

main "$@"
