#!/bin/sh
# Fuzz every target, or the ones named, for a number of seconds each.
#
#     fuzz/run.sh SECONDS [TARGET...]
#
# Needs a nightly toolchain and cargo-fuzz (see README.md). The toolchain
# is `nightly`, or the one named in ZID_FUZZ_TOOLCHAIN. Stops at the first
# target that fails; the failing input is then in fuzz/artifacts/.
set -eu

seconds=${1:?usage: fuzz/run.sh SECONDS [TARGET...]}
shift
toolchain=${ZID_FUZZ_TOOLCHAIN:-nightly}
cd "$(dirname "$0")/.."

# Valid inputs to start from. `--locked`: fuzz/Cargo.lock is used as it is.
cargo "+$toolchain" run --manifest-path fuzz/Cargo.toml --locked --example seed_corpus

if [ "$#" -eq 0 ]; then
    set -- $(cargo "+$toolchain" fuzz list)
fi
for target in "$@"; do
    case $target in
        # Up to 256 points of 33 bytes after the selector byte.
        shamir) max_len=8449 ;;
        # The longest seed is a signed envelope of 6245 bytes.
        *) max_len=8192 ;;
    esac
    echo "== $target: $seconds s, inputs up to $max_len bytes"
    cargo "+$toolchain" fuzz run "$target" -- \
        -max_total_time="$seconds" -max_len="$max_len" -print_final_stats=1
done
