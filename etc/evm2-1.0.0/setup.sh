#!/usr/bin/env bash
# Sets a checkout up to benchmark yevm against evm2 1.0.0 (see etc/PERF.md, "Against evm2 1.0.0").
#
# reth 2.11.0, which yevm-reth builds against, pins an evm2 from three weeks before 1.0.0 and does
# not compile against 1.0.0 as it is. This script makes a copy of reth 2.11.0 next to this tree,
# with the edits reth itself made for evm2 1.0.0 (in its commits 1ca6f1a and 61cc170: reth.patch),
# and points the build at that copy and at evm2 v1.0.0 (yevm.patch: the manifests, the lock file
# and one line of yevm-reth's executor).
#
# It changes Cargo.toml and Cargo.lock, so run it in a checkout made for the purpose, at the commit
# that added this script. evm2 1.0.0 needs Rust 1.100.
#
#   etc/evm2-1.0.0/setup.sh
#   cargo build --locked --profile maxperf -p yevm-reth --bin exec-block
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
fork="$root/../reth-fork"
reth=b9abbcc # reth v2.11.0, as cargo names its checkout

cd "$root"
if [ -e "$fork" ]; then echo "$fork is in the way"; exit 1; fi
if ! git diff --quiet; then echo "this checkout has changes: use a clean one"; exit 1; fi

# The sources of reth 2.11.0, from cargo's own checkout of them.
cargo fetch --locked
src=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/git/checkouts/reth-*/"$reth" | head -1)
cp -R "$src" "$fork"
rm -rf "$fork/.git" "$fork/target"
(
    cd "$fork"
    patch -s -p1 <"$here/reth.patch"
    # reth-node-core's build script asks git for the commit it is built from.
    git init -q
    git add -A
    git -c user.name=bench -c user.email=bench@example.invalid commit -q -m "reth 2.11.0 with its edits for evm2 1.0.0"
)

git apply "$here/yevm.patch"
echo "ready: cargo build --locked --profile maxperf -p yevm-reth --bin exec-block"
