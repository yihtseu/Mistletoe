#!/bin/sh
# Confirm the pure logic layers compile for a zkVM guest target.
#
# Requires the SP1 succinct toolchain (install with `sp1up`). The check covers
# crates/protocol and crates/state, including the ResearchDomain transitions,
# so consensus-critical state stays provable inside a zkVM guest.
#
# getrandom (pulled in by libp2p-identity for host key generation) has no
# default backend on this target; the custom-backend cfg keeps the guest
# compilable and a guest program would register its own backend at link time.
set -eu

target="riscv32im-succinct-zkvm-elf"
RUSTFLAGS='--cfg getrandom_backend="custom"' rustup run succinct \
    cargo check --locked -p federation-protocol -p federation-state --target "$target"
echo "protocol and state compile cleanly for $target"
