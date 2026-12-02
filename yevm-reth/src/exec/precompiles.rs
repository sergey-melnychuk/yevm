//! Precompile results kept for the process.
//!
//! reth keeps the results of evm2's precompiles by input, shared by every EVM of the node: it
//! executes a block's transactions ahead of the block, on other threads, to warm its caches,
//! and the signature recoveries and pairings those runs computed are then there when the block
//! itself executes. yevm runs in the same node the same way, so it keeps them too.
//!
//! A precompile's result depends on its input alone, and on the gas limit only in that it fails
//! when the limit is below its cost. A success is kept with its cost and answers a later call
//! with the same input whose limit covers that cost; every other call runs the precompile.

use std::{hash::BuildHasher, sync::Mutex};

/// The results kept: one per slot, a later result replacing the one its input shares a slot
/// with.
const SLOTS: usize = 1 << 12;

/// Inputs longer than this are not kept (a pairing check of ten pairs is 1920 bytes).
const MAX_INPUT: usize = 2048;

struct Kept {
    id: u64,
    input: Box<[u8]>,
    output: Box<[u8]>,
    gas: i64,
}

static KEPT: [Mutex<Option<Kept>>; SLOTS] = [const { Mutex::new(None) }; SLOTS];

/// Whether results of precompile `id` are kept: those of the precompiles that cost much more
/// than a lookup does. SHA-256, RIPEMD-160 and the identity are about as cheap as hashing
/// their input to look it up.
fn keeps(id: u64) -> bool {
    matches!(id, 0x01 | 0x05..=0x11 | 0x100)
}

/// Runs precompile `id` like [`yevm_core::pre::run`], from a kept result where there is one.
pub(crate) fn run(id: u64, input: &[u8], gas_limit: i64) -> (bool, Vec<u8>, i64) {
    if !keeps(id) || input.len() > MAX_INPUT {
        return yevm_core::pre::run(id, input, gas_limit);
    }
    let hash = foldhash::fast::FixedState::default().hash_one((id, input));
    let slot = &KEPT[hash as usize % SLOTS];
    // A lock that a panic elsewhere poisoned only means no answer from here.
    if let Ok(kept) = slot.lock()
        && let Some(kept) = kept.as_ref()
        && kept.id == id
        && *kept.input == *input
        && kept.gas <= gas_limit
    {
        return (true, kept.output.to_vec(), kept.gas);
    }
    let (ok, output, gas) = yevm_core::pre::run(id, input, gas_limit);
    if ok && let Ok(mut kept) = slot.lock() {
        *kept = Some(Kept {
            id,
            input: input.into(),
            output: output.as_slice().into(),
            gas,
        });
    }
    (ok, output, gas)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// go-ethereum's ecrecover test vector.
    fn signature() -> Vec<u8> {
        alloy_primitives::hex!(
            "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3"
            "000000000000000000000000000000000000000000000000000000000000001c"
            "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608"
            "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada"
        )
        .to_vec()
    }

    #[test]
    fn kept_results_answer_like_the_precompile() {
        let input = signature();
        let direct = yevm_core::pre::run(1, &input, 10_000);
        assert!(direct.0 && direct.1.len() == 32 && direct.2 == 3_000);
        // Computed, then kept; with more gas, and with exactly the cost.
        for gas_limit in [10_000, 10_000, 1_000_000, 3_000] {
            assert_eq!(run(1, &input, gas_limit), direct);
        }
        // Below the cost the call fails as the precompile fails it, kept result or not.
        assert_eq!(run(1, &input, 2_999), yevm_core::pre::run(1, &input, 2_999));
        assert!(!run(1, &input, 2_999).0);
        assert_eq!(run(1, &input, 10_000), direct);

        // Another input is another result, and another precompile with the same input too.
        let mut other = input.clone();
        other[0] ^= 1;
        assert_eq!(
            run(1, &other, 10_000),
            yevm_core::pre::run(1, &other, 10_000)
        );
        assert_ne!(run(1, &other, 10_000).1, direct.1);
        assert_eq!(
            run(2, &input, 10_000),
            yevm_core::pre::run(2, &input, 10_000)
        );
        assert_eq!(run(1, &input, 10_000), direct);
    }

    #[test]
    fn failures_are_not_kept() {
        // A bn254 point that is not on the curve: ecAdd fails, and takes the gas it is given.
        let mut input = vec![0u8; 128];
        (input[31], input[63]) = (1, 3);
        for gas_limit in [1_000, 5_000, 1_000] {
            let result = run(6, &input, gas_limit);
            assert_eq!(result, (false, vec![], gas_limit));
            assert_eq!(result, yevm_core::pre::run(6, &input, gas_limit));
        }
    }
}
