//! A silt cache as yevm's state source.
//!
//! [`SiltChain`] is yevm's [`Chain`] over a silt-cache [`Cache`]: the cache's own reads, with
//! the types converted. A simulation pairs it with a fresh overlay as its `State`, whose misses
//! fall through to it:
//!
//! ```ignore
//! let chain = SiltChain::new(cache);
//! let mut overlay = yevm_core::cache::Cache::new();
//! let result = Executor::new(call).run(&tx, &head, &mut overlay, &chain).await?;
//! ```
//!
//! Words and addresses convert natively (yevm's `Hex<N>` is a big-endian byte array, like silt's
//! `Word`/`Addr`): these conversions sit on every state read a simulation makes. Headers, read
//! only for `BLOCKHASH`, still go through yevm's serde.

use std::sync::Arc;

use silt_cache::fallback::{hex_addr, hex_word};
use silt_cache::{Addr, Cache, HeadLite, Word};
use yevm_base::{Acc, Int};
use yevm_core::call::{Block, Head, TxFull};
use yevm_core::chain::Chain;
use yevm_core::state::Account;
use yevm_misc::buf::Buf;

/// A silt cache, read as yevm's [`Chain`].
#[derive(Clone)]
pub struct SiltChain(Arc<Cache>);

impl SiltChain {
    pub fn new(cache: Arc<Cache>) -> Self {
        Self(cache)
    }

    /// The cache underneath.
    pub fn cache(&self) -> &Arc<Cache> {
        &self.0
    }
}

fn int(word: &Word) -> Int {
    Int::from(&word[..])
}

fn word(int: &Int) -> Word {
    let mut out = [0u8; 32];
    out.copy_from_slice(int.as_ref());
    out
}

fn acc_bytes(acc: &Acc) -> Addr {
    let mut out = [0u8; 20];
    out.copy_from_slice(acc.as_ref());
    out
}

fn head_json(h: &HeadLite) -> serde_json::Value {
    serde_json::json!({
        "number": format!("0x{:x}", h.number),
        "hash": hex_word(&h.hash),
        "parentHash": hex_word(&h.parent_hash),
        "timestamp": format!("0x{:x}", h.timestamp),
        "baseFeePerGas": hex_word(&h.basefee),
        "gasLimit": format!("0x{:x}", h.gas_limit),
        "miner": hex_addr(&h.coinbase),
        "mixHash": hex_word(&h.prevrandao),
    })
}

#[async_trait::async_trait]
impl Chain for SiltChain {
    async fn get(&self, acc: &Acc, key: &Int) -> eyre::Result<Int> {
        let value = self.0.storage(&acc_bytes(acc), &word(key)).await?;
        Ok(int(&value))
    }

    async fn acc(&self, acc: &Acc) -> eyre::Result<Account> {
        let view = self.0.account(&acc_bytes(acc)).await?;
        Ok(Account {
            value: int(&view.balance),
            nonce: Int::from(view.nonce),
            code: (view.code.to_vec().into(), int(&view.code_hash)),
        })
    }

    async fn code(&self, acc: &Acc) -> eyre::Result<(Buf, Int)> {
        let (code, hash) = self.acc(acc).await?.code;
        Ok((code.into(), hash))
    }

    async fn nonce(&self, acc: &Acc) -> eyre::Result<u64> {
        let view = self.0.account(&acc_bytes(acc)).await?;
        Ok(view.nonce)
    }

    async fn balance(&self, acc: &Acc) -> eyre::Result<Int> {
        let view = self.0.account(&acc_bytes(acc)).await?;
        Ok(int(&view.balance))
    }

    async fn head(&self, number: u64) -> eyre::Result<Head> {
        let head = self.0.head(number).await?;
        Ok(serde_json::from_value(head_json(&head))?)
    }

    async fn block(&self, number: u64) -> eyre::Result<Block> {
        Ok(serde_json::from_value(
            self.0.block_json(number, true).await?,
        )?)
    }

    async fn chain_id(&self) -> eyre::Result<u64> {
        self.0.chain_id().await
    }
}

/// Before a simulation, fetch in one batch what its transactions are known to touch (sender,
/// recipient and its code, the coinbase, access-list accounts and slots), instead of one round
/// trip per miss as execution reaches them.
#[async_trait::async_trait]
impl crate::sim::Prefetch for SiltChain {
    async fn prefetch(&self, txs: &[TxFull], head: &Head) -> eyre::Result<()> {
        let mut accounts = vec![acc_bytes(&head.coinbase)];
        let mut slots = Vec::new();
        for tx in txs {
            accounts.push(acc_bytes(&tx.call.from));
            if let Some(to) = &tx.call.to {
                accounts.push(acc_bytes(to));
            }
            for item in &tx.tx.access_list {
                let addr = acc_bytes(&item.address);
                accounts.push(addr);
                slots.extend(item.storage_keys.iter().map(|k| (addr, word(k))));
            }
        }
        self.0.prefetch(&accounts, &slots).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_json_deserializes_into_yevm_head() {
        let lite = HeadLite {
            number: 16,
            hash: [0x11; 32],
            parent_hash: [0x22; 32],
            timestamp: 100,
            basefee: {
                let mut w = [0u8; 32];
                w[28..].copy_from_slice(&1_000_000_000u32.to_be_bytes());
                w
            },
            gas_limit: 30_000_000,
            coinbase: [0x33; 20],
            prevrandao: [0x44; 32],
        };
        let head: Head = serde_json::from_value(head_json(&lite)).unwrap();
        assert_eq!(head.hash.to_string(), format!("0x{}", "11".repeat(32)));
    }

    #[test]
    fn int_bridge_roundtrips() {
        let mut w = [0u8; 32];
        w[31] = 0x2a;
        let i = int(&w);
        assert!(i.to_string().ends_with("2a"));
        assert_eq!(word(&i), w);
    }

    #[test]
    fn native_conversions_match_the_serde_path() {
        // The serde (RPC-shaped hex) path the adapter used before: same values.
        let mut w = [0u8; 32];
        for (i, b) in w.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(1);
        }
        let via_serde: Int =
            serde_json::from_value(serde_json::Value::String(hex_word(&w))).unwrap();
        assert_eq!(int(&w), via_serde);
        assert_eq!(word(&via_serde), w);

        let addr: Addr = std::array::from_fn(|i| 0xa0 ^ i as u8);
        let acc: Acc = serde_json::from_value(serde_json::json!(hex_addr(&addr))).unwrap();
        assert_eq!(acc_bytes(&acc), addr);
        assert_eq!(
            Int::from(0x1234u64),
            serde_json::from_value::<Int>(serde_json::json!("0x1234")).unwrap()
        );
    }
}
