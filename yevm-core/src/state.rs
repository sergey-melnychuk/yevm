use alloy_primitives::Bytes;
use serde::{Deserialize, Serialize};
use yevm_misc::buf::Buf;

use std::{fmt, ops::Deref, sync::Arc};

use crate::{Acc, Head, Int, chain::Fetched, evm::JumpTable, trace::Event};

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Account {
    pub value: Int,
    pub nonce: Int,
    pub code: (Code, Int),
}

impl Account {
    /// Whether the account is empty (EIP-161): no balance, no nonce and no code.
    pub fn is_empty(&self) -> bool {
        self.value.is_zero() && self.nonce.is_zero() && self.code.0.is_empty()
    }
}

/// An account a call instruction calls, see [`State::call_target`].
#[derive(Clone, Debug)]
pub struct CallTarget {
    /// Whether the account is cold (EIP-2929).
    pub cold: bool,
    /// Whether the account is empty (EIP-161).
    pub empty: bool,
    /// The account's code and its hash.
    pub code: (Code, Int),
}

/// Contract code, shared: cloning an account, reading its code or running it in a call frame
/// copies nothing. Serialized like [`Buf`], as 0x-prefixed hex.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Code(Bytes);

impl Code {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// The account an EIP-7702 delegation designator (`0xef0100 ++ address`) delegates to, or
    /// `None` if this is not one (or delegates to the zero address, which clears delegation).
    pub fn delegation(&self) -> Option<Acc> {
        if self.len() == 23 && self.starts_with(&[0xEF, 0x01, 0x00]) {
            let acc = Acc::from(&self[3..]);
            if acc.is_zero() { None } else { Some(acc) }
        } else {
            None
        }
    }
}

impl Deref for Code {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Code {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Takes the bytes without copying them.
impl From<Bytes> for Code {
    fn from(bytes: Bytes) -> Self {
        Self(bytes)
    }
}

/// Takes the vector without copying it.
impl From<Vec<u8>> for Code {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }
}

impl From<Buf> for Code {
    fn from(buf: Buf) -> Self {
        buf.into_vec().into()
    }
}

impl From<&[u8]> for Code {
    fn from(bytes: &[u8]) -> Self {
        Self(Bytes::copy_from_slice(bytes))
    }
}

/// Shares the bytes without copying them.
impl From<Code> for Bytes {
    fn from(code: Code) -> Self {
        code.0
    }
}

impl From<Code> for Buf {
    fn from(code: Code) -> Self {
        code.to_vec().into()
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("0x")?;
        for byte in self.0.iter() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl Serialize for Code {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Code {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Buf::deserialize(d)?.into())
    }
}

pub trait State {
    fn get(&mut self, acc: &Acc, key: &Int) -> Option<(Int, Int)>;
    fn put(&mut self, acc: &Acc, key: &Int, val: Int) -> Option<Int>;
    fn init(&mut self, acc: &Acc, key: &Int, val: Int);

    fn tget(&mut self, acc: &Acc, key: &Int) -> Option<Int>;
    fn tput(&mut self, acc: Acc, key: Int, val: Int) -> Option<Int>;

    fn inc_nonce(&mut self, acc: &Acc, nonce: Int) -> Int;
    fn set_value(&mut self, acc: &Acc, value: Int) -> Int;
    fn set_code(&mut self, acc: &Acc, code: Code, hash: Int) -> Int;
    fn set_auth(&mut self, src: &Acc, dst: &Acc);

    fn merge(&mut self, acc: &Acc, chain: Account);

    fn balance(&mut self, acc: &Acc) -> Option<Int>;
    fn nonce(&mut self, acc: &Acc) -> Option<Int>;
    fn code(&mut self, acc: &Acc) -> Option<(Code, Int)>;
    fn acc(&mut self, acc: &Acc) -> Option<Account>;

    fn is_cold_acc(&self, acc: &Acc) -> bool;
    fn is_cold_key(&self, acc: &Acc, key: &Int) -> bool;

    fn warm_acc(&mut self, acc: &Acc) -> bool;
    fn warm_key(&mut self, acc: &Acc, key: &Int) -> bool;

    fn create(&mut self, acc: Acc, info: Account);
    fn destroy(&mut self, acc: &Acc);

    fn hash(&mut self, number: u64, hash: Int);
    /// Records a log emitted by `acc` (the executing contract, `ADDRESS` of the frame).
    fn log(&mut self, acc: &Acc, data: Buf, topics: Vec<Int>);

    fn head(&self, number: u64) -> Option<Head>;
    fn auth(&self, acc: &Acc) -> Option<Acc>;
    fn created(&self) -> Vec<Acc>;
    fn destroyed(&self) -> Vec<Acc>;
    fn apply(&mut self);
    /// Amsterdam (EIP-8246): accounts destroyed in the transaction that created them keep
    /// their balance when [`Self::apply`] clears them.
    fn keep_destroyed_balance(&mut self, _keep: bool) {}
    /// EIP-7928 (Amsterdam): records that the transaction read `acc` the way the specification
    /// counts reads (after the gas checks that guard it). Reverts keep it.
    fn access(&mut self, _acc: &Acc) {}
    /// EIP-7928 (Amsterdam): records that the transaction read slot `key` of `acc`.
    fn access_key(&mut self, _acc: &Acc, _key: &Int) {}

    fn get_depth(&mut self) -> usize {
        0
    }
    fn set_depth(&mut self, _depth: usize) {}
    fn emit(&mut self, event: Event) -> usize;

    fn save_fetched(&mut self, _fetched: Fetched, _millis: f64) {}
    fn next_fetched(&mut self) -> Option<Fetched> {
        None
    }
    fn prefetched(&mut self, _: Vec<Fetched>) {}
    fn is_offline(&self) -> bool {
        false
    }
    fn fetch_stats(&self) -> (u64, f64) {
        (0, 0.0)
    }

    fn reset(&mut self) {}

    /// Take a state checkpoint; returns an opaque ID that can be passed to `revert_to`.
    fn checkpoint(&mut self) -> usize {
        0
    }
    /// Revert all state mutations since the given checkpoint.
    fn revert_to(&mut self, _checkpoint: usize) {}

    fn set_chain_id(&mut self, _id: u64) {}
    fn get_chain_id(&self) -> u64 {
        0
    }

    fn is_tracing(&self) -> bool {
        true
    }

    /// Whether trace-only events (reads, calls, returns, fees) are recorded; executors skip
    /// building them, and the copies they need, when this is `false`.
    fn records_trace(&self) -> bool {
        true
    }

    /// Returns a loaded slot's current and original values and whether it is cold, like
    /// [`Self::get`] followed by [`Self::is_cold_key`].
    fn get_with_warmth(&mut self, acc: &Acc, key: &Int) -> Option<(Int, Int, bool)> {
        let (current, original) = self.get(acc, key)?;
        Some((current, original, self.is_cold_key(acc, key)))
    }

    /// Returns a loaded slot's current value and warms it, returning whether it was cold, like
    /// [`Self::get`] followed by [`Self::warm_key`].
    fn get_warm(&mut self, acc: &Acc, key: &Int) -> Option<(Int, bool)> {
        let (current, _) = self.get(acc, key)?;
        Some((current, self.warm_key(acc, key)))
    }

    /// Writes a slot and warms it, like [`Self::warm_key`] followed by [`Self::put`].
    fn put_warm(&mut self, acc: &Acc, key: &Int, val: Int) -> Option<Int> {
        self.warm_key(acc, key);
        self.put(acc, key, val)
    }

    /// Passes a loaded slot's current and original values and whether it is cold to `accept`,
    /// and if it accepts, writes `val` and warms the slot: [`Self::get_with_warmth`], then
    /// [`Self::put_warm`], in one lookup where the state can. Returns `None` if the slot is not
    /// loaded, and whether `accept` accepted otherwise (a refusal changes nothing).
    fn store_warm_if(
        &mut self,
        acc: &Acc,
        key: &Int,
        val: Int,
        mut accept: impl FnMut(Int, Int, bool) -> bool,
    ) -> Option<bool>
    where
        Self: Sized,
    {
        let (current, original, cold) = self.get_with_warmth(acc, key)?;
        if !accept(current, original, cold) {
            return Some(false);
        }
        self.put_warm(acc, key, val);
        Some(true)
    }

    /// Whether `acc` is loaded. Unlike [`Self::acc`], copies nothing.
    fn has_acc(&mut self, acc: &Acc) -> bool {
        self.acc(acc).is_some()
    }

    /// The size of `acc`'s code, if loaded.
    fn code_size(&mut self, acc: &Acc) -> Option<usize> {
        self.code(acc).map(|(code, _)| code.len())
    }

    /// The hash of `acc`'s code, if loaded.
    fn code_hash(&mut self, acc: &Acc) -> Option<Int> {
        self.code(acc).map(|(_, hash)| hash)
    }

    /// `acc`'s code to run in a call frame, with its hash.
    fn frame_code(&mut self, acc: &Acc) -> Option<(Code, Int)> {
        self.code(acc)
    }

    /// What a call instruction needs to know about the account it calls, if loaded: whether it
    /// is cold, whether it is empty, and its code. States answer it with one lookup where they
    /// can. Like [`Self::acc`], records no read in a trace.
    fn call_target(&mut self, acc: &Acc) -> Option<CallTarget> {
        let account = self.acc(acc)?;
        Some(CallTarget {
            cold: self.is_cold_acc(acc),
            empty: account.is_empty(),
            code: account.code,
        })
    }

    /// Runs precompile `id` on `input` with `gas_limit`, like [`crate::pre::run`]. A state may
    /// answer from results it kept: a precompile's result depends on its input alone, and on
    /// the gas limit only in that it fails when the limit is below its cost.
    fn precompile(&mut self, id: u64, input: &[u8], gas_limit: i64) -> (bool, Vec<u8>, i64) {
        crate::pre::run(id, input, gas_limit)
    }

    /// Returns the jump table of `code`, whose hash is `hash`. States may cache it by hash.
    fn jump_table(&mut self, _hash: &Int, code: &[u8]) -> Arc<JumpTable> {
        Arc::new(JumpTable::new(code))
    }

    /// Tells the state that a frame is about to run the code whose hash is `hash`, a little
    /// before [`Self::jump_table`] asks for its table: a state that caches tables can start
    /// loading that one into the processor's cache.
    fn expect_code(&mut self, _hash: &Int) {}
}
