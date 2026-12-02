use std::{cell::RefCell, sync::Arc};

use crate::call::Head;
use crate::trace::{Event, Step};
use serde::{Deserialize, Serialize};
use yevm_base::math::{U256, lift};

use crate::{
    Acc, Call, Int, Result, ops,
    state::{Code, State},
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum HaltReason {
    OutOfGas,
    OutOfMemory,
    BadCopyRange,
    BadJump(usize),
    BadOpcode(u8),
    NonStatic,
    StackUnderflow,
    StackOverflow,
    GasBelowStipend,
    /// The transaction's sender cannot pay its value (only when the host skips the balance
    /// check, as `eth_call` does); the transaction fails without executing.
    OutOfFunds,
    /// A top-level create targets an address that already has a nonce or code.
    CreateCollision,
    /// A create returned code larger than the EIP-170 limit.
    CodeSizeLimit,
    /// A create returned code starting with `0xEF` (EIP-3541).
    InvalidCodePrefix,
    /// A precompile called by the transaction failed.
    PrecompileFailure,
}

#[derive(Debug)]
pub enum Fetch {
    Code(Acc),
    Nonce(Acc),
    Balance(Acc),
    Account(Acc),
    BlockHash(u64),
    StateCell(Acc, Int),
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub enum CallMode {
    Call(usize, usize),
    Static(usize, usize),
    Delegate(usize, usize),
    CallCode(usize, usize),
    Create(Acc),
    Create2(Acc),
}

impl CallMode {
    pub fn target(&self) -> Option<(usize, usize)> {
        match self {
            Self::Call(offset, size) => Some((*offset, *size)),
            Self::Static(offset, size) => Some((*offset, *size)),
            Self::Delegate(offset, size) => Some((*offset, *size)),
            Self::CallCode(offset, size) => Some((*offset, *size)),
            _ => None,
        }
    }

    pub fn created(&self) -> Option<Acc> {
        match self {
            Self::Create(acc) => Some(*acc),
            Self::Create2(acc) => Some(*acc),
            _ => None,
        }
    }
}

/// Result of [`Evm::fast_run`].
enum Fast {
    /// An instruction halted the frame.
    Halt(HaltReason),
    /// The step limit was reached.
    Limit,
    /// The next instruction must go through [`Evm::step`].
    Generic,
    /// Like [`Fast::Generic`], at a STOP or SELFDESTRUCT: a separate variant only so that these
    /// two get their own arms, the opcode `match` then spans every byte, and its jump table needs
    /// no range check.
    Edge,
}

pub enum StepResult {
    End,
    Ok,
    Call(Call, CallMode),
    Return(Vec<u8>),
    Revert(Vec<u8>),
    Halt(HaltReason),
    Fetch(Fetch),
}

impl From<HaltReason> for StepResult {
    fn from(reason: HaltReason) -> Self {
        StepResult::Halt(reason)
    }
}

/// A frame's gas. `limit - spent` is the execution gas left.
///
/// From Amsterdam (EIP-8037) a frame also holds a state gas reservoir. State charges draw on
/// it first and spill the rest into execution gas; a child frame takes the caller's whole
/// reservoir, and a failed frame returns to the reservoir it started with. Before Amsterdam
/// the state fields stay zero.
#[derive(Clone, Copy, Debug, Default)]
pub struct Gas {
    pub limit: i64,
    pub spent: i64,
    pub refund: i64,
    pub finalized: i64,
    /// State gas left in the reservoir.
    pub state: i64,
    /// The reservoir the frame started with (or had at its last commit); a failed frame
    /// returns to it.
    pub state_base: i64,
    /// State gas charged from execution gas because the reservoir ran out.
    pub spilled: i64,
    /// Spills made permanent by [`Self::state_commit`] (the top frame's delegations).
    pub committed: i64,
    /// Amsterdam, once the transaction settled: the gas it used before refunds (execution and
    /// state), the refund applied, the state gas it used, and its calldata floor, for block gas
    /// accounting (EIP-7778, EIP-8037).
    pub used: i64,
    pub refunded: i64,
    pub state_used: i64,
    pub floor: i64,
}

impl Gas {
    pub fn new(gas: u64) -> Self {
        Self {
            limit: gas as i64,
            ..Self::default()
        }
    }

    /// Gives the frame a state gas reservoir of `state`.
    pub fn with_state(mut self, state: i64) -> Self {
        self.state = state;
        self.state_base = state;
        self
    }

    /// Charges state gas now: from the reservoir, then from execution gas.
    pub fn state_charge(&mut self, gas: i64) -> EvmResult<()> {
        if self.state >= gas {
            self.state -= gas;
        } else if self.state + self.remaining() >= gas {
            let spill = gas - self.state;
            self.state = 0;
            self.spent += spill;
            self.spilled += spill;
        } else {
            return Err(EvmYield::Halt(HaltReason::OutOfGas));
        }
        Ok(())
    }

    /// Credits state gas back: first undoing spills, then into the reservoir.
    pub fn state_credit(&mut self, gas: i64) {
        let unspill = gas.min(self.spilled);
        self.spent -= unspill;
        self.spilled -= unspill;
        self.state += gas - unspill;
    }

    /// Undoes the frame's state charges after a revert or a halt: spills go back to execution
    /// gas, the reservoir to its base, and refunds are dropped.
    pub fn state_restore(&mut self) {
        self.spent -= self.spilled;
        self.spilled = 0;
        self.state = self.state_base;
        self.refund = 0;
    }

    /// Makes the state charges so far permanent: a later failure restores to this point.
    pub fn state_commit(&mut self) {
        self.committed += self.spilled;
        self.state_base = self.state;
        self.spilled = 0;
    }

    /// Pays spills back from the reservoir, after a child frame succeeded.
    pub fn state_repay(&mut self) {
        let repay = self.state.min(self.spilled);
        self.spent -= repay;
        self.state -= repay;
        self.spilled -= repay;
    }

    /// State gas the frame used out of a reservoir that started at `reservoir`.
    pub fn state_used(&self, reservoir: i64) -> i64 {
        reservoir - self.state + self.spilled + self.committed
    }

    pub fn remaining(&self) -> i64 {
        self.limit - self.spent //+ self.refund
    }

    pub fn refund(&mut self, gas: i64) -> EvmResult<()> {
        if self.refund + gas >= 0 {
            self.refund += gas;
            Ok(())
        } else {
            Err(EvmYield::Halt(HaltReason::OutOfGas))
        }
    }

    pub fn charge(&mut self, gas: i64) -> EvmResult<i64> {
        let rem = self.remaining();
        if rem >= gas {
            self.spent += gas;
            Ok(rem - gas)
        } else {
            self.spent += rem;
            Err(EvmYield::Halt(HaltReason::OutOfGas))
        }
    }

    /// Consumes the frame's execution gas after an exceptional halt; state charges are undone
    /// (the reservoir returns to its base).
    pub fn drain(&mut self) {
        self.spent = self.limit;
        self.refund = 0;
        self.state = self.state_base;
        self.spilled = 0;
    }
}

#[derive(Clone, Copy)]
pub struct Context {
    pub origin: Acc,
    pub is_static: bool,
    pub depth: usize,
    pub this: Acc,
}

#[derive(Debug)]
pub enum EvmYield {
    Halt(HaltReason),
    Fetch(Fetch),
    Return(Vec<u8>),
    Revert(Vec<u8>),
    Call(Call, CallMode),
}

pub type EvmResult<T> = std::result::Result<T, EvmYield>;

/// Stacks and memories of finished frames, reused by new frames on the same thread: a frame then
/// allocates neither, and its stack, pooled at the full stack limit, never grows.
mod spare {
    use super::{Evm, RefCell, U256};

    /// The most stacks (32 KiB each) and memories kept per thread.
    const FRAMES: usize = 64;
    /// Larger memories are freed rather than kept.
    const MEMORY: usize = 1 << 16;

    #[derive(Default)]
    struct Spare {
        stacks: Vec<Vec<U256>>,
        memories: Vec<Vec<u8>>,
    }

    thread_local! {
        static SPARE: RefCell<Spare> = RefCell::default();
    }

    pub(super) fn stack() -> Vec<U256> {
        SPARE
            .try_with(|spare| spare.borrow_mut().stacks.pop())
            .ok()
            .flatten()
            .unwrap_or_else(|| Vec::with_capacity(Evm::STACK_SIZE_LIMIT))
    }

    pub(super) fn memory() -> Vec<u8> {
        SPARE
            .try_with(|spare| spare.borrow_mut().memories.pop())
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Keeps `stack` and `memory` for later frames, emptied.
    pub(super) fn keep(mut stack: Vec<U256>, mut memory: Vec<u8>) {
        let _ = SPARE.try_with(|spare| {
            let mut spare = spare.borrow_mut();
            if stack.capacity() >= Evm::STACK_SIZE_LIMIT && spare.stacks.len() < FRAMES {
                stack.clear();
                spare.stacks.push(stack);
            }
            if (1..=MEMORY).contains(&memory.capacity()) && spare.memories.len() < FRAMES {
                memory.clear();
                spare.memories.push(memory);
            }
        });
    }
}

impl Drop for Evm {
    fn drop(&mut self) {
        spare::keep(
            std::mem::take(&mut self.stack),
            std::mem::take(&mut self.memory),
        );
    }
}

pub struct Evm {
    pub pc: usize,
    pub gas: Gas,
    /// The stack as native words; instructions read and push [`Int`]s through [`Self::peek`]
    /// and [`Self::push`], see [`word`] and [`int`].
    pub stack: Vec<U256>,
    pub memory: Vec<u8>,
    /// The frame's code, shared with the account and other frames running the same code.
    pub code: Code,
    /// The `JUMPDEST`s of `code`, analysed on the first jump unless set by the executor.
    jumpdests: Option<Arc<JumpTable>>,
    /// The block header, shared by every frame of the transaction.
    pub head: Arc<Head>,
    pub ret: Vec<u8>,

    pub chain_id: Int,
    pub gas_price: Int,
    pub blob_hashes: Vec<Int>,
    pub(crate) pending_stack_pops: usize,
    /// Values pushed by the instruction being executed; no instruction pushes more than one.
    pub(crate) pending_stack_push: [U256; 1],
    pub(crate) pending_stack_push_len: usize,
    pub(crate) pending_gas_charge: i64,
    pub(crate) pending_gas_refund: i64,
    /// State gas the instruction draws from the reservoir, spills into execution gas (also in
    /// `pending_gas_charge`), and credits back.
    pub(crate) pending_state: i64,
    pub(crate) pending_spill: i64,
    pub(crate) pending_state_credit: i64,
    /// Whether the call or create the instruction yields charged a new account's state gas,
    /// which is credited back if the child fails (EIP-8037).
    pub new_account_charged: bool,
    /// The code (and its hash) the frame of the call the instruction yields will run, loaded
    /// by the instruction with the account it calls, so the executor need not look it up again.
    pub(crate) callee_code: Option<(Code, Int)>,
    /// Accounts and slots the instruction read (EIP-7928), recorded in the state once it
    /// completes or halts.
    pub(crate) pending_access: Vec<Acc>,
    pub(crate) pending_access_keys: Vec<(Acc, Int)>,
    pub(crate) pending_acc_warmup: [Acc; 2],
    pub(crate) pending_acc_count: usize,

    /// The step being traced; boxed since it exists only when tracing and frames are moved.
    pub(crate) step: Option<Box<Step>>,
}

impl Evm {
    pub const STACK_SIZE_LIMIT: usize = 1024;
    // Max memory size in bytes: (2^32 - 1) = 4Gb.
    // Sanity check: (16 * 2^20) = 16Mb in practice.
    pub const MEMORY_SIZE_LIMIT: usize = (1_usize << 24);

    pub fn new(
        head: impl Into<Arc<Head>>,
        code: impl Into<Code>,
        gas: u64,
        chain_id: Int,
        gas_price: Int,
        blob_hashes: Vec<Int>,
    ) -> Self {
        let code: Code = code.into();
        Self {
            pc: 0,
            gas: Gas::new(gas),
            // Frames without code need no stack or memory; others reuse those of finished frames.
            stack: if code.is_empty() {
                Vec::new()
            } else {
                spare::stack()
            },
            memory: if code.is_empty() {
                Vec::new()
            } else {
                spare::memory()
            },
            jumpdests: None,
            code,
            head: head.into(),
            ret: Vec::new(),
            chain_id,
            gas_price,
            blob_hashes,
            pending_stack_pops: 0,
            pending_stack_push: [U256::ZERO; 1],
            pending_stack_push_len: 0,
            pending_gas_charge: 0,
            pending_gas_refund: 0,
            pending_state: 0,
            pending_spill: 0,
            pending_state_credit: 0,
            new_account_charged: false,
            callee_code: None,
            pending_access: Vec::new(),
            pending_access_keys: Vec::new(),
            pending_acc_warmup: [Acc::ZERO; 2],
            pending_acc_count: 0,
            step: None,
        }
    }

    /// Returns whether `acc` is cold: neither warm in `state` nor warmed by the instruction being
    /// executed (whose warm-ups reach `state` only once it completes).
    pub fn is_cold_acc(&self, state: &(impl State + ?Sized), acc: &Acc) -> bool {
        state.is_cold_acc(acc) && !self.pending_acc_warmup[..self.pending_acc_count].contains(acc)
    }

    /// Uses `jumpdests`, the analysis of this frame's code, instead of analysing it again.
    pub fn set_jump_table(&mut self, jumpdests: Arc<JumpTable>) {
        self.jumpdests = Some(jumpdests);
    }

    /// Returns whether a jump to `pc` lands on a `JUMPDEST` instruction.
    pub fn is_jumpdest(&mut self, pc: usize) -> bool {
        let code = &self.code;
        self.jumpdests
            .get_or_insert_with(|| Arc::new(JumpTable::new(code)))
            .contains(pc)
    }

    pub fn peek_usize<const N: usize>(&mut self) -> EvmResult<[usize; N]> {
        let mut ret = [0usize; N];
        let pop = self.peek::<N>()?;
        for (i, item) in ret.iter_mut().enumerate() {
            *item = pop[i].as_usize();
        }
        Ok(ret)
    }

    pub fn peek<const N: usize>(&mut self) -> EvmResult<[Int; N]> {
        let mut ret = [Int::ZERO; N];
        if self.stack.len() < N {
            return Err(EvmYield::Halt(HaltReason::StackUnderflow));
        }
        for (slot, value) in ret.iter_mut().zip(self.stack.iter().rev()) {
            *slot = int(*value);
        }
        self.pending_stack_pops = N;
        Ok(ret)
    }

    #[inline]
    pub fn apply(&mut self, state: &mut impl State) {
        // `peek` checked that the stack holds the popped values.
        let len = self.stack.len().saturating_sub(self.pending_stack_pops);
        self.stack.truncate(len);
        self.pending_stack_pops = 0;

        self.stack
            .extend_from_slice(&self.pending_stack_push[..self.pending_stack_push_len]);
        self.pending_stack_push_len = 0;

        self.gas.spent += self.pending_gas_charge;
        self.pending_gas_charge = 0;

        self.gas.refund += self.pending_gas_refund;
        self.pending_gas_refund = 0;

        self.gas.state -= self.pending_state;
        self.gas.spilled += self.pending_spill;
        self.pending_state = 0;
        self.pending_spill = 0;
        if self.pending_state_credit != 0 {
            self.gas.state_credit(self.pending_state_credit);
            self.pending_state_credit = 0;
        }

        for i in 0..self.pending_acc_count {
            state.warm_acc(&self.pending_acc_warmup[i]);
        }
        self.pending_acc_count = 0;

        for acc in self.pending_access.drain(..) {
            state.access(&acc);
        }
        for (acc, key) in self.pending_access_keys.drain(..) {
            state.access_key(&acc, &key);
        }
    }

    pub fn reset(&mut self) {
        self.pending_stack_pops = 0;
        self.pending_stack_push_len = 0;
        self.pending_gas_charge = 0;
        self.pending_gas_refund = 0;
        self.pending_state = 0;
        self.pending_spill = 0;
        self.pending_state_credit = 0;
        self.new_account_charged = false;
        self.callee_code = None;
        self.pending_access.clear();
        self.pending_access_keys.clear();
        self.pending_acc_count = 0;
    }

    /// Records that the instruction read `acc` (EIP-7928, Amsterdam).
    pub fn access(&mut self, acc: &Acc) {
        if self.head.spec.is(crate::Spec::Amsterdam) {
            self.pending_access.push(*acc);
        }
    }

    /// Records that the instruction read slot `key` of `acc` (EIP-7928, Amsterdam).
    pub fn access_key(&mut self, acc: &Acc, key: &Int) {
        if self.head.spec.is(crate::Spec::Amsterdam) {
            self.pending_access_keys.push((*acc, *key));
        }
    }

    /// The gas expanding memory to cover `regions` would cost, without expanding it.
    pub fn mem_expand_cost(&self, regions: &[(usize, usize)]) -> i64 {
        let len = self.memory.len();
        let end = regions
            .iter()
            .filter(|(_, size)| *size > 0)
            .map(|(offset, size)| offset.saturating_add(*size).div_ceil(32) * 32)
            .max()
            .unwrap_or(0);
        if end <= len {
            return 0;
        }
        let (old, new) = ((len / 32) as i64, (end / 32) as i64);
        (new * new / 512 + 3 * new) - (old * old / 512 + 3 * old)
    }

    /// The fork rules of the block.
    pub fn spec(&self) -> crate::Spec {
        self.head.spec
    }

    /// Charges state gas (EIP-8037): from the reservoir, then from execution gas.
    pub fn state_charge(&mut self, gas: i64) -> EvmResult<()> {
        let reservoir = self.gas.state - self.pending_state;
        if gas <= reservoir {
            self.pending_state += gas;
            return Ok(());
        }
        let spill = gas - reservoir;
        if spill > self.gas_remaining() {
            return Err(EvmYield::Halt(HaltReason::OutOfGas));
        }
        self.pending_state += reservoir;
        self.pending_gas_charge += spill;
        self.pending_spill += spill;
        Ok(())
    }

    /// Credits state gas back once the instruction completes (EIP-8037).
    pub fn state_credit(&mut self, gas: i64) {
        self.pending_state_credit += gas;
    }

    #[inline]
    pub fn push(&mut self, int: Int) -> EvmResult<()> {
        let effective = self
            .stack
            .len()
            .saturating_sub(self.pending_stack_pops)
            .saturating_add(self.pending_stack_push_len);
        if effective >= Self::STACK_SIZE_LIMIT {
            return Err(EvmYield::Halt(HaltReason::StackOverflow));
        }
        // Indexing enforces that an instruction pushes at most one value.
        self.pending_stack_push[self.pending_stack_push_len] = word(int);
        self.pending_stack_push_len += 1;
        Ok(())
    }

    pub fn warm_acc(&mut self, acc: &Acc) {
        self.pending_acc_warmup[self.pending_acc_count] = *acc;
        self.pending_acc_count += 1;
    }

    pub fn gas_remaining(&self) -> i64 {
        self.gas.remaining() - self.pending_gas_charge
    }

    pub fn gas_charge(&mut self, gas: i64) -> EvmResult<()> {
        if gas > self.gas_remaining() {
            self.pending_gas_charge += self.gas.remaining();
            return Err(EvmYield::Halt(HaltReason::OutOfGas));
        }
        self.pending_gas_charge += gas;
        Ok(())
    }

    pub fn gas_refund(&mut self, gas: i64) -> EvmResult<()> {
        self.pending_gas_refund += gas;
        Ok(())
    }

    pub fn mem_expand(&mut self, offset: usize, size: usize) -> EvmResult<()> {
        if size == 0 {
            return Ok(());
        }
        mem_check(offset, size)?;
        let len = self.memory.len();
        let end = (offset + size).div_ceil(32) * 32;
        if end > len {
            let old_words = (len / 32) as i64;
            let new_words = (end / 32) as i64;
            let cost = (new_words * new_words / 512 + 3 * new_words)
                - (old_words * old_words / 512 + 3 * old_words);
            self.gas_charge(cost)?;
            grow_zeroed(&mut self.memory, end);
        }
        Ok(())
    }

    /// Expand memory to cover all given regions and charge gas once for the combined expansion.
    /// Per EVM spec, CALL/DELEGATECALL/etc. charge for expansion to max(args, ret) in one step.
    pub fn mem_expand_max(&mut self, regions: &[(usize, usize)]) -> EvmResult<()> {
        let mut max_end = self.memory.len();
        for (offset, size) in regions {
            if *size > 0 {
                mem_check(*offset, *size)?;
                let end = (offset + size).div_ceil(32) * 32;
                max_end = max_end.max(end);
            }
        }
        let len = self.memory.len();
        if max_end > len {
            let old_words = (len / 32) as i64;
            let new_words = (max_end / 32) as i64;
            let cost = (new_words * new_words / 512 + 3 * new_words)
                - (old_words * old_words / 512 + 3 * old_words);
            self.gas_charge(cost)?;
            grow_zeroed(&mut self.memory, max_end);
        }
        Ok(())
    }

    pub fn mem_put(&mut self, offset: usize, size: usize, source: &[u8]) -> EvmResult<()> {
        self.mem_expand(offset, size)?;
        if size > 0 && !source.is_empty() {
            let len = source.len().min(size);
            self.memory[offset..offset + len].copy_from_slice(&source[..len]);
        }
        Ok(())
    }

    /// Reads memory without expanding it (bytes past its end read as zero), for instructions
    /// that may still need to fetch state before they charge for the expansion.
    pub fn mem_peek(&self, offset: usize, size: usize) -> Vec<u8> {
        let lo = offset.min(self.memory.len());
        let hi = offset.saturating_add(size).min(self.memory.len());
        let mut ret = vec![0u8; size];
        ret[..hi - lo].copy_from_slice(&self.memory[lo..hi]);
        ret
    }

    pub fn mem_get(&mut self, offset: usize, size: usize) -> EvmResult<Vec<u8>> {
        // An empty range may start anywhere, past the memory too.
        if size == 0 {
            return Ok(Vec::new());
        }
        self.mem_expand(offset, size)?;
        // The expansion covers `offset..offset + size`.
        Ok(self.memory[offset..offset + size].to_vec())
    }

    pub fn data(&self, pc: usize) -> Vec<u8> {
        let op = self.code[pc];
        let len = match op {
            0x60..0x80 => op as usize - 0x60 + 1, // PUSH{1..32}
            _ => 0,
        };
        let lo = (pc + 1).min(self.code.len());
        let hi = (pc + 1 + len).min(self.code.len());
        let mut ret = vec![0; len];
        let len = hi - lo;
        ret[0..len].copy_from_slice(&self.code[lo..hi]);
        ret
    }

    /// Executes instructions until one needs the executor (a call, a return, a revert, a halt or
    /// a fetch) or `limit` instructions ran, and returns its result (`StepResult::Ok` when the
    /// limit was reached) with the number of instructions executed.
    pub fn run(
        &mut self,
        ctx: &Context,
        call: &Call,
        state: &mut impl State,
        limit: u64,
    ) -> Result<(StepResult, u64)> {
        // The executor charges some costs (a transaction's intrinsic gas) through the pending
        // effects; settle them, since the fast path reads the gas and stack directly.
        self.apply(state);
        // Step and trace events need the generic path for every instruction.
        let fast = !state.records_trace();
        let mut steps = 0;
        loop {
            if fast {
                let fast = if limit == u64::MAX {
                    self.fast_run::<false, _>(ctx, call, state, limit, &mut steps)
                } else {
                    self.fast_run::<true, _>(ctx, call, state, limit, &mut steps)
                };
                match fast {
                    Fast::Halt(reason) => return Ok((StepResult::Halt(reason), steps)),
                    Fast::Limit => return Ok((StepResult::Ok, steps)),
                    Fast::Generic | Fast::Edge => {}
                }
            }
            if steps >= limit {
                return Ok((StepResult::Ok, steps));
            }
            steps += 1;
            match self.step(ctx, call, state)? {
                StepResult::Ok => {}
                result => return Ok((result, steps)),
            }
        }
    }

    /// Executes the instructions starting at `pc` directly on the stack, for as long as they are
    /// not calls, creations, returns or halts. Instructions that read state (storage, transient
    /// storage, balances, code sizes and hashes, logs) run here when the state holds what they
    /// read; otherwise, and for their out-of-gas and static-call failures, they go to
    /// [`Self::step`], whose deferred effects let an instruction be retried after a fetch. Runs
    /// only without a recorded trace, so it emits no events. Mirrors the instructions in [`ops`]
    /// exactly. With `COUNT`, counts executed instructions in `steps`, up to `limit`; without
    /// it (no step limit) counts nothing.
    ///
    /// The stack is used through a raw pointer, with its length and capacity in locals (the
    /// capacity capped at the stack limit, so that a push checks one bound), and the remaining
    /// gas in a local; both are written back on exit.
    ///
    /// Returns [`Fast::Generic`] at the first instruction it does not execute, with `pc` at it.
    #[inline(always)]
    fn fast_run<const COUNT: bool, S: State>(
        &mut self,
        ctx: &Context,
        call: &Call,
        state: &mut S,
        limit: u64,
        steps: &mut u64,
    ) -> Fast {
        // Disjoint field borrows: the loop below never calls methods on `self`.
        let code: &[u8] = &self.code;
        let mut remaining = self.gas.limit - self.gas.spent;
        let mut pc = self.pc;
        let stack = &mut self.stack;
        let mut sp = stack.len();
        // Room for the whole stack up front (pooled stacks already have it), so a push checks
        // only the stack limit and the stack never moves.
        if stack.capacity() < Self::STACK_SIZE_LIMIT {
            stack.reserve_exact(Self::STACK_SIZE_LIMIT - sp);
        }
        let base = stack.as_mut_ptr();
        let memory = &mut self.memory;
        // The jump table, analysed here unless the executor set it (code nearly always jumps).
        let table: &JumpTable = self
            .jumpdests
            .get_or_insert_with(|| Arc::new(JumpTable::new(code)));
        let jumpdests: &[u8] = &table.bits;
        // The code with zero bytes after it. The table is the analysis of this code (shared only
        // by frames running code with the same hash), so `padded` starts with `code`.
        let padded: &[u8] = &table.padded;
        debug_assert!(padded.len() == code.len() + JumpTable::PADDING && padded.starts_with(code));
        // In the loop `pc` stays at most 32 past the end of the code (a PUSH32 at its last byte),
        // so that it, and the PUSH data after it, index within `padded`. A frame never enters
        // past the end (the generic path stops there), but this keeps it a local invariant.
        if self.pc > code.len() || padded.len() != code.len() + JumpTable::PADDING {
            return Fast::Generic;
        }
        let refund = &mut self.gas.refund;
        let head: &Head = &self.head;
        let spec = head.spec;
        let amsterdam = spec.is(crate::Spec::Amsterdam);
        let ret: &[u8] = &self.ret;
        let chain_id = self.chain_id;
        let gas_price = self.gas_price;
        let blob_hashes: &[Int] = &self.blob_hashes;
        let code_len = code.len();

        macro_rules! charge {
            ($gas:expr) => {{
                let gas: i64 = $gas;
                if remaining < gas {
                    break Fast::Halt(HaltReason::OutOfGas);
                }
                remaining -= gas;
            }};
        }
        macro_rules! operands {
            ($n:expr) => {{
                if sp < $n {
                    break Fast::Halt(HaltReason::StackUnderflow);
                }
                sp
            }};
        }
        // The word at `index` (below `sp`), and writing one (at or below `sp`, below the limit).
        macro_rules! at {
            ($index:expr) => {
                // SAFETY: callers index below `sp`, which is within the initialized words.
                unsafe { *base.add($index) }
            };
        }
        macro_rules! put {
            ($index:expr, $value:expr) => {{
                let value: U256 = $value;
                // SAFETY: callers write at most at `sp`, which is below the stack limit, within the
                // capacity reserved above.
                unsafe { base.add($index).write(value) }
            }};
        }
        // Replaces the top two words with `f(top, second)`.
        macro_rules! binary {
            ($gas:expr, |$a:ident, $b:ident| $result:expr) => {{
                charge!($gas);
                let len = operands!(2);
                let $a = at!(len - 1);
                let $b = at!(len - 2);
                put!(len - 2, $result);
                sp = len - 1;
                pc += 1;
            }};
        }
        // Replaces the top word with `f(top)`.
        macro_rules! unary {
            ($gas:expr, |$x:ident| $result:expr) => {{
                charge!($gas);
                let len = operands!(1);
                let $x = at!(len - 1);
                put!(len - 1, $result);
                pc += 1;
            }};
        }
        macro_rules! push {
            ($value:expr) => {{
                let value: U256 = $value;
                if sp >= Self::STACK_SIZE_LIMIT {
                    break Fast::Halt(HaltReason::StackOverflow);
                }
                put!(sp, value);
                sp += 1;
            }};
        }
        // Expands memory to cover `size` bytes at `offset` (checked by `memory_range`),
        // charging like `Evm::mem_expand`.
        macro_rules! expand {
            ($offset:expr, $size:expr) => {{
                let end = ($offset + $size).div_ceil(32) * 32;
                let len = memory.len();
                if end > len {
                    let (old, new) = ((len / 32) as i64, (end / 32) as i64);
                    charge!((new * new / 512 + 3 * new) - (old * old / 512 + 3 * old));
                    grow_zeroed(memory, end);
                }
            }};
        }
        // Resolves a jump destination, or halts with the destination `BadJump` reports.
        macro_rules! jump_target {
            ($dst:expr) => {{
                let dst = usize::try_from($dst).unwrap_or(usize::MAX);
                if !jumpdests
                    .get(dst / 8)
                    .is_some_and(|bits| bits & (1 << (dst % 8)) != 0)
                {
                    break Fast::Halt(HaltReason::BadJump(dst));
                }
                dst
            }};
        }
        macro_rules! memory_range {
            ($offset:expr, $size:expr) => {{
                match memory_offset($offset, $size) {
                    Some(offset) => offset,
                    None => break Fast::Halt(HaltReason::OutOfMemory),
                }
            }};
        }
        // PUSHn: the next `n` code bytes, zero-padded past the end of the code.
        macro_rules! push_n {
            ($n:literal) => {{
                charge!(3);
                const N: usize = $n;
                // SAFETY: the PUSH is at `pc < code.len()` (the bytes after the code are zero),
                // so its data ends at most 32 bytes past the code, within `padded`; past the end
                // of the code it reads zeros, as the zero-padded immediate is defined.
                let data = unsafe { &*padded.as_ptr().add(pc + 1).cast::<[u8; N]>() };
                push!(push_value::<N>(data));
                pc += N + 1;
            }};
        }
        macro_rules! dup_n {
            ($n:literal) => {{
                charge!(3);
                let len = operands!($n);
                push!(at!(len - $n));
                pc += 1;
            }};
        }
        macro_rules! swap_n {
            ($n:literal) => {{
                charge!(3);
                let len = operands!($n + 1);
                // Through registers rather than `ptr::swap`'s temporary on the frame.
                let (top, other) = (at!(len - 1), at!(len - 1 - $n));
                put!(len - 1, other);
                put!(len - 1 - $n, top);
                pc += 1;
            }};
        }
        // Leaves the instruction at `pc` to the generic path (uncounted here).
        macro_rules! generic {
            () => {{
                if COUNT {
                    *steps -= 1;
                }
                break Fast::Generic;
            }};
        }
        // Like `generic!`, as `Fast::Edge`.
        macro_rules! edge {
            () => {{
                if COUNT {
                    *steps -= 1;
                }
                break Fast::Edge;
            }};
        }
        // Pushes a value of the call or block environment, for 2 gas.
        macro_rules! env {
            ($value:expr) => {{
                charge!(2);
                push!($value);
                pc += 1;
            }};
        }
        // The size of a memory range, or an out-of-memory halt.
        macro_rules! copy_size {
            ($size:expr) => {{
                match usize::try_from($size) {
                    Ok(size) if size <= Self::MEMORY_SIZE_LIMIT => size,
                    _ => break Fast::Halt(HaltReason::OutOfMemory),
                }
            }};
        }
        let flag = |b: bool| U256::from(b as u8);
        // Signed order is unsigned order with the sign bit flipped.
        let signed = |x: U256| x ^ (U256::ONE << 255);

        let result = loop {
            if COUNT && *steps >= limit {
                break Fast::Limit;
            }
            // SAFETY: `pc <= code.len() + 32 < padded.len()`, see above: past the end of the code
            // the loop reads only zero (STOP) bytes, which leave it.
            let op = unsafe { *padded.get_unchecked(pc) };
            if COUNT {
                *steps += 1;
            }
            match op {
                0x00 | 0xFF => edge!(),
                0x01 => binary!(3, |a, b| a.wrapping_add(b)),
                0x02 => binary!(5, |a, b| a.wrapping_mul(b)),
                0x03 => binary!(3, |a, b| a.wrapping_sub(b)),
                0x04 => binary!(5, |a, b| if b.is_zero() { U256::ZERO } else { a / b }),
                0x06 => binary!(5, |a, b| if b.is_zero() { U256::ZERO } else { a % b }),
                0x0B => binary!(5, |b, x| {
                    if b >= U256::from(32u32) {
                        x
                    } else {
                        let b = b.saturating_to::<usize>();
                        let mask = if b == 31 {
                            U256::MAX
                        } else {
                            (U256::ONE << (b * 8 + 8)) - U256::ONE
                        };
                        if x.bit(b * 8 + 7) {
                            x | !mask
                        } else {
                            x & mask
                        }
                    }
                }),
                0x10 => binary!(3, |a, b| flag(a < b)),
                0x11 => binary!(3, |a, b| flag(a > b)),
                0x12 => binary!(3, |a, b| flag(signed(a) < signed(b))),
                0x13 => binary!(3, |a, b| flag(signed(a) > signed(b))),
                0x14 => binary!(3, |a, b| flag(a == b)),
                0x15 => unary!(3, |x| flag(x.is_zero())),
                0x16 => binary!(3, |a, b| a & b),
                0x17 => binary!(3, |a, b| a | b),
                0x18 => binary!(3, |a, b| a ^ b),
                0x19 => unary!(3, |x| !x),
                0x1A => binary!(3, |index, value| match usize::try_from(index) {
                    Ok(index) if index < 32 => U256::from(value.byte(31 - index)),
                    _ => U256::ZERO,
                }),
                0x1B => binary!(3, |shift, value| value << shift),
                0x1C => binary!(3, |shift, value| value >> shift),
                0x1D => binary!(3, |shift, value| value
                    .arithmetic_shr(shift.saturating_to::<usize>())),
                // KECCAK256
                0x20 => {
                    charge!(30);
                    let len = operands!(2);
                    let (offset, size) = (at!(len - 1), at!(len - 2));
                    let Some(size) = usize::try_from(size)
                        .ok()
                        .filter(|&size| size <= Self::MEMORY_SIZE_LIMIT)
                    else {
                        break Fast::Halt(HaltReason::OutOfMemory);
                    };
                    let offset = if size == 0 {
                        0
                    } else {
                        memory_range!(offset, size)
                    };
                    charge!(6 * size.div_ceil(32) as i64);
                    // alloy's keccak, which caches hashes of short inputs (mapping slots) in
                    // builds with its `keccak-cache-global` feature, such as reth's.
                    let hash = if size == 0 {
                        alloy_primitives::KECCAK256_EMPTY
                    } else {
                        expand!(offset, size);
                        alloy_primitives::keccak256(&memory[offset..offset + size])
                    };
                    put!(len - 2, U256::from_be_bytes(hash.0));
                    sp = len - 1;
                    pc += 1;
                }
                // ADDRESS
                0x30 => {
                    charge!(2);
                    push!(word(ctx.this.to()));
                    pc += 1;
                }
                // CALLER
                0x33 => {
                    charge!(2);
                    push!(word(call.by.to()));
                    pc += 1;
                }
                // CALLVALUE
                0x34 => {
                    charge!(2);
                    push!(word(call.eth));
                    pc += 1;
                }
                // CALLDATALOAD, zero-padded past the end of the calldata
                0x35 => unary!(3, |offset| {
                    let data = &call.data.0;
                    let mut bytes = [0u8; 32];
                    if let Ok(offset) = usize::try_from(offset)
                        && offset < data.len()
                    {
                        // A whole word is one unaligned load. (A copy from a subslice is not:
                        // the compiler merges it with the tail's copy into a memcpy call.)
                        if offset + 32 <= data.len() {
                            // SAFETY: `offset + 32 <= data.len()`, so the 32 bytes read are in
                            // `data`; `[u8; 32]` has no alignment or validity requirement.
                            bytes = unsafe {
                                data.as_ptr()
                                    .add(offset)
                                    .cast::<[u8; 32]>()
                                    .read_unaligned()
                            };
                        } else {
                            let len = data.len() - offset;
                            bytes[..len].copy_from_slice(&data[offset..]);
                        }
                    }
                    U256::from_be_bytes(bytes)
                }),
                // CALLDATASIZE
                0x36 => {
                    charge!(2);
                    push!(U256::from(call.data.0.len()));
                    pc += 1;
                }
                // POP
                0x50 => {
                    charge!(2);
                    let len = operands!(1);
                    sp = len - 1;
                    pc += 1;
                }
                // MLOAD
                0x51 => {
                    charge!(3);
                    let len = operands!(1);
                    let offset = memory_range!(at!(len - 1), 32);
                    expand!(offset, 32);
                    let mut bytes = [0u8; 32];
                    bytes.copy_from_slice(&memory[offset..offset + 32]);
                    put!(len - 1, U256::from_be_bytes(bytes));
                    pc += 1;
                }
                // MSTORE
                0x52 => {
                    charge!(3);
                    let len = operands!(2);
                    let offset = memory_range!(at!(len - 1), 32);
                    expand!(offset, 32);
                    memory[offset..offset + 32].copy_from_slice(&at!(len - 2).to_be_bytes::<32>());
                    sp = len - 2;
                    pc += 1;
                }
                // MSTORE8
                0x53 => {
                    charge!(3);
                    let len = operands!(2);
                    let offset = memory_range!(at!(len - 1), 1);
                    expand!(offset, 1);
                    memory[offset] = at!(len - 2).byte(0);
                    sp = len - 2;
                    pc += 1;
                }
                // JUMP
                0x56 => {
                    charge!(8);
                    let len = operands!(1);
                    let dst = jump_target!(at!(len - 1));
                    sp = len - 1;
                    pc = dst;
                }
                // JUMPI
                0x57 => {
                    charge!(10);
                    let len = operands!(2);
                    if at!(len - 2).is_zero() {
                        pc += 1;
                    } else {
                        pc = jump_target!(at!(len - 1));
                    }
                    sp = len - 2;
                }
                // PC
                0x58 => {
                    charge!(2);
                    push!(U256::from(pc));
                    pc += 1;
                }
                // MSIZE
                0x59 => {
                    charge!(2);
                    push!(U256::from(memory.len()));
                    pc += 1;
                }
                // GAS
                0x5A => {
                    charge!(2);
                    push!(U256::from(remaining.max(0) as u64));
                    pc += 1;
                }
                // JUMPDEST
                0x5B => {
                    charge!(1);
                    pc += 1;
                }
                // PUSH0
                0x5F => {
                    charge!(2);
                    push!(U256::ZERO);
                    pc += 1;
                }
                // PUSH1..PUSH32, DUP1..DUP16 and SWAP1..SWAP16 get an arm per opcode, so that
                // they share the match's jump table and their sizes are constants.
                0x60 => push_n!(1),
                0x61 => push_n!(2),
                0x62 => push_n!(3),
                0x63 => push_n!(4),
                0x64 => push_n!(5),
                0x65 => push_n!(6),
                0x66 => push_n!(7),
                0x67 => push_n!(8),
                0x68 => push_n!(9),
                0x69 => push_n!(10),
                0x6A => push_n!(11),
                0x6B => push_n!(12),
                0x6C => push_n!(13),
                0x6D => push_n!(14),
                0x6E => push_n!(15),
                0x6F => push_n!(16),
                0x70 => push_n!(17),
                0x71 => push_n!(18),
                0x72 => push_n!(19),
                0x73 => push_n!(20),
                0x74 => push_n!(21),
                0x75 => push_n!(22),
                0x76 => push_n!(23),
                0x77 => push_n!(24),
                0x78 => push_n!(25),
                0x79 => push_n!(26),
                0x7A => push_n!(27),
                0x7B => push_n!(28),
                0x7C => push_n!(29),
                0x7D => push_n!(30),
                0x7E => push_n!(31),
                0x7F => push_n!(32),
                0x80 => dup_n!(1),
                0x81 => dup_n!(2),
                0x82 => dup_n!(3),
                0x83 => dup_n!(4),
                0x84 => dup_n!(5),
                0x85 => dup_n!(6),
                0x86 => dup_n!(7),
                0x87 => dup_n!(8),
                0x88 => dup_n!(9),
                0x89 => dup_n!(10),
                0x8A => dup_n!(11),
                0x8B => dup_n!(12),
                0x8C => dup_n!(13),
                0x8D => dup_n!(14),
                0x8E => dup_n!(15),
                0x8F => dup_n!(16),
                0x90 => swap_n!(1),
                0x91 => swap_n!(2),
                0x92 => swap_n!(3),
                0x93 => swap_n!(4),
                0x94 => swap_n!(5),
                0x95 => swap_n!(6),
                0x96 => swap_n!(7),
                0x97 => swap_n!(8),
                0x98 => swap_n!(9),
                0x99 => swap_n!(10),
                0x9A => swap_n!(11),
                0x9B => swap_n!(12),
                0x9C => swap_n!(13),
                0x9D => swap_n!(14),
                0x9E => swap_n!(15),
                0x9F => swap_n!(16),
                0x05 => binary!(5, |a, b| sdiv(a, b)),
                0x07 => binary!(5, |a, b| smod(a, b)),
                // ADDMOD, MULMOD
                0x08 | 0x09 => {
                    charge!(8);
                    let len = operands!(3);
                    let (a, b, m) = (at!(len - 1), at!(len - 2), at!(len - 3));
                    put!(
                        len - 3,
                        if op == 0x08 {
                            a.add_mod(b, m)
                        } else {
                            ops::mulmod::mul_mod(a, b, m)
                        }
                    );
                    sp = len - 2;
                    pc += 1;
                }
                // EXP: 10 gas and 50 per byte of the exponent (EIP-160)
                0x0A => {
                    let len = operands!(2);
                    let (a, b) = (at!(len - 1), at!(len - 2));
                    let bytes = (256 - b.leading_zeros()).div_ceil(8) as i64;
                    charge!(10 + 50 * bytes);
                    put!(len - 2, a.pow(b));
                    sp = len - 1;
                    pc += 1;
                }
                // ORIGIN, GASPRICE, CODESIZE, RETURNDATASIZE and the block's fields
                0x32 => env!(word(ctx.origin.to())),
                0x38 => env!(U256::from(code_len)),
                0x3A => env!(word(gas_price)),
                0x3D => env!(U256::from(ret.len())),
                0x41 => env!(word(head.coinbase.to())),
                0x42 => env!(word(head.timestamp)),
                0x43 => env!(word(head.number.to())),
                0x44 => env!(word(head.prevrandao)),
                0x45 => env!(word(head.gas_limit)),
                0x46 => env!(word(chain_id)),
                0x48 => env!(word(head.base_fee)),
                // BLOBHASH
                0x49 => unary!(3, |index| usize::try_from(index)
                    .ok()
                    .and_then(|i| blob_hashes.get(i))
                    .map(|hash| word(*hash))
                    .unwrap_or_default()),
                // CALLDATACOPY, CODECOPY: zero-padded past the end of the source
                0x37 | 0x39 => {
                    charge!(3);
                    let len = operands!(3);
                    let (dest, offset, size) = (at!(len - 1), at!(len - 2), at!(len - 3));
                    let size = copy_size!(size);
                    let dest = if size == 0 {
                        0
                    } else {
                        memory_range!(dest, size)
                    };
                    if size > 0 {
                        expand!(dest, size);
                    }
                    charge!(3 * size.div_ceil(32) as i64);
                    let source = if op == 0x37 { &call.data.0[..] } else { code };
                    copy_padded(memory, dest, source, offset, size);
                    sp = len - 3;
                    pc += 1;
                }
                // RETURNDATACOPY: halts on a range past the end of the return data
                0x3E => {
                    charge!(3);
                    let len = operands!(3);
                    let (dest, offset, size) = (at!(len - 1), at!(len - 2), at!(len - 3));
                    let size = copy_size!(size);
                    let dest = if size == 0 {
                        0
                    } else {
                        memory_range!(offset, size);
                        memory_range!(dest, size)
                    };
                    let offset = match usize::try_from(offset) {
                        Ok(offset)
                            if offset.checked_add(size).is_some_and(|end| end <= ret.len()) =>
                        {
                            offset
                        }
                        _ => break Fast::Halt(HaltReason::BadCopyRange),
                    };
                    charge!(3 * size.div_ceil(32) as i64);
                    if size > 0 {
                        expand!(dest, size);
                        memory[dest..dest + size].copy_from_slice(&ret[offset..offset + size]);
                    }
                    sp = len - 3;
                    pc += 1;
                }
                // MCOPY
                0x5E => {
                    charge!(3);
                    let len = operands!(3);
                    let (dest, offset, size) = (at!(len - 1), at!(len - 2), at!(len - 3));
                    let size = copy_size!(size);
                    charge!(3 * size.div_ceil(32) as i64);
                    if size > 0 {
                        let dest = memory_range!(dest, size);
                        let offset = memory_range!(offset, size);
                        expand!(offset, size);
                        expand!(dest, size);
                        memory.copy_within(offset..offset + size, dest);
                    }
                    sp = len - 3;
                    pc += 1;
                }
                // SLOAD of a slot the state holds (or loads without yielding)
                0x54 => {
                    let len = operands!(1);
                    // Out-of-gas halts stay with the generic path, which charges before reading.
                    if remaining < 2100 {
                        generic!();
                    }
                    let key = int(at!(len - 1));
                    let Some((val, cold)) = state.get_warm(&ctx.this, &key) else {
                        generic!();
                    };
                    remaining -= if cold { 2100 } else { 100 };
                    if amsterdam {
                        state.access_key(&ctx.this, &key);
                    }
                    put!(len - 1, word(val));
                    pc += 1;
                }
                // SSTORE before Amsterdam's state gas, outside static calls and above the stipend
                0x55 => {
                    if amsterdam || ctx.is_static || remaining <= 2300 {
                        generic!();
                    }
                    let len = operands!(2);
                    let (key, val) = (int(at!(len - 1)), int(at!(len - 2)));
                    // Writes only if the gas is there; otherwise the generic path halts.
                    let (mut gas, mut gas_refund) = (0, 0);
                    let stored = state.store_warm_if(&ctx.this, &key, val, |cur, org, cold| {
                        let (cost, refunded) = crate::ops::store::sstore_gas(val, cur, org);
                        gas = cost + if cold { 2100 } else { 0 };
                        gas_refund = refunded;
                        remaining >= gas
                    });
                    if stored != Some(true) {
                        generic!();
                    }
                    remaining -= gas;
                    *refund += gas_refund;
                    sp = len - 2;
                    pc += 1;
                }
                // TLOAD
                0x5C => {
                    charge!(100);
                    let len = operands!(1);
                    let val = state.tget(&ctx.this, &int(at!(len - 1)));
                    put!(len - 1, word(val.unwrap_or_default()));
                    pc += 1;
                }
                // TSTORE outside static calls
                0x5D => {
                    if ctx.is_static {
                        generic!();
                    }
                    charge!(100);
                    let len = operands!(2);
                    state.tput(ctx.this, int(at!(len - 1)), int(at!(len - 2)));
                    sp = len - 2;
                    pc += 1;
                }
                // BALANCE, EXTCODESIZE, EXTCODEHASH of an account the state holds
                0x31 | 0x3B | 0x3F => {
                    let len = operands!(1);
                    let acc: Acc = int(at!(len - 1)).to();
                    let value = match op {
                        0x31 => state.balance(&acc).map(word),
                        0x3B => state.code_size(&acc).map(U256::from),
                        _ => state.acc(&acc).map(|account| word(code_hash(&account))),
                    };
                    let Some(value) = value else {
                        generic!();
                    };
                    let cold = state.is_cold_acc(&acc);
                    // EIP-8038 (Amsterdam): reading the code costs another warm access.
                    let warm = if op == 0x3B && spec.state_gas() {
                        200
                    } else {
                        100
                    };
                    let gas = warm + if cold { spec.cold_account_extra() } else { 0 };
                    if remaining < gas {
                        generic!();
                    }
                    remaining -= gas;
                    if cold {
                        state.warm_acc(&acc);
                    }
                    if amsterdam {
                        state.access(&acc);
                    }
                    put!(len - 1, value);
                    pc += 1;
                }
                // SELFBALANCE
                0x47 => {
                    let Some(balance) = state.balance(&ctx.this) else {
                        generic!();
                    };
                    charge!(5);
                    if amsterdam {
                        state.access(&ctx.this);
                    }
                    push!(word(balance));
                    pc += 1;
                }
                // LOG0..LOG4 outside static calls
                0xA0..=0xA4 => {
                    if ctx.is_static {
                        generic!();
                    }
                    let n = (op - 0xA0) as usize;
                    let len = operands!(2 + n);
                    let (offset, size) = (at!(len - 1), at!(len - 2));
                    let size = copy_size!(size);
                    let offset = if size == 0 {
                        0
                    } else {
                        memory_range!(offset, size)
                    };
                    charge!(375 + 375 * n as i64 + 8 * size as i64);
                    if size > 0 {
                        expand!(offset, size);
                    }
                    let data = memory[offset..offset + size].to_vec();
                    let topics = (0..n).map(|i| int(at!(len - 3 - i))).collect();
                    state.log(&ctx.this, data.into(), topics);
                    sp = len - 2 - n;
                    pc += 1;
                }
                _ => {
                    generic!();
                }
            }
        };
        // SAFETY: the words below `sp` are initialized, and `sp` is within the capacity.
        unsafe { stack.set_len(sp) };
        self.pc = pc;
        self.gas.spent = self.gas.limit - remaining;
        result
    }

    #[inline]
    pub fn step(
        &mut self,
        ctx: &Context,
        call: &Call,
        state: &mut impl State,
    ) -> Result<StepResult> {
        let Some(op) = self.code.get(self.pc).copied() else {
            return Ok(StepResult::End);
        };
        let name = ops::OPS[op as usize];

        if state.is_tracing() {
            let pc = self.pc;
            let name = if name.starts_with("INVALID/") {
                "INVALID".to_string()
            } else {
                name.to_string()
            };
            let data = self.data(pc);
            let data = if data.is_empty() {
                None
            } else {
                Some(data.into())
            };
            let gas = self.gas.remaining().max(0) as u64;
            self.step = Some(Box::new(Step {
                pc,
                op,
                name,
                data,
                gas,
                stack: self.stack.len(),
                memory: self.memory.len(),
                debug: vec![],
            }));
        }

        // let balance = state.balance(&ctx.this).unwrap_or_default();
        // if let Some(step) = self.step.as_mut() {
        //     step.debug
        //         .push(format!("balance[{:?}]={:?}", ctx.this, balance.as_u128()));
        // };

        match ops::dispatch(op, self, ctx, call, state) {
            Ok(()) => {
                self.apply(state);
                if !is_jump(op) {
                    self.pc += 1;
                }
                if let Some(mut step) = self.step.take() {
                    let cost = step.gas - self.gas.remaining().max(0) as u64;
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!("cost={cost}"));
                    if self.gas.refund != 0 {
                        step.debug.push(format!("gas_refund={}", self.gas.refund));
                    }
                    state.emit(Event::Step(*step));
                }
                Ok(StepResult::Ok)
            }
            Err(EvmYield::Fetch(fetch)) => {
                self.reset();
                Ok(StepResult::Fetch(fetch))
            }
            Err(EvmYield::Halt(reason)) => {
                self.apply(state);
                if let Some(mut step) = self.step.take() {
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!("HALT:{:?}", reason));
                    state.emit(Event::Step(*step));
                }
                Ok(StepResult::Halt(reason))
            }
            Err(EvmYield::Return(ret)) => {
                self.apply(state);
                if let Some(mut step) = self.step.take() {
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!("RETURN:size={}", ret.len()));
                    state.emit(Event::Step(*step));
                }
                Ok(StepResult::Return(ret))
            }
            Err(EvmYield::Revert(ret)) => {
                self.apply(state);
                if let Some(mut step) = self.step.take() {
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!("REVERT:size={}", ret.len()));
                    state.emit(Event::Step(*step));
                }
                Ok(StepResult::Revert(ret))
            }
            Err(EvmYield::Call(call, mode)) => {
                self.apply(state);
                if let Some(mut step) = self.step.take() {
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!(
                        "CALL:to={},gas={}",
                        call.to.unwrap_or_default(),
                        call.gas
                    ));
                    if !call.eth.is_zero() {
                        step.debug.push(format!("CALL:eth={}", call.eth));
                    }
                    step.debug.push(format!("CALL:mode={mode:?}"));
                    state.emit(Event::Step(*step));
                }
                Ok(StepResult::Call(call, mode))
            }
        }
    }
}

/// Signed division, rounding toward zero; zero for a zero divisor.
#[inline(always)]
fn sdiv(a: U256, b: U256) -> U256 {
    if b.is_zero() {
        return U256::ZERO;
    }
    let (sign_a, sign_b) = (a.bit(255), b.bit(255));
    let abs_a = if sign_a { a.wrapping_neg() } else { a };
    let abs_b = if sign_b { b.wrapping_neg() } else { b };
    let result = abs_a / abs_b;
    if sign_a != sign_b {
        result.wrapping_neg()
    } else {
        result
    }
}

/// Signed remainder, with the sign of the dividend; zero for a zero divisor.
#[inline(always)]
fn smod(a: U256, b: U256) -> U256 {
    if b.is_zero() {
        return U256::ZERO;
    }
    let sign_a = a.bit(255);
    let abs_a = if sign_a { a.wrapping_neg() } else { a };
    let abs_b = if b.bit(255) { b.wrapping_neg() } else { b };
    let result = abs_a % abs_b;
    if sign_a && !result.is_zero() {
        result.wrapping_neg()
    } else {
        result
    }
}

/// Grows `memory` with zeros up to `end`, past its length. Growth of up to [`GROW_INLINE`] bytes,
/// the common case of an instruction touching the next words, writes a constant length into
/// reserved capacity, which compiles to a few vector stores instead of a call to `memset`.
#[inline(always)]
fn grow_zeroed(memory: &mut Vec<u8>, end: usize) {
    let len = memory.len();
    debug_assert!(end > len);
    if end - len <= GROW_INLINE {
        memory.reserve(GROW_INLINE);
        // SAFETY: `reserve` leaves room for `GROW_INLINE` bytes past `len`, so the write stays in
        // the allocation, and it initializes every byte up to `end <= len + GROW_INLINE` before
        // `set_len` exposes them.
        unsafe {
            memory.as_mut_ptr().add(len).write_bytes(0, GROW_INLINE);
            memory.set_len(end);
        }
    } else {
        memory.resize(end, 0);
    }
}

/// See [`grow_zeroed`].
const GROW_INLINE: usize = 256;

/// Copies `size` bytes of `source` at `offset` to `memory` at `dest` (which covers them), with
/// zeros past the end of `source`.
#[inline(always)]
fn copy_padded(memory: &mut [u8], dest: usize, source: &[u8], offset: U256, size: usize) {
    let lo = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(source.len());
    let hi = lo.saturating_add(size).min(source.len());
    let copied = hi - lo;
    memory[dest..dest + copied].copy_from_slice(&source[lo..hi]);
    memory[dest + copied..dest + size].fill(0);
}

/// EXTCODEHASH of an account: zero for an empty account, the empty code's hash for an account
/// with a balance or a nonce but no code (EIP-1052, EIP-161).
#[inline]
pub(crate) fn code_hash(account: &crate::state::Account) -> Int {
    if account.code.0.is_empty() && account.nonce.is_zero() && account.value.is_zero() {
        Int::ZERO
    } else if account.code.1.is_zero() && account.code.0.is_empty() {
        Int::new(alloy_primitives::KECCAK256_EMPTY.0)
    } else {
        account.code.1
    }
}

/// Returns `offset` if `size` bytes at it fit in [`Evm::MEMORY_SIZE_LIMIT`], like
/// [`mem_check_int`] for a nonzero `size`.
#[inline(always)]
fn memory_offset(offset: U256, size: usize) -> Option<usize> {
    usize::try_from(offset)
        .ok()
        .filter(|&offset| offset <= Evm::MEMORY_SIZE_LIMIT - size)
}

/// Converts an [`Int`] to a stack word.
#[inline(always)]
pub fn word(int: Int) -> U256 {
    U256::from_be_bytes(int.to_bytes())
}

/// Converts a stack word to an [`Int`].
#[inline(always)]
pub fn int(word: U256) -> Int {
    Int::new(word.to_be_bytes())
}

/// Check memory range using 256-bit values (avoids truncation before check).
pub fn mem_check_int(offset: Int, size: Int) -> EvmResult<()> {
    // A zero-length range does not touch memory, so its offset is irrelevant.
    if size.is_zero() {
        return Ok(());
    }
    let limit = Int::from(Evm::MEMORY_SIZE_LIMIT);
    // Bounding both operands first keeps their 256-bit sum from wrapping.
    if size > limit || offset > limit {
        return Err(EvmYield::Halt(HaltReason::OutOfMemory));
    }
    let add = lift(|[a, b]| a + b);
    if add([offset, size]) > limit {
        return Err(EvmYield::Halt(HaltReason::OutOfMemory));
    }
    Ok(())
}

pub fn mem_check(offset: usize, size: usize) -> EvmResult<()> {
    let limit = Evm::MEMORY_SIZE_LIMIT;
    if size <= limit && offset <= limit.saturating_sub(size) {
        return Ok(());
    }
    Err(EvmYield::Halt(HaltReason::OutOfMemory))
}

/// The `JUMPDEST` instructions of a contract's code, which excludes `0x5B` bytes in PUSH data: one
/// bit per code byte, least significant bit first (bit `pc % 8` of byte `pc / 8` is set for a
/// `JUMPDEST` at `pc`), the layout evm2 (and reth's stored bytecode) uses.
#[derive(Debug)]
pub struct JumpTable {
    /// One bit per code byte, set at each `JUMPDEST` instruction.
    bits: Box<[u8]>,
    /// The code followed by [`JumpTable::PADDING`] zero (STOP) bytes, so that [`Evm::fast_run`]
    /// reads opcodes and PUSH data without bound checks.
    padded: Box<[u8]>,
}

impl JumpTable {
    /// Zero bytes after the code in `padded`: the most a PUSH32 at the last byte reads past it,
    /// plus the opcode at the position after that.
    const PADDING: usize = 33;

    fn padded(code: &[u8]) -> Box<[u8]> {
        let mut padded = Vec::with_capacity(code.len() + Self::PADDING);
        padded.extend_from_slice(code);
        padded.resize(code.len() + Self::PADDING, 0);
        padded.into()
    }

    /// Analyses `code`, skipping the immediate data of PUSH1-PUSH32.
    pub fn new(code: &[u8]) -> Self {
        const JUMPDEST: u8 = 0x5B;
        const PUSH1: u8 = 0x60;
        const PUSH32: u8 = 0x7F;
        let mut bits = vec![0u8; code.len().div_ceil(8)];
        let mut pc = 0;
        while let Some(&op) = code.get(pc) {
            if op == JUMPDEST {
                bits[pc / 8] |= 1 << (pc % 8);
            }
            pc += 1;
            if (PUSH1..=PUSH32).contains(&op) {
                pc += usize::from(op - PUSH1) + 1;
            }
        }
        Self {
            bits: bits.into(),
            padded: Self::padded(code),
        }
    }

    /// A table of `code` from a finished analysis of it in the same layout (evm2's SIMD one, or
    /// reth's stored table).
    pub fn from_bitmap(bitmap: &[u8], code: &[u8]) -> Self {
        Self {
            bits: bitmap.into(),
            padded: Self::padded(code),
        }
    }

    /// Returns whether `pc` is a `JUMPDEST` instruction.
    pub fn contains(&self, pc: usize) -> bool {
        self.bits
            .get(pc / 8)
            .is_some_and(|bits| bits & (1 << (pc % 8)) != 0)
    }
}

/// The word a PUSHn pushes for its `N` (at most 32) immediate bytes, built limb by limb from
/// big-endian 8-byte loads rather than through a padded buffer.
#[inline(always)]
fn push_value<const N: usize>(data: &[u8; N]) -> U256 {
    let mut limbs = [0u64; 4];
    let mut i = 0;
    while i < N.div_ceil(8) {
        let end = N - 8 * i;
        limbs[i] = if end >= 8 {
            u64::from_be_bytes(data[end - 8..end].try_into().unwrap_or_default())
        } else {
            data[..end]
                .iter()
                .fold(0u64, |word, &byte| (word << 8) | u64::from(byte))
        };
        i += 1;
    }
    U256::from_limbs(limbs)
}

fn is_jump(op: u8) -> bool {
    op == 0x56 || op == 0x57
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_values_match_padded_big_endian() {
        fn check<const N: usize>() {
            let data: Vec<u8> = (1..=N as u8).map(|b| b.wrapping_mul(37)).collect();
            let mut bytes = [0u8; 32];
            bytes[32 - N..].copy_from_slice(&data);
            let data: [u8; N] = data.try_into().unwrap();
            assert_eq!(
                push_value::<N>(&data),
                U256::from_be_bytes(bytes),
                "PUSH{N}"
            );
        }
        check::<1>();
        check::<7>();
        check::<8>();
        check::<9>();
        check::<16>();
        check::<20>();
        check::<31>();
        check::<32>();
    }

    #[test]
    fn pending_warm_ups_are_warm() {
        let acc = Acc::from(7u64);
        let mut evm = Evm::new(Head::default(), vec![], 1000, Int::ONE, Int::ONE, vec![]);
        let state = crate::ops::tests::state();
        assert!(evm.is_cold_acc(&state, &acc));
        evm.warm_acc(&acc);
        assert!(!evm.is_cold_acc(&state, &acc));
    }

    #[test]
    fn zero_length_ranges_accept_any_offset() {
        assert!(mem_check_int(Int::MAX, Int::ZERO).is_ok());
        assert!(matches!(
            mem_check_int(Int::MAX, Int::ONE),
            Err(EvmYield::Halt(HaltReason::OutOfMemory))
        ));
    }

    #[test]
    fn jumpdests_skip_push_data() {
        // JUMPDEST PUSH2 0x5B5B JUMPDEST PUSH1 (truncated)
        let table = JumpTable::new(&[0x5B, 0x61, 0x5B, 0x5B, 0x5B, 0x60]);
        let jumpdests: Vec<_> = (0..7).map(|pc| table.contains(pc)).collect();
        assert_eq!(jumpdests, [true, false, false, false, true, false, false]);
    }

    #[test]
    fn bitmap_tables_match_the_analysis() {
        // 70 bytes, so the bitmap ends in a partial byte.
        let mut code = vec![0x5B; 70];
        code[3] = 0x61; // PUSH2 hides 4 and 5
        code[66] = 0x7F; // PUSH32 runs past the end
        let analysed = JumpTable::new(&code);
        let mut bitmap = vec![0u8; code.len().div_ceil(8)];
        for pc in (0..code.len()).filter(|&pc| analysed.contains(pc)) {
            bitmap[pc / 8] |= 1 << (pc % 8);
        }
        let table = JumpTable::from_bitmap(&bitmap, &code);
        for pc in 0..80 {
            assert_eq!(table.contains(pc), analysed.contains(pc), "pc {pc}");
        }
        assert!(table.contains(65) && !table.contains(4) && !table.contains(67));
    }
}
