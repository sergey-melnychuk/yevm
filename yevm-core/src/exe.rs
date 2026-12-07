use std::sync::Arc;

use yevm_base::math::U256;
use yevm_base::math::lift;
use yevm_misc::keccak256;

use yevm_misc::buf::Buf;

use crate::Fetch;
use crate::Tx;
use crate::call::Withdrawal;
use crate::evm::{CallMode, Context, Evm, Gas, HaltReason, StepResult};
use crate::misc::{create_address, is_precompile};
use crate::{Acc, Call, Error, Int, Result, Spec};
use crate::{
    call::Head,
    chain::{Chain, fetch},
    state::{Account, Code, State},
    trace::Event,
};

const MAX_CALL_DEPTH: usize = 1024;

const BEACON_ROOTS: Acc = yevm_base::acc::acc("0x000f3df6d732807ef1319fb7b8bb8522d0beac02");
const HISTORY_BUFFER_LENGTH: u64 = 8191;

// EIP-2935 (Prague): history-storage contract + its ring-buffer window.
// Not fork-timestamp-gated below (yevm has no chain-config/fork-schedule
// awareness) -- applied unconditionally on every block, which is correct
// for current/recent mainnet blocks (well past Prague) but WOULD be wrong
// if this were ever used to replay a genuinely pre-Prague block.
const HISTORY_STORAGE: Acc = yevm_base::acc::acc("0x0000F90827F1C53a10cb7A02335B175320002935");
const HISTORY_SERVE_WINDOW: u64 = 8191;

/// EIP-4788: write the parent beacon block root into the ring buffer before executing transactions.
/// EIP-2935: write the parent block's hash into the history-storage contract, same timing.
pub async fn pre_block(head: &Head, state: &mut impl State, chain: &impl Chain) -> Result<()> {
    if let Some(root) = head.parent_beacon_block_root {
        fetch(Fetch::Account(BEACON_ROOTS), state, chain).await?;
        let timestamp = head.timestamp.as_u64();
        let slot = timestamp % HISTORY_BUFFER_LENGTH;
        let slot2 = slot + HISTORY_BUFFER_LENGTH;

        // `put` (not `init`) so this real write emits a Trace event -- `init`
        // is for "populate a freshly-fetched slot with its real value" (no
        // diff), and this genuinely changes state every block. Fetch each
        // cell first so `put`'s recorded previous value is the real
        // on-chain one (the ring buffer reuses slots every ~8191 seconds,
        // so it's rarely zero), not `put`'s own cold-slot default.
        fetch(
            Fetch::StateCell(BEACON_ROOTS, Int::from(slot)),
            state,
            chain,
        )
        .await?;
        state.put(&BEACON_ROOTS, &Int::from(slot), Int::from(timestamp));
        fetch(
            Fetch::StateCell(BEACON_ROOTS, Int::from(slot2)),
            state,
            chain,
        )
        .await?;
        state.put(&BEACON_ROOTS, &Int::from(slot2), root);
    }

    if let Some(number) = head.number.as_u64().checked_sub(1) {
        fetch(Fetch::Account(HISTORY_STORAGE), state, chain).await?;
        let slot = number % HISTORY_SERVE_WINDOW;
        fetch(
            Fetch::StateCell(HISTORY_STORAGE, Int::from(slot)),
            state,
            chain,
        )
        .await?;
        state.put(&HISTORY_STORAGE, &Int::from(slot), head.parent_hash);
    }

    Ok(())
}

/// EIP-4895: credit each validator withdrawal directly to its target
/// account's balance -- a plain balance mutation, not EVM execution, so
/// there's no call/transfer machinery involved beyond `State::set_value`
/// (which emits the same `Event::Put(Target::Value ...)` a transfer would,
/// so this shows up in any diff derived from the event stream same as
/// everything else). `amount` is Gwei (per the beacon chain / EIP-4895),
/// converted to Wei here. Distinct from `post_block`'s EIP-7002/7251
/// request-queue processing: those are execution-layer predeploys driven
/// purely by on-chain state, while withdrawals are consensus-layer input
/// that must be supplied per block (the block body's `withdrawals` list) --
/// runs once per block, order relative to `post_block` doesn't matter since
/// they never touch the same accounts.
pub async fn apply_withdrawals(
    withdrawals: &[crate::call::Withdrawal],
    state: &mut impl State,
    chain: &impl Chain,
) -> Result<()> {
    let gwei_to_wei = lift(|[amount]| amount * U256::from(1_000_000_000u64));
    let add = lift(|[a, b]| a + b);
    for w in withdrawals {
        if !state.has_acc(&w.address) {
            fetch(Fetch::Account(w.address), state, chain).await?;
        }
        let amount_wei = gwei_to_wei([w.amount]);
        let balance = state.balance(&w.address).unwrap_or_default();
        state.set_value(&w.address, add([balance, amount_wei]));
    }
    Ok(())
}

const WITHDRAWAL_REQUEST: Acc = yevm_base::acc::acc("0x00000961Ef480Eb55e80D19ad83579A64c007002");
const CONSOLIDATION_REQUEST: Acc =
    yevm_base::acc::acc("0x0000BBdDc7CE488642fb579F8B00f3a590007251");

const REQUEST_QUEUE_EXCESS_SLOT: u64 = 0;
const REQUEST_QUEUE_COUNT_SLOT: u64 = 1;
const REQUEST_QUEUE_HEAD_SLOT: u64 = 2;
const REQUEST_QUEUE_TAIL_SLOT: u64 = 3;

/// EIP-7002 (withdrawal requests) / EIP-7251 (consolidation requests): at the end of
/// every block, each predeploy dequeues up to its per-block max, updates its excess-fee
/// counter, and resets its per-block count -- unconditionally, even on blocks where no
/// tx touched it. The "add request" side (a tx CALLing the predeploy with calldata +
/// fee) already works correctly since it's just ordinary contract bytecode executed via
/// the normal CALL path; only this block-end dequeue step was missing entirely. Direct
/// transliteration of the EIPs' own `dequeue_*_requests` / `update_excess_*_requests` /
/// `reset_*_requests_count` reference pseudocode. The SSZ-encoded request list itself
/// (used for the block's requestsHash) is not needed here -- only the storage side
/// effects matter for state-root purposes.
/// Not fork-timestamp-gated, same rationale as EIP-2935 above.
pub async fn post_block(
    withdrawals: &[Withdrawal],
    state: &mut impl State,
    chain: &impl Chain,
) -> Result<()> {
    apply_withdrawals(withdrawals, state, chain).await?;
    process_request_queue(WITHDRAWAL_REQUEST, 16, 2, state, chain).await?;
    process_request_queue(CONSOLIDATION_REQUEST, 2, 1, state, chain).await?;
    Ok(())
}

async fn process_request_queue(
    addr: Acc,
    max_per_block: u64,
    target_per_block: u64,
    state: &mut impl State,
    chain: &impl Chain,
) -> Result<()> {
    // Guard every fetch on "not already in cache" -- `fetch` unconditionally
    // overwrites via `State::merge`/`init`, which would silently clobber any
    // local mutation an earlier tx in this same block already made (this
    // predeploy may well have been touched by a tx before this runs, since
    // post_block executes after the whole tx loop, unlike pre_block).
    if !state.has_acc(&addr) {
        fetch(Fetch::Account(addr), state, chain).await?;
    }
    if state.code(&addr).map(|(c, _)| c.is_empty()).unwrap_or(true) {
        // Predeploy not yet in state (pre-activation replay) -- nothing to do.
        return Ok(());
    }

    for slot in [
        REQUEST_QUEUE_EXCESS_SLOT,
        REQUEST_QUEUE_COUNT_SLOT,
        REQUEST_QUEUE_HEAD_SLOT,
        REQUEST_QUEUE_TAIL_SLOT,
    ] {
        if state.get(&addr, &Int::from(slot)).is_none() {
            fetch(Fetch::StateCell(addr, Int::from(slot)), state, chain).await?;
        }
    }

    let excess = state
        .get(&addr, &Int::from(REQUEST_QUEUE_EXCESS_SLOT))
        .map(|(cur, _)| cur)
        .unwrap_or_default();
    let count = state
        .get(&addr, &Int::from(REQUEST_QUEUE_COUNT_SLOT))
        .map(|(cur, _)| cur)
        .unwrap_or_default()
        .as_u64();
    let head = state
        .get(&addr, &Int::from(REQUEST_QUEUE_HEAD_SLOT))
        .map(|(cur, _)| cur)
        .unwrap_or_default()
        .as_u64();
    let tail = state
        .get(&addr, &Int::from(REQUEST_QUEUE_TAIL_SLOT))
        .map(|(cur, _)| cur)
        .unwrap_or_default()
        .as_u64();

    let num_in_queue = tail.saturating_sub(head);
    let num_dequeued = num_in_queue.min(max_per_block);
    let new_head = head + num_dequeued;
    if new_head == tail {
        state.put(&addr, &Int::from(REQUEST_QUEUE_HEAD_SLOT), Int::ZERO);
        state.put(&addr, &Int::from(REQUEST_QUEUE_TAIL_SLOT), Int::ZERO);
    } else {
        state.put(
            &addr,
            &Int::from(REQUEST_QUEUE_HEAD_SLOT),
            Int::from(new_head),
        );
    }

    // EXCESS_INHIBITOR (2**256-1) marks pre-activation state; treat it as 0.
    let previous_excess = if excess == Int::MAX {
        0
    } else {
        excess.as_u64()
    };
    let new_excess = (previous_excess + count).saturating_sub(target_per_block);
    state.put(
        &addr,
        &Int::from(REQUEST_QUEUE_EXCESS_SLOT),
        Int::from(new_excess),
    );

    state.put(&addr, &Int::from(REQUEST_QUEUE_COUNT_SLOT), Int::ZERO);

    Ok(())
}

const MAX_STEPS: u64 = 10_000_000;
const CODE_DEPOSIT_GAS: i64 = 200;

#[derive(Debug)]
pub enum CallResult {
    Done { status: Int, ret: Buf, gas: Gas },
    Created { acc: Acc, code: Buf, gas: Gas },
}

impl CallResult {
    pub fn gas(&self) -> &Gas {
        match self {
            Self::Done { gas, .. } => gas,
            Self::Created { gas, .. } => gas,
        }
    }

    pub fn gas_mut(&mut self) -> &mut Gas {
        match self {
            Self::Done { gas, .. } => gas,
            Self::Created { gas, .. } => gas,
        }
    }
}

pub struct Executor {
    pub call: Call,
    pub callstack: CallStack,
    /// Effective gas price for GASPRICE opcode (min(max_fee, base_fee + priority) for EIP-1559).
    effective_gas_price: Int,
    /// Interpreter step budget for the whole transaction; `None` leaves gas as the only bound.
    max_steps: Option<u64>,
    /// Whether this is a system call (see [`Executor::system`]).
    system: bool,
    /// How the last finished frame ended; after [`Executor::run`], the transaction's outcome.
    outcome: Option<Outcome>,
    /// The state gas reservoir the transaction started with (Amsterdam).
    reservoir: i64,
}

/// How the outermost frame of a transaction ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// `STOP`, `RETURN`, `SELFDESTRUCT`, or running off the end of the code.
    Return,
    /// `REVERT`.
    Revert,
    /// An exceptional halt, which consumes all gas of the frame (except
    /// [`HaltReason::OutOfFunds`], which consumes only the intrinsic gas).
    Halt(HaltReason),
}

pub struct CallFrame {
    pub call: Call,
    pub evm: Evm,
    /// The hash of the code the frame runs; zero if the code is none or its hash unknown (init
    /// code).
    code_hash: Int,
    pub ctx: Context,
    pub checkpoint: usize,
    /// Return-data target (ret_offset, ret_size) for the parent frame's CALL/STATICCALL.
    pub target: (usize, usize),
    /// True when this frame is a CREATE/CREATE2, false for CALL/STATICCALL/etc.
    /// Cannot rely on `call.to.is_zero()` because a plain CALL to address 0x0 is valid.
    pub is_create: bool,
    /// Whether the caller paid a new account's state gas for this frame, which it gets back
    /// if the frame fails (EIP-8037).
    pub new_account: bool,
}

/// The frames of a transaction's calls, the innermost last.
///
/// A frame that ends is not dropped: it stays built above the live ones, and the next frame at
/// its depth is set up in it, with its stack, memory and buffers. Nothing as large as a frame
/// is then built or copied per call, and since the calls at one depth often run the same code
/// one after another, the code and its jump table are often there as well.
#[derive(Default)]
pub struct CallStack {
    /// The live frames, then those kept built.
    frames: Vec<CallFrame>,
    live: usize,
}

impl CallStack {
    /// Whether no frame is live.
    pub fn is_empty(&self) -> bool {
        self.live == 0
    }

    /// The number of live frames.
    pub fn len(&self) -> usize {
        self.live
    }

    /// The innermost live frame.
    pub fn last_mut(&mut self) -> Option<&mut CallFrame> {
        self.frames[..self.live].last_mut()
    }

    /// The live frames, the innermost last.
    pub fn as_mut_slice(&mut self) -> &mut [CallFrame] {
        &mut self.frames[..self.live]
    }

    /// Ends every live frame; they stay built.
    pub fn clear(&mut self) {
        self.live = 0;
    }

    /// Drops the frames kept built beyond `depth` of them, which a transaction that called
    /// deeper than most left behind.
    pub fn keep(&mut self, depth: usize) {
        self.frames.truncate(depth.max(self.live));
    }

    /// The header the frames of a transaction over `head` share: the one the frames kept
    /// built hold, if it is that header (as for the next transaction of a block), so that they
    /// keep theirs; a copy of `head` otherwise.
    fn head(&self, head: &Head) -> Arc<Head> {
        match self.frames.first() {
            Some(frame) if *frame.evm.head == *head => frame.evm.head.clone(),
            _ => Arc::new(head.clone()),
        }
    }

    /// Ends the innermost live frame; it stays built.
    fn pop(&mut self) {
        self.live = self.live.saturating_sub(1);
    }

    /// The live frames and, after them, the frame kept built that the next call's frame is
    /// set up in, if there is one.
    fn split(&mut self) -> (&mut [CallFrame], Option<&mut CallFrame>) {
        let (live, kept) = self.frames.split_at_mut(self.live);
        (live, kept.first_mut())
    }

    /// Makes the frame after the live ones live: one that [`Self::split`] returned and the
    /// caller has set up.
    fn enter(&mut self) {
        debug_assert!(self.live < self.frames.len());
        self.live += 1;
    }

    /// Adds a live frame where none is kept built.
    fn push(&mut self, frame: CallFrame) -> &mut CallFrame {
        debug_assert!(self.live == self.frames.len());
        self.frames.truncate(self.live);
        self.frames.push(frame);
        self.live += 1;
        self.frames.last_mut().expect("the frame just pushed")
    }
}

pub fn intrinsic(
    call: &Call,
    tx: &Tx,
    head: &Head,
    state: &mut impl State,
) -> Result<(i64, i64, Int)> {
    let amsterdam = head.spec.is(Spec::Amsterdam);
    let has_code = call
        .to
        .and_then(|to| state.code_size(&to))
        .is_some_and(|size| size > 0);
    let is_create = call.is_create() && !has_code;
    let zeroes = call.data.0.iter().filter(|b| **b == 0).count();
    let non_zeroes = call.data.0.len() - zeroes;
    let (mut total, mut floor) = if amsterdam {
        // EIP-2780: the sender's base cost, plus the recipient's (an account write and a cold
        // access for a creation; a cold access, and the value cost when value moves, for a call
        // to another account; nothing for a self-transfer).
        let recipient = if is_create {
            crate::gas::ACCOUNT_WRITE + head.spec.cold_account()
        } else if call.to == Some(call.by) {
            0
        } else if call.eth.is_zero() {
            head.spec.cold_account()
        } else {
            head.spec.cold_account() + 6_000
        };
        let base = 12_000 + recipient;
        // EIP-7976: the floor charges every calldata byte as 4 tokens of 16 gas.
        (base, base + 64 * call.data.0.len() as i64)
    } else {
        // EIP-7623: floor calldata cost (TOTAL_COST_FLOOR_PER_TOKEN = 10)
        let tokens = (zeroes + non_zeroes * 4) as i64;
        let base = if is_create { 21_000 + 32_000 } else { 21_000 };
        (base, 21_000 + 10 * tokens)
    };
    if is_create {
        // EIP-3860: 2 gas per 32-byte word of initcode
        let initcode_cost = 2 * ((call.data.0.len() as i64 + 31) / 32);
        total += initcode_cost;
    }
    total += (zeroes * 4 + non_zeroes * 16) as i64;

    // EIP-2929: pre-warm sender, target, coinbase, and precompile addresses.
    // For CREATE (to==0x0) there is no target; do not warm 0x0.
    state.warm_acc(&call.by);
    if let Some(to) = call.to {
        state.warm_acc(&to);
    }
    state.warm_acc(&head.coinbase);
    // Precompiles are warm without being inserted: `State::is_cold_acc` reports them warm.

    // EIP-2930: access list gas (2400/address + 1900/storage key); from Amsterdam 2900 and
    // 2000, plus floor tokens (80 per address, 128 per key, at 16 gas) charged both ways
    // (EIP-7981).
    for (acc, keys) in tx
        .access_list
        .iter()
        .map(|item| (item.address, &item.storage_keys))
    {
        let al_cost = if amsterdam {
            let tokens = 16 * (80 + 128 * keys.len() as i64);
            floor += tokens;
            head.spec.cold_account_extra() + 2_000 * keys.len() as i64 + tokens
        } else {
            2_400 + 1_900 * keys.len() as i64
        };
        total += al_cost;
        state.warm_acc(&acc);
        for key in keys {
            state.warm_key(&acc, key);
        }
    }

    // EIP-1559: gasPrice / maxFeePerGas must be >= baseFee.
    let lt = lift(|[a, b]| if a < b { U256::ONE } else { U256::ZERO });
    if tx.max_fee_per_gas.is_zero() {
        // Legacy tx: gasPrice must be >= baseFee
        if !lt([tx.gas_price, head.base_fee]).is_zero() {
            return Err(Error::MaxFeeLessThanBaseFee);
        }
    } else {
        // EIP-1559 tx: maxFeePerGas must be >= baseFee
        if !lt([tx.max_fee_per_gas, head.base_fee]).is_zero() {
            return Err(Error::MaxFeeLessThanBaseFee);
        }
    }

    // EIP-1559: effective gas price = min(max_fee_per_gas, base_fee + max_priority_fee_per_gas).
    // For legacy tx (max_fee_per_gas == 0) use gas_price directly.
    let effective_gas_price = if tx.max_fee_per_gas.is_zero() {
        tx.gas_price
    } else {
        let min = lift(|[a, b]| a.min(b));
        let sum = lift(|[a, b]| a + b);
        min([
            tx.max_fee_per_gas,
            sum([head.base_fee, tx.max_priority_fee_per_gas]),
        ])
    };

    // Check for overflow in effective_gas_price * call.gas
    let mul_overflows = lift(|[a, b]| {
        if a.checked_mul(b).is_none() {
            U256::ONE
        } else {
            U256::ZERO
        }
    });
    if !mul_overflows([effective_gas_price, Int::from(call.gas)]).is_zero() {
        return Err(Error::GasLimitPriceProductOverflow);
    }

    // Upfront gas deduction (YP §6.1): sender pays gas_limit × effective_gas_price.
    // For EIP-1559 tx, balance check uses max_fee_per_gas (sender must afford worst case).
    let mul = lift(|[a, b]| a * b);
    let sub = lift(|[a, b]| a - b);
    let add = lift(|[a, b]| a + b);
    let gt = lift(|[a, b]| if a > b { U256::ONE } else { U256::ZERO });
    let max_gas_price = if tx.max_fee_per_gas.is_zero() {
        effective_gas_price
    } else {
        tx.max_fee_per_gas
    };
    let upfront_check = mul([Int::from(call.gas), max_gas_price]);
    let upfront = mul([Int::from(call.gas), effective_gas_price]);

    // EIP-4844: blob gas cost = num_blobs × GAS_PER_BLOB × actual_blob_base_fee (never refunded).
    const GAS_PER_BLOB: u64 = 0x20000;
    let blob_gas_cost = if let Some(fee) = head.blob_fee() {
        let blob_gas = tx.blob_versioned_hashes.len() as u64 * GAS_PER_BLOB;
        mul([Int::from(blob_gas), fee])
    } else {
        Int::ZERO
    };

    let total_cost = add([upfront_check, call.eth]);
    let balance = state.balance(&call.by).unwrap_or_default();
    if !gt([total_cost, balance]).is_zero() {
        // TODO: FIXME: false positives detected
        // return Err(Error::InsufficientFunds);
    }
    state.set_value(&call.by, sub([balance, add([upfront, blob_gas_cost])]));

    // EIP-7702: authorization list gas (PER_EMPTY_ACCOUNT_COST per tuple, matches revm).
    // EIP-7623 floor is only 21_000 + 10 * tokens (calc_tx_floor_cost); it must NOT include
    // authorization list gas — see revm `calculate_initial_tx_gas` (PRAGUE branch) and
    // `eip7623_check_gas_floor` (floor_gas excludes auth, initial_gas includes it).
    // Amsterdam charges only the state-independent part here (EIP-8037); account creation and
    // delegation writes are charged when the authorizations are applied.
    let per_auth = if amsterdam {
        101 * 16 + 3_000 + head.spec.cold_account() + 2 * 100
    } else {
        25_000
    };
    let auth_cost = per_auth * tx.authorization_list.len() as i64;
    total += auth_cost;
    Ok((total, floor, effective_gas_price))
}

pub fn finalized(
    call: &Call,
    tx: &Tx,
    head: &Head,
    effective_gas_price: Int,
    result: &CallResult,
    state: &mut impl State,
    floor: i64,
) -> i64 {
    // Settle gas: return unused gas to sender; coinbase receives the priority fee tip.
    let gas = result.gas();

    let (final_gas, returned_gas) = if head.spec.state_gas() {
        // Amsterdam: the gas used is what the transaction's gas lost to execution and state,
        // less refunds of at most a fifth of it, and at least the floor.
        let used = call.gas as i64 - gas.remaining() - gas.state;
        let final_gas = (used - gas.refund.min(used / 5)).max(floor).max(0) as u64;
        (final_gas, call.gas.saturating_sub(final_gas))
    } else {
        let effective_refund = gas.refund.min(gas.spent / 5);
        // EIP-7623: floor gas cost for calldata-heavy transactions
        let final_gas = (gas.spent - effective_refund).max(0).max(floor) as u64;
        (
            final_gas,
            (gas.limit.max(0) as u64).saturating_sub(final_gas),
        )
    };
    let mul = lift(|[a, b]| a * b);
    let sub = lift(|[a, b]| a - b);
    let add = lift(|[a, b]| a + b);

    // Return (gas_limit - net_gas) × effective_gas_price to sender.
    let returned_cost = mul([Int::from(returned_gas), effective_gas_price]);
    let balance = state.balance(&call.by).unwrap_or_default();
    state.set_value(&call.by, add([balance, returned_cost]));

    // Priority fee to coinbase: net_gas × min(max_priority_fee, effective_gas_price - base_fee).
    let priority_fee = if tx.max_fee_per_gas.is_zero() {
        sub([effective_gas_price, head.base_fee])
    } else {
        lift(|[a, b]| a.min(b))([
            tx.max_priority_fee_per_gas,
            sub([effective_gas_price, head.base_fee]),
        ])
    };

    let tip = mul([Int::from(final_gas), priority_fee]);
    if !tip.is_zero() {
        let balance = state.balance(&head.coinbase).unwrap_or_default();
        state.set_value(&head.coinbase, add([balance, tip]));
    }

    let base_burn = mul([Int::from(final_gas), head.base_fee]);
    state.emit(Event::Fee(
        call.by,
        head.coinbase,
        base_burn,
        tip,
        final_gas,
    ));

    final_gas as i64
}

/// Moves the transaction's value; with `log`, emits the EIP-7708 transfer log.
pub fn transfer(call: &Call, mode: &CallMode, state: &mut impl State, log: bool) {
    if call.eth.is_zero() {
        return;
    }
    let to = mode.created().or(call.to);
    if let Some(to) = to {
        let sub = lift(|[a, b]| a - b);
        let add = lift(|[a, b]| a + b);
        let by0 = state.balance(&call.by).unwrap_or_default();
        state.set_value(&call.by, sub([by0, call.eth]));
        let to0 = state.balance(&to).unwrap_or_default();
        state.set_value(&to, add([to0, call.eth]));
        state.emit(Event::Move(call.by, to, call.eth));
        if log {
            transfer_log(state, &call.by, &to, call.eth);
        }
    }
}

/// EIP-7708: an ETH transfer between different accounts emits an ERC-20 style `Transfer` log
/// from the system address.
pub fn transfer_log(state: &mut (impl State + ?Sized), from: &Acc, to: &Acc, value: Int) {
    if value.is_zero() || from == to {
        return;
    }
    // keccak256("Transfer(address,address,uint256)")
    const TOPIC: Int =
        yevm_base::int::int("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
    let topics = vec![TOPIC, from.to(), to.to()];
    state.log(
        &crate::gas::SYSTEM_ADDRESS,
        value.as_ref().to_vec().into(),
        topics,
    );
}

/// Folds a finished child's state gas into its caller's (EIP-8037): the reservoir and spills
/// come back; on success the caller repays spills from the reservoir, on failure it gets back
/// the new account it paid for the child.
fn merge_state_gas(parent: &mut Gas, child: &Gas, ok: bool, new_account: bool) {
    parent.state += child.state;
    parent.spilled += child.spilled;
    if ok {
        parent.state_repay();
    } else if new_account {
        parent.state_credit(crate::gas::NEW_ACCOUNT);
    }
}

/// Whether `acc` is alive: it exists and is not empty (EIP-161).
pub fn is_alive(state: &mut (impl State + ?Sized), acc: &Acc) -> bool {
    state
        .acc(acc)
        .is_some_and(|a| !a.value.is_zero() || !a.nonce.is_zero() || !a.code.0.is_empty())
}

/// Charges an Amsterdam transaction's delegations (EIP-8037): a new account for an authority
/// that did not exist, an account write once per authority, and the delegation's state for an
/// authority that was not delegated before the transaction.
/// Returns the index of the authorization that could not be paid for, on failure.
fn charge_delegations(
    call: &Call,
    applied: &[crate::eip7702::Applied],
    gas: &mut Gas,
) -> std::result::Result<(), (usize, HaltReason)> {
    let mut paid: Vec<Acc> = vec![call.by];
    if call.is_create() || !call.eth.is_zero() {
        paid.extend(call.to);
    }
    let mut delegated: Vec<Acc> = Vec::new();
    for (i, a) in applied.iter().enumerate() {
        let halt = |_| (i, HaltReason::OutOfGas);
        if !a.valid {
            continue;
        }
        if !a.existed {
            gas.state_charge(crate::gas::NEW_ACCOUNT).map_err(halt)?;
        }
        if !paid.contains(&a.authority) {
            if gas.remaining() < crate::gas::ACCOUNT_WRITE {
                return Err((i, HaltReason::OutOfGas));
            }
            gas.spent += crate::gas::ACCOUNT_WRITE;
            paid.push(a.authority);
        }
        if !a.clears {
            if !a.delegated_before && !delegated.contains(&a.authority) {
                gas.state_charge(crate::gas::AUTH_BASE).map_err(halt)?;
            }
            delegated.push(a.authority);
        }
    }
    Ok(())
}

impl Executor {
    pub fn new(call: Call) -> Self {
        Self {
            call,
            callstack: CallStack::default(),
            effective_gas_price: Int::ZERO,
            max_steps: Some(MAX_STEPS),
            system: false,
            outcome: None,
            reservoir: 0,
        }
    }

    /// Returns how the transaction's outermost frame ended, once [`Executor::run`] returned a
    /// result.
    pub fn outcome(&self) -> Option<Outcome> {
        self.outcome
    }

    /// Creates an executor for a system call, as used by EIP-4788, EIP-2935, EIP-7002 and
    /// EIP-7251: `call.by` (the system address) calls `call.to` with `call.gas`, without
    /// transaction validation, nonce increment, intrinsic gas, fee deduction or refunds, and
    /// without loading the sender or the coinbase.
    pub fn system(call: Call) -> Self {
        Self {
            system: true,
            ..Self::new(call)
        }
    }

    /// Sets the interpreter step budget; `None` leaves gas as the only bound on execution.
    ///
    /// The default budget is a safety net for simulation and can reject transactions that are
    /// valid on chain (a 2^24 gas transaction can execute more than 10M `JUMPDEST`s).
    pub fn with_max_steps(mut self, max_steps: Option<u64>) -> Self {
        self.max_steps = max_steps;
        self
    }

    pub async fn run(
        &mut self,
        tx: &Tx,
        head: &Head,
        state: &mut impl State,
        chain: &impl Chain,
    ) -> Result<CallResult> {
        if !self.callstack.is_empty() {
            return Err(eyre::eyre!("inconsistent state: call stack empty").into());
        }
        let result = self.execute(tx, head, state, chain).await;
        // However the transaction ended, none of its frames is live any more.
        self.callstack.clear();
        result
    }

    async fn execute(
        &mut self,
        tx: &Tx,
        head: &Head,
        state: &mut impl State,
        chain: &impl Chain,
    ) -> Result<CallResult> {
        state.keep_destroyed_balance(head.spec.is(Spec::Amsterdam));

        // Txs are executed sequentially and all events they emit land into the
        // same channel. Emitting the `Tag` event is the only way to distinguish
        // to which particular tx the event belongs.
        state.emit(Event::Tag(head.number.as_u64(), tx.index.as_u64(), tx.hash));

        let preloaded: &[&Acc] = if self.system {
            &[]
        } else {
            &[&self.call.by, &head.coinbase]
        };
        for &acc in preloaded {
            if !state.has_acc(acc) {
                fetch(Fetch::Account(*acc), state, chain).await?;
                state.warm_acc(acc);
            }
        }
        if let Some(acc) = self.call.to.as_ref()
            && !state.has_acc(acc)
        {
            fetch(Fetch::Account(*acc), state, chain).await?;
            state.warm_acc(acc);
        }

        let chain_id = if !tx.chain_id.is_zero() {
            tx.chain_id
        } else {
            state.get_chain_id().into()
        };
        if chain_id.is_zero() {
            return Err(Error::UndefinedChainId);
        }

        // Pre-transaction validation checks (system calls are not transactions)

        // EIP-1559: max_fee_per_gas must cover base_fee
        if !self.system && !tx.max_fee_per_gas.is_zero() && tx.max_fee_per_gas < head.base_fee {
            return Err(Error::MaxFeeLessThanBaseFee);
        }

        // EIP-1559: max_priority_fee must not exceed max_fee
        if !self.system
            && !tx.max_fee_per_gas.is_zero()
            && tx.max_priority_fee_per_gas > tx.max_fee_per_gas
        {
            return Err(Error::PriorityGreaterThanMaxFee);
        }

        // Gas limit must not exceed block gas limit
        let gt = lift(|[a, b]| if a > b { U256::ONE } else { U256::ZERO });
        if !self.system && !gt([Int::from(self.call.gas), head.gas_limit]).is_zero() {
            return Err(Error::GasAllowanceExceeded);
        }

        // EIP-3607 (senders without code) is not checked: the check had false positives, and
        // embedders that need it validate transactions before executing them.

        let has_code = self
            .call
            .to
            .and_then(|to| state.code_size(&to))
            .is_some_and(|size| size > 0)
            && self.call.to.and_then(|to| state.auth(&to)).is_none();

        // CREATE address uses sender nonce *before* the tx-level increment (YP / EIP-161).
        let mode = if self.call.is_create() && !has_code {
            let nonce = state.nonce(&self.call.by).unwrap_or_default();
            let created = create_address(&self.call.by, nonce.as_u64());
            CallMode::Create(created)
        } else {
            CallMode::Call(0, 0)
        };

        // Amsterdam (EIP-8037): gas has a state dimension, and delegations are charged on the
        // transaction's gas after its fees are paid, so they can be undone with a checkpoint.
        let amsterdam = !self.system && head.spec.state_gas();
        let mut delegations = (None, Vec::new());
        // EIP-7928: the sender and the coinbase are always read; a system call reads its target.
        if amsterdam {
            state.access(&self.call.by);
            state.access(&head.coinbase);
        } else if self.system
            && head.spec.state_gas()
            && let Some(to) = self.call.to
        {
            state.access(&to);
        }
        let (eip7702_refund, (intrinsic, floor, effective_gas_price)) = if self.system {
            (0, (0, 0, Int::ZERO))
        } else if amsterdam {
            state.inc_nonce(&self.call.by, Int::ONE);
            let intrinsic = intrinsic(&self.call, tx, head, state)?;
            if !tx.authorization_list.is_empty() {
                let checkpoint = state.checkpoint();
                let (_, applied) = crate::eip7702::apply_authorization_list(
                    tx,
                    tx.chain_id.as_u64(),
                    state,
                    chain,
                )
                .await?;
                delegations = (Some(checkpoint), applied);
            }
            (0, intrinsic)
        } else {
            // Tx consumes one sender nonce before execution; EIP-7702 auth checks need this
            // first when authority == sender (post-increment on-chain nonce vs signed tuple
            // nonce).
            state.inc_nonce(&self.call.by, Int::ONE);

            let (eip7702_refund, _) =
                crate::eip7702::apply_authorization_list(tx, tx.chain_id.as_u64(), state, chain)
                    .await?;

            (eip7702_refund, intrinsic(&self.call, tx, head, state)?)
        };
        self.effective_gas_price = effective_gas_price;
        if (self.call.gas as i64) < intrinsic {
            return Err(Error::GasTooLow {
                have: self.call.gas,
                want: intrinsic as u64,
            });
        }
        // Amsterdam: execution gas up to the transaction cap; the rest is the state gas
        // reservoir.
        let (grant, reservoir) = if amsterdam {
            let evm_gas = self.call.gas as i64 - intrinsic;
            let grant = (crate::gas::TX_MAX_GAS_LIMIT - intrinsic).clamp(0, evm_gas);
            (grant, evm_gas - grant)
        } else {
            (self.call.gas as i64 - intrinsic, 0)
        };
        self.reservoir = reservoir;

        // A call to an account without code executes nothing, so it settles without a frame.
        // Traced runs keep the frame for its call and return events, and an unpaid value goes
        // through the frame's failure handling below.
        if !self.system
            && !amsterdam
            && !state.records_trace()
            && let Some(to) = self.call.to
            && !is_precompile(&to)
            && state.code_size(&to) == Some(0)
            && (self.call.eth.is_zero()
                || state.balance(&self.call.by).unwrap_or_default() >= self.call.eth)
        {
            transfer(&self.call, &mode, state, false);
            let mut gas = Gas::new(self.call.gas);
            gas.spent = intrinsic;
            let mut result = CallResult::Done {
                status: Int::ONE,
                ret: Buf::default(),
                gas,
            };
            self.outcome = Some(Outcome::Return);
            result.gas_mut().refund += eip7702_refund;
            self.settle(tx, head, effective_gas_price, &mut result, state, floor);
            state.apply();
            return Ok(result);
        }

        // Amsterdam: the top frame pays to access the code a delegated recipient points to.
        let delegation_access = if amsterdam {
            self.call.to.and_then(|to| state.auth(&to)).map(|delegate| {
                let cost = if state.is_cold_acc(&delegate) {
                    head.spec.cold_account()
                } else {
                    100
                };
                (cost, delegate)
            })
        } else {
            None
        };

        // One copy of the header for all frames of the transaction, and of the block's other
        // transactions where the call stack is kept from one to the next.
        let frame_head = self.callstack.head(head);

        // prepare() takes a checkpoint to be able to revert,
        // so all state mutations must come AFTER that to be included.
        prepare(
            &mut self.callstack,
            &frame_head,
            self.call.clone(),
            mode,
            None,
            None,
            chain_id.to(),
            effective_gas_price,
            &tx.blob_versioned_hashes,
            state,
            chain,
        )
        .await?;
        // The frame stays where it is; the paths below that end the transaction before its
        // code runs leave it to `run`, which ends it.
        let frame = self
            .callstack
            .last_mut()
            .expect("prepare makes the frame live");
        // Amsterdam: a system call also gets a reservoir for the slots it may set.
        if self.system && head.spec.state_gas() {
            frame.evm.gas = frame.evm.gas.with_state(16 * crate::gas::STORAGE_SET);
        }
        if amsterdam {
            frame.evm.gas = Gas::new((intrinsic + grant) as u64).with_state(reservoir);
            frame.evm.gas.spent = intrinsic;
            if let (Some(checkpoint), applied) = &delegations {
                let charged = charge_delegations(&self.call, applied, &mut frame.evm.gas);
                // EIP-7928: authorities are read one by one, up to the one that could not
                // be paid for.
                let read = match charged {
                    Ok(()) => applied.len(),
                    Err((n, _)) => n + 1,
                };
                for a in &applied[..read] {
                    state.access(&a.authority);
                }
                if let Err((_, halt)) = charged {
                    state.revert_to(*checkpoint);
                    let at = (frame.checkpoint, frame.evm.gas);
                    return Ok(self.halt_before_run(tx, head, at, reservoir, halt, state, floor));
                }
            }
            frame.evm.gas.state_commit();
            // EIP-7928: the recipient (the created address for a creation) is read once the
            // delegations are paid for.
            match mode {
                CallMode::Create(created) => state.access(&created),
                _ => {
                    if let Some(to) = self.call.to {
                        state.access(&to);
                    }
                }
            }
        }
        // For top-level CREATE: collision check + initialize with nonce=1 (EIP-161).
        // Done AFTER the checkpoint so it's reverted on init-code failure.
        if let CallMode::Create(created) = mode {
            if !state.has_acc(&created) {
                fetch(Fetch::Account(created), state, chain).await?;
            }
            let existing_nonce = state.nonce(&created).unwrap_or(Int::ZERO);
            let has_code = state.code_size(&created).is_some_and(|size| size > 0);
            if amsterdam && (!existing_nonce.is_zero() || has_code) {
                if let Some(checkpoint) = delegations.0 {
                    state.revert_to(checkpoint);
                }
                let halt = HaltReason::CreateCollision;
                let at = (frame.checkpoint, frame.evm.gas);
                return Ok(self.halt_before_run(tx, head, at, reservoir, halt, state, floor));
            }
            // EIP-8037: a creation into an address that was empty pays for the new account.
            let empty = existing_nonce.is_zero()
                && !has_code
                && state.balance(&created).unwrap_or_default().is_zero();
            if amsterdam
                && empty
                && let Err(halt) = frame.evm.gas.state_charge(crate::gas::NEW_ACCOUNT)
            {
                let halt = match halt {
                    crate::evm::EvmYield::Halt(halt) => halt,
                    _ => HaltReason::OutOfGas,
                };
                let at = (frame.checkpoint, frame.evm.gas);
                return Ok(self.halt_before_run(tx, head, at, reservoir, halt, state, floor));
            }
            if !existing_nonce.is_zero() || has_code {
                // Collision: drain gas, revert, return failure
                self.outcome = Some(Outcome::Halt(HaltReason::CreateCollision));
                frame.evm.gas.drain();
                let gas = frame.evm.gas;
                state.revert_to(frame.checkpoint);
                let result = CallResult::Done {
                    status: Int::ZERO,
                    ret: vec![].into(),
                    gas,
                };
                let mut result = result;
                result.gas_mut().refund += eip7702_refund;
                self.settle(tx, head, effective_gas_price, &mut result, state, floor);
                state.apply();
                return Ok(result);
            }
            // Preserve any pre-existing balance at the CREATE address
            let existing_balance = state.balance(&created).unwrap_or(Int::ZERO);
            state.create(
                created,
                Account {
                    value: existing_balance,
                    nonce: Int::ONE,
                    code: (Code::default(), Int::ZERO),
                },
            );
            // EIP-2929: add newly created address to accessed_addresses
            state.warm_acc(&created);
        }
        // EIP-8037: value sent to an account that is not alive pays for the new account.
        if amsterdam
            && let Some(to) = self.call.to
            && !self.call.eth.is_zero()
            && !is_alive(state, &to)
            && frame.evm.gas.state_charge(crate::gas::NEW_ACCOUNT).is_err()
        {
            if let Some(checkpoint) = delegations.0 {
                state.revert_to(checkpoint);
            }
            let halt = HaltReason::OutOfGas;
            let at = (frame.checkpoint, frame.evm.gas);
            return Ok(self.halt_before_run(tx, head, at, reservoir, halt, state, floor));
        }
        if let Some((cost, delegate)) = delegation_access {
            if frame.evm.gas.remaining() < cost {
                if let Some(checkpoint) = delegations.0 {
                    state.revert_to(checkpoint);
                }
                let halt = HaltReason::OutOfGas;
                let at = (frame.checkpoint, frame.evm.gas);
                return Ok(self.halt_before_run(tx, head, at, reservoir, halt, state, floor));
            }
            frame.evm.gas.spent += cost;
            state.access(&delegate);
        }
        // Validation guarantees the sender can pay the value unless the host skipped it (as
        // `eth_call` does). Then, like a call, the transaction fails without executing, keeping
        // its nonce increment and spending only its intrinsic gas.
        if !self.call.eth.is_zero()
            && state.balance(&self.call.by).unwrap_or_default() < self.call.eth
        {
            state.revert_to(frame.checkpoint);
            if !amsterdam {
                let _ = frame.evm.gas_charge(intrinsic);
            }
            frame.evm.apply(state);
            state.emit(Event::Halt(HaltReason::OutOfFunds, intrinsic.max(0) as u64));
            self.outcome = Some(Outcome::Halt(HaltReason::OutOfFunds));
            let mut result = CallResult::Done {
                status: Int::ZERO,
                ret: vec![].into(),
                gas: frame.evm.gas,
            };
            result.gas_mut().refund += eip7702_refund;
            self.settle(tx, head, effective_gas_price, &mut result, state, floor);
            state.apply();
            return Ok(result);
        }
        transfer(&self.call, &mode, state, amsterdam);
        if !amsterdam {
            let _ = frame.evm.gas_charge(intrinsic);
        }

        // Top-level call to a precompile: run inline, skip the step loop.
        let call_to_is_precompile = self
            .call
            .to
            .map(|to| is_precompile(&to))
            .unwrap_or_default();
        if !frame.is_create && call_to_is_precompile {
            let id = self.call.to.expect("verified precompile address").as_u64();
            let (ok, out, gas_used) =
                state.precompile(id, &self.call.data.0, frame.evm.gas_remaining());
            let _ = frame.evm.gas_charge(gas_used);
            frame.evm.apply(state);

            let status = if ok { Int::ONE } else { Int::ZERO };
            if ok {
                self.outcome = Some(Outcome::Return);
                if state.records_trace() {
                    state.emit(Event::Return(out.clone().into(), gas_used.max(0) as u64));
                }
            } else {
                self.outcome = Some(Outcome::Halt(HaltReason::PrecompileFailure));
                state.revert_to(frame.checkpoint);
                state.emit(Event::Revert(vec![].into(), gas_used.max(0) as u64));
                if amsterdam {
                    // A failed precompile halts the frame: its state charges are undone.
                    frame.evm.gas.drain();
                }
            }

            let mut result = CallResult::Done {
                status,
                ret: out.into(),
                gas: frame.evm.gas,
            };
            result.gas_mut().refund += eip7702_refund;
            self.settle(tx, head, effective_gas_price, &mut result, state, floor);
            state.apply();
            return Ok(result);
        }

        if state.records_trace() {
            state.emit(Event::Call(self.call.clone(), mode));
        }

        let mut result: Option<CallResult> = None;
        let mut last_popped_checkpoint: Option<usize> = None;
        // Whether the last finished child had a new account paid for by its caller.
        let mut last_new_account = false;
        let mut steps: u64 = 0;

        while let Some(this) = self.callstack.last_mut() {
            state.set_depth(this.ctx.depth + 1);
            if self.max_steps.is_some_and(|max_steps| steps > max_steps) {
                self.outcome = Some(Outcome::Halt(HaltReason::OutOfGas));
                this.evm.gas.drain();
                let gas = this.evm.gas;
                let checkpoint = this.checkpoint;
                state.revert_to(checkpoint);
                self.callstack.clear();
                return Ok(CallResult::Done {
                    status: Int::ZERO,
                    ret: vec![].into(),
                    gas,
                });
            }
            // Process a result returned from a completed subcall
            if let Some(call_result) = result.take() {
                match call_result {
                    CallResult::Done { status, ret, gas } => {
                        // Revert failed child's state (value transfer, etc.) when call returns 0
                        if status.is_zero() {
                            if let Some(cp) = last_popped_checkpoint.take() {
                                state.revert_to(cp);
                            }
                        } else {
                            last_popped_checkpoint = None; // success, discard stale checkpoint
                        }
                        let _ = this.evm.push(status);
                        // EIP-211: return data (success or revert) is written to memory at ret_offset
                        let (offset, size) = this.target;
                        if size > 0 {
                            let _ = this.evm.mem_put(offset, size, ret.as_slice());
                        }
                        this.evm.ret = ret.into_vec();
                        // Return all unused child gas to the parent, regardless of
                        // success or failure.  The 2300 stipend is a free subsidy —
                        // any portion the child did not consume flows back to the
                        // caller (this matches geth / revm behaviour).
                        let return_gas = (gas.limit - gas.spent).max(0);
                        this.evm.gas.spent -= return_gas;
                        // Only propagate refund on success; reverted refunds are discarded.
                        if !status.is_zero() {
                            this.evm.gas.refund += gas.refund;
                        }
                        merge_state_gas(
                            &mut this.evm.gas,
                            &gas,
                            !status.is_zero(),
                            last_new_account,
                        );
                        this.evm.apply(state);
                        this.evm.pc += 1;
                        this.target = (0, 0);
                        result = None;
                    }
                    CallResult::Created {
                        acc: addr,
                        code,
                        gas,
                    } => {
                        last_popped_checkpoint = None; // success

                        let hash = Int::from(keccak256(code.as_slice()).as_ref());
                        state.set_code(&addr, code.into(), hash);

                        let _ = this.evm.push(addr.to());
                        let return_gas = (gas.limit - gas.spent).max(0);
                        // eprintln!("CREATED: depth={} child_limit={} child_spent={} child_refund={} return_gas={} parent_spent_before={} parent_spent_after={}",
                        //     this.ctx.depth, gas.limit, gas.spent, gas.refund, return_gas, this.evm.gas.spent, this.evm.gas.spent - return_gas);
                        this.evm.gas.spent -= return_gas;
                        this.evm.gas.refund += gas.refund;
                        merge_state_gas(&mut this.evm.gas, &gas, true, last_new_account);
                        this.evm.apply(state);
                        this.evm.pc += 1;
                        this.evm.ret.clear();
                    }
                }
            }

            // Run the frame until it needs the executor; past the step budget, the check above
            // ends the transaction.
            let limit = self.max_steps.map_or(u64::MAX, |max_steps| {
                max_steps.saturating_sub(steps).saturating_add(1)
            });
            let (step_result, executed) = this.evm.run(&this.ctx, &this.call, state, limit)?;
            steps += executed;
            // A return that `run` made itself left its data in the frame's memory, for the
            // caller's frame to copy from. Init code returns the code to deploy, and the
            // transaction's own frame returns to nobody's memory: their data is copied out, as
            // the instruction would have, for the arms that have these cases.
            let step_result = match step_result {
                StepResult::Exit {
                    offset,
                    size,
                    revert,
                } if this.is_create || this.ctx.depth == 0 => {
                    let data = this.evm.memory[offset..offset + size].to_vec();
                    if revert {
                        StepResult::Revert(data)
                    } else {
                        StepResult::Return(data)
                    }
                }
                other => other,
            };
            match step_result {
                StepResult::Ok => {
                    continue;
                }
                StepResult::Enter => {
                    // A call that `run` made itself: no value, a callee with code that is no
                    // precompile, before Amsterdam, and no trace. What follows is what the
                    // arm of `StepResult::Call` and `prepare` do for such a call, in their
                    // order, without what they do for the other kinds.
                    let entering = this.evm.entering;
                    let code = this.evm.callee_code.take().expect("the callee's code");
                    // EIP-211: a call clears the return data.
                    this.evm.ret.clear();
                    if this.ctx.depth + 1 > MAX_CALL_DEPTH {
                        // Too deep: the call fails without a frame, and its gas comes back.
                        this.evm.gas.spent -= entering.gas as i64;
                        let _ = this.evm.push(Int::ZERO);
                        this.evm.apply(state);
                        this.evm.pc += 1;
                        this.target = (0, 0);
                        continue;
                    }
                    this.target = entering.ret;
                    enter(
                        &mut self.callstack,
                        &frame_head,
                        code,
                        chain_id.to(),
                        self.effective_gas_price,
                        &tx.blob_versioned_hashes,
                        state,
                    );
                }
                StepResult::Exit {
                    offset,
                    size,
                    revert,
                } => {
                    // A RETURN or REVERT that `run` made itself, in a frame with a caller: what
                    // the arms of `StepResult::Return` and `StepResult::Revert` do, and then
                    // what the top of this loop does with their result, except that the data
                    // goes from this frame's memory straight to the caller's.
                    self.outcome = Some(if revert {
                        Outcome::Revert
                    } else {
                        Outcome::Return
                    });
                    let mut gas = this.evm.gas;
                    if revert {
                        state.revert_to(this.checkpoint);
                        gas.state_restore();
                    }
                    let new_account = this.new_account;
                    let [.., caller, this] = self.callstack.as_mut_slice() else {
                        unreachable!("a frame at a depth above zero has a caller");
                    };
                    let data = &this.evm.memory[offset..offset + size];
                    last_popped_checkpoint = None;
                    let _ = caller.evm.push(if revert { Int::ZERO } else { Int::ONE });
                    // EIP-211: return data (success or revert) is written to memory at
                    // ret_offset.
                    let (target, room) = caller.target;
                    if room > 0 {
                        let _ = caller.evm.mem_put(target, room, data);
                    }
                    caller.evm.ret.clear();
                    caller.evm.ret.extend_from_slice(data);
                    // The caller gets the gas the frame did not use, and its refund unless it
                    // reverted.
                    caller.evm.gas.spent -= (gas.limit - gas.spent).max(0);
                    if !revert {
                        caller.evm.gas.refund += gas.refund;
                    }
                    merge_state_gas(&mut caller.evm.gas, &gas, !revert, new_account);
                    caller.evm.apply(state);
                    caller.evm.pc += 1;
                    caller.target = (0, 0);
                    self.callstack.pop();
                }
                StepResult::End => {
                    this.evm.apply(state);
                    self.outcome = Some(Outcome::Return);

                    // Do not emit synthetic STOP

                    let is_create = this.is_create;
                    let gas = this.evm.gas;
                    result = Some(if is_create {
                        CallResult::Created {
                            acc: this.ctx.this,
                            code: vec![].into(),
                            gas,
                        }
                    } else {
                        CallResult::Done {
                            status: Int::ONE,
                            ret: vec![].into(),
                            gas,
                        }
                    });
                    last_popped_checkpoint = Some(this.checkpoint);
                    last_new_account = this.new_account;
                    self.callstack.pop();
                }
                StepResult::Call(mode) => {
                    let call = this.evm.take_call().expect("a call was yielded");
                    if state.records_trace() {
                        state.emit(Event::Call(call.clone(), mode));
                    }
                    let new_account = std::mem::take(&mut this.evm.new_account_charged);
                    let callee_code = this.evm.callee_code.take();
                    if let Some((code, hash)) = &callee_code
                        && !code.is_empty()
                    {
                        state.expect_code(hash);
                    }
                    this.evm.apply(state);
                    let call_to_is_precompile =
                        call.to.map(|to| is_precompile(&to)).unwrap_or_default();
                    if call_to_is_precompile {
                        // Load precompile account from chain so its on-chain balance
                        // is reflected in state (mirrors what prepare() does for regular calls).
                        if let Some(to) = call.to
                            && !state.has_acc(&to)
                        {
                            fetch(Fetch::Account(to), state, chain).await?;
                        }

                        // EIP-211: clear return data before new call
                        this.evm.ret.clear();

                        // Like any call, a precompile call fails before execution when it is too
                        // deep or the caller cannot pay the value; the child gas, including the
                        // value stipend, goes back to the caller.
                        let transfers_value = !call.eth.is_zero()
                            && matches!(mode, CallMode::Call(..) | CallMode::CallCode(..));
                        let underfunded = transfers_value
                            && state.balance(&call.by).unwrap_or_default() < call.eth;
                        if this.ctx.depth + 1 > MAX_CALL_DEPTH || underfunded {
                            this.evm.pending_gas_charge -= call.gas as i64;
                            if new_account {
                                this.evm.state_credit(crate::gas::NEW_ACCOUNT);
                            }
                            this.evm.apply(state);
                            let _ = this.evm.push(Int::ZERO);
                            this.evm.apply(state);
                            this.evm.pc += 1;
                            continue;
                        }

                        // Precompile runs inline. Replace child-gas reservation with actual used
                        // (avoids OOG when child_gas > remaining); keep access cost.
                        let id = call.to.expect("verified precompile address").as_u64();
                        let (ok, out, gas_used) =
                            state.precompile(id, &call.data.0, call.gas as i64);
                        this.evm.pending_gas_charge -= call.gas as i64;
                        this.evm.pending_gas_charge += gas_used;

                        // Value transfer only on success — failure reverts all child-frame
                        // state changes, including the value transfer.
                        if ok
                            && !call.eth.is_zero()
                            && matches!(mode, CallMode::Call(..))
                            && let Some(call_to) = call.to
                        {
                            let sub = lift(|[a, b]| a - b);
                            let add = lift(|[a, b]| a + b);
                            let by0 = state.balance(&call.by).unwrap_or_default();
                            let to0 = state.balance(&call_to).unwrap_or_default();
                            if call.by != call_to {
                                state.set_value(&call.by, sub([by0, call.eth]));
                                state.set_value(&call_to, add([to0, call.eth]));
                            }
                            if head.spec.state_gas() {
                                transfer_log(state, &call.by, &call_to, call.eth);
                            }
                        }
                        if !ok && new_account {
                            this.evm.state_credit(crate::gas::NEW_ACCOUNT);
                        }

                        let status = if ok { Int::ONE } else { Int::ZERO };
                        if ok {
                            let d = state.get_depth();
                            state.set_depth(d + 1);
                            if state.records_trace() {
                                state.emit(Event::Return(
                                    out.clone().into(),
                                    gas_used.max(0) as u64,
                                ));
                            }
                            state.set_depth(d);
                        } else {
                            let d = state.get_depth();
                            state.set_depth(d + 1);
                            state.emit(Event::Revert(vec![].into(), gas_used.max(0) as u64));
                            state.set_depth(d);
                        }
                        let (ret_offset, ret_size) = mode.target().unwrap_or_default();
                        this.evm.apply(state);
                        let _ = this.evm.push(status);
                        if !status.is_zero() && ret_size > 0 {
                            let n = ret_size.min(out.len());
                            let _ = this.evm.mem_put(ret_offset, n, &out[..n]);
                        }
                        this.evm.ret = out;
                        this.evm.apply(state);
                        this.evm.pc += 1;
                        continue;
                    }

                    let is_create = matches!(mode, CallMode::Create(_) | CallMode::Create2(_));

                    // For CREATE: perform pre-checkpoint checks, then increment nonce.
                    // Per EVM spec, nonce is incremented before the snapshot so it survives
                    // collision reverts, but NOT depth or insufficient-balance failures.
                    if let Some(created) = mode.created() {
                        if !state.has_acc(&created) {
                            fetch(Fetch::Account(created), state, chain).await?;
                        }
                        let creator = call.by;

                        // Depth check before nonce increment
                        if this.ctx.depth + 1 > MAX_CALL_DEPTH {
                            // Return child gas (not consumed on depth failure)
                            this.evm.gas.spent -= call.gas as i64;
                            this.evm.apply(state);
                            let _ = this.evm.push(Int::ZERO);
                            this.evm.apply(state);
                            this.evm.ret = vec![];
                            this.evm.pc += 1;
                            this.target = (0, 0);
                            continue;
                        }

                        // Balance check before nonce increment
                        if !call.eth.is_zero() {
                            let gte = lift(|[a, b]| if a >= b { U256::ONE } else { U256::ZERO });
                            let by0 = state.balance(&creator).unwrap_or_default();
                            if gte([by0, call.eth]).is_zero() {
                                // Return child gas (not consumed on balance failure)
                                this.evm.gas.spent -= call.gas as i64;
                                this.evm.apply(state);
                                let _ = this.evm.push(Int::ZERO);
                                this.evm.apply(state);
                                this.evm.ret = vec![];
                                this.evm.pc += 1;
                                this.target = (0, 0);
                                continue;
                            }
                        }

                        // EIP-2681: nonce overflow check — CREATE fails if nonce >= 2^64 - 1
                        let nonce_max = Int::from(u64::MAX);
                        let creator_nonce = state.nonce(&creator).unwrap_or(Int::ZERO);
                        if creator_nonce >= nonce_max {
                            this.evm.gas.spent -= call.gas as i64;
                            this.evm.apply(state);
                            let _ = this.evm.push(Int::ZERO);
                            this.evm.apply(state);
                            this.evm.ret = vec![];
                            this.evm.pc += 1;
                            this.target = (0, 0);
                            continue;
                        }

                        // Increment nonce BEFORE checkpoint so collision-reverts don't undo it
                        state.inc_nonce(&creator, Int::ONE);
                        // EIP-2929: created address is warmed BEFORE checkpoint (survives revert)
                        state.warm_acc(&created);
                    }

                    let checkpoint = state.checkpoint();
                    this.target = mode.target().unwrap_or_default();

                    if let Some(created) = mode.created() {
                        let creator = call.by;

                        // Collision check: existing nonce or code at derived address
                        let existing_nonce = state.nonce(&created).unwrap_or(Int::ZERO);
                        let has_code = state.code_size(&created).is_some_and(|size| size > 0);
                        if !existing_nonce.is_zero() || has_code {
                            state.revert_to(checkpoint);
                            this.evm.apply(state);
                            let _ = this.evm.push(Int::ZERO);
                            this.evm.apply(state);
                            this.evm.ret = vec![];
                            this.evm.pc += 1;
                            this.target = (0, 0);
                            continue;
                        }

                        // Create account with nonce=1 (EIP-161), preserving pre-existing balance
                        let existing_balance = state.balance(&created).unwrap_or(Int::ZERO);
                        state.create(
                            created,
                            Account {
                                value: existing_balance,
                                nonce: Int::ONE,
                                code: (Code::default(), Int::ZERO),
                            },
                        );

                        // Value transfer (balance already verified above)
                        if !call.eth.is_zero() {
                            let sub = lift(|[a, b]| a - b);
                            let add = lift(|[a, b]| a + b);
                            let by0 = state.balance(&creator).unwrap_or_default();
                            state.set_value(&creator, sub([by0, call.eth]));
                            let to0 = state.balance(&created).unwrap_or_default();
                            state.set_value(&created, add([to0, call.eth]));
                            if head.spec.state_gas() {
                                transfer_log(state, &creator, &created, call.eth);
                            }
                        }
                    }

                    // EIP-211: clear return data buffer when making a new call
                    this.evm.ret.clear();

                    // The child frame is built on the call stack, where it runs, rather than
                    // moved there.
                    let parent = this.ctx;
                    prepare(
                        &mut self.callstack,
                        &frame_head,
                        call,
                        mode,
                        callee_code,
                        Some(&parent),
                        chain_id.to(),
                        self.effective_gas_price,
                        &tx.blob_versioned_hashes,
                        state,
                        chain,
                    )
                    .await?;
                    let [.., this, frame] = self.callstack.as_mut_slice() else {
                        unreachable!("a child frame above its parent");
                    };
                    // The frame owns the call now.
                    let (child_gas, child_value, child_by, child_to) =
                        (frame.call.gas, frame.call.eth, frame.call.by, frame.call.to);
                    // Use the outer checkpoint (set before state.create / value transfer)
                    // so that reverting the child frame undoes create + value transfer.
                    frame.checkpoint = checkpoint;
                    if frame.ctx.depth > MAX_CALL_DEPTH {
                        self.callstack.pop();
                        let this = self.callstack.last_mut().expect("the parent frame");
                        state.revert_to(checkpoint);
                        // Return child gas (not consumed on depth failure)
                        this.evm.gas.spent -= child_gas as i64;
                        if new_account {
                            this.evm.gas.state_credit(crate::gas::NEW_ACCOUNT);
                        }
                        this.evm.apply(state);
                        let _ = this.evm.push(Int::ZERO);
                        this.evm.apply(state);
                        this.evm.ret = vec![];
                        this.evm.pc += 1;
                        this.target = (0, 0);
                        continue;
                    }

                    // ETH value transfer for CALL and CALLCODE
                    if !is_create
                        && !child_value.is_zero()
                        && matches!(mode, CallMode::Call(..) | CallMode::CallCode(..))
                    {
                        let by = child_by;
                        let by0 = state.balance(&by).unwrap_or_default();

                        let gte = lift(|[a, b]| if a >= b { U256::ONE } else { U256::ZERO });
                        if gte([by0, child_value]).is_zero() {
                            self.callstack.pop();
                            let this = self.callstack.last_mut().expect("the parent frame");
                            state.revert_to(checkpoint);
                            // Return child gas (not consumed on balance failure)
                            this.evm.gas.spent -= child_gas as i64;
                            if new_account {
                                this.evm.gas.state_credit(crate::gas::NEW_ACCOUNT);
                            }
                            this.evm.apply(state);
                            let _ = this.evm.push(Int::ZERO);
                            this.evm.apply(state);
                            this.evm.ret = vec![];
                            this.evm.pc += 1;
                            this.target = (0, 0);
                            continue;
                        }

                        // CALLCODE: value stays with self (by == this), no actual transfer
                        // CALL: value goes from caller to callee
                        if matches!(mode, CallMode::Call(..))
                            && let Some(to) = child_to
                        {
                            let add = lift(|[a, b]| a + b);
                            let sub = lift(|[a, b]| a - b);
                            let to0 = state.balance(&to).unwrap_or_default();
                            if to != by {
                                state.set_value(&by, sub([by0, child_value]));
                                state.set_value(&to, add([to0, child_value]));
                            }
                            if head.spec.state_gas() {
                                transfer_log(state, &by, &to, child_value);
                            }
                        }
                    }
                    // EIP-8037: the child takes the caller's whole state gas reservoir.
                    if head.spec.state_gas() {
                        frame.evm.gas = frame.evm.gas.with_state(this.evm.gas.state);
                        this.evm.gas.state = 0;
                        frame.new_account = new_account;
                    }
                }
                StepResult::Return(ret) => {
                    if state.records_trace() {
                        state.emit(Event::Return(
                            ret.clone().into(),
                            this.evm.gas.spent.max(0) as u64,
                        ));
                    }
                    self.outcome = Some(Outcome::Return);
                    let is_create = this.is_create;
                    let max_code_size = head.spec.max_code_size();
                    result = Some(if is_create {
                        let amsterdam = head.spec.state_gas();
                        // Amsterdam: hashing the code costs execution gas, storing it state gas.
                        let deploy_cost = if amsterdam {
                            6 * ret.len().div_ceil(32) as i64
                        } else {
                            CODE_DEPOSIT_GAS * ret.len() as i64
                        };
                        // EIP-3541: reject code starting with 0xEF
                        let starts_with_ef = ret.first() == Some(&0xEF);
                        let mut out_of_gas = this.evm.gas_remaining() < deploy_cost;
                        if amsterdam && !out_of_gas && !starts_with_ef && ret.len() <= max_code_size
                        {
                            this.evm.gas.spent += deploy_cost;
                            let deposit = crate::gas::COST_PER_STATE_BYTE * ret.len() as i64;
                            out_of_gas = this.evm.gas.state_charge(deposit).is_err();
                            this.evm.gas.spent -= deploy_cost;
                        }
                        if ret.len() > max_code_size || starts_with_ef || out_of_gas {
                            self.outcome = Some(Outcome::Halt(if ret.len() > max_code_size {
                                HaltReason::CodeSizeLimit
                            } else if starts_with_ef {
                                HaltReason::InvalidCodePrefix
                            } else {
                                HaltReason::OutOfGas
                            }));
                            this.evm.gas.drain();
                            state.revert_to(this.checkpoint);
                            CallResult::Done {
                                status: Int::ZERO,
                                ret: vec![].into(),
                                gas: this.evm.gas,
                            }
                        } else {
                            this.evm.gas.spent += deploy_cost;
                            CallResult::Created {
                                acc: this.ctx.this,
                                code: ret.into(),
                                gas: this.evm.gas,
                            }
                        }
                    } else {
                        CallResult::Done {
                            status: Int::ONE,
                            ret: ret.into(),
                            gas: this.evm.gas,
                        }
                    });
                    last_new_account = this.new_account;
                    self.callstack.pop();
                }
                StepResult::Revert(ret) => {
                    if state.records_trace() {
                        state.emit(Event::Revert(
                            ret.clone().into(),
                            this.evm.gas.spent.max(0) as u64,
                        ));
                    }
                    self.outcome = Some(Outcome::Revert);
                    state.revert_to(this.checkpoint);
                    let mut gas = this.evm.gas;
                    gas.state_restore();
                    result = Some(CallResult::Done {
                        status: Int::ZERO,
                        ret: ret.into(),
                        gas,
                    });
                    last_new_account = this.new_account;
                    self.callstack.pop();
                }
                StepResult::Halt(reason) => {
                    state.emit(Event::Halt(reason, this.evm.gas.limit.max(0) as u64));
                    self.outcome = Some(Outcome::Halt(reason));
                    this.evm.apply(state);
                    this.evm.gas.drain();
                    state.revert_to(this.checkpoint);
                    result = Some(CallResult::Done {
                        status: Int::ZERO,
                        ret: vec![].into(),
                        gas: this.evm.gas,
                    });
                    last_new_account = this.new_account;
                    self.callstack.pop();
                }
                StepResult::Fetch(f) => {
                    fetch(f, state, chain).await?;
                    this.evm.reset();
                }
            }
        }

        let mut result =
            result.ok_or::<Error>(eyre::eyre!("inconsistent state: call result missing").into())?;

        // Revert top-level state when call returns 0 or CREATE returns zero address
        let should_revert = match &result {
            CallResult::Done { status, .. } => status.is_zero(),
            CallResult::Created { acc, .. } => acc == &Acc::ZERO,
        };
        if should_revert && let Some(cp) = last_popped_checkpoint.take() {
            state.revert_to(cp);
        }

        // For top-level CREATE, store the deployed bytecode into the new account.
        if let CallResult::Created {
            acc: addr,
            ref code,
            ..
        } = result
            && !code.0.is_empty()
        {
            let hash = Int::from(keccak256(code.as_slice()).as_ref());
            state.set_code(&addr, code.clone().into(), hash);
        }

        state.set_depth(0);

        result.gas_mut().refund += eip7702_refund;
        self.settle(tx, head, effective_gas_price, &mut result, state, floor);

        state.apply();
        Ok(result)
    }
}

impl Executor {
    /// Ends an Amsterdam transaction that failed before its code ran (a delegation or a new
    /// account it could not pay for, or a creation collision): its frame's changes are undone,
    /// its execution gas is consumed, and the state gas reservoir is back where it started.
    #[allow(clippy::too_many_arguments)]
    fn halt_before_run(
        &mut self,
        tx: &Tx,
        head: &Head,
        (checkpoint, mut gas): (usize, Gas),
        reservoir: i64,
        halt: HaltReason,
        state: &mut impl State,
        floor: i64,
    ) -> CallResult {
        state.revert_to(checkpoint);
        gas.spent = gas.limit;
        gas.refund = 0;
        gas.state = reservoir;
        gas.state_base = reservoir;
        gas.spilled = 0;
        gas.committed = 0;
        state.emit(Event::Halt(halt, gas.limit.max(0) as u64));
        self.outcome = Some(Outcome::Halt(halt));
        let mut result = CallResult::Done {
            status: Int::ZERO,
            ret: vec![].into(),
            gas,
        };
        self.settle(
            tx,
            head,
            self.effective_gas_price,
            &mut result,
            state,
            floor,
        );
        state.apply();
        result
    }

    /// Settles fees and refunds of a finished transaction and records the gas it used in
    /// `result` ([`Gas::finalized`], and from Amsterdam the block accounting fields). System
    /// calls pay no fees, so they only report the gas spent.
    fn settle(
        &self,
        tx: &Tx,
        head: &Head,
        effective_gas_price: Int,
        result: &mut CallResult,
        state: &mut impl State,
        floor: i64,
    ) {
        if self.system {
            let gas = result.gas_mut();
            gas.finalized = gas.spent;
            return;
        }
        let finalized = finalized(
            &self.call,
            tx,
            head,
            effective_gas_price,
            result,
            state,
            floor,
        );
        let reservoir = self.reservoir;
        let gas = result.gas_mut();
        gas.finalized = finalized;
        if head.spec.state_gas() {
            gas.used = self.call.gas as i64 - gas.remaining() - gas.state;
            gas.refunded = gas.refund.min(gas.used / 5);
            gas.state_used = gas.state_used(reservoir).max(0);
            gas.floor = floor;
        }
    }
}

/// Makes the frame of the call that the innermost frame's [`Evm::run`] made itself (see
/// [`StepResult::Enter`]) the innermost live one: what [`prepare`] does, for a CALL without
/// value, a STATICCALL or a DELEGATECALL of `code` (the callee's code with its hash, which the
/// instruction loaded, an EIP-7702 delegation resolved). The call's data goes from the
/// caller's memory into the frame, which keeps the buffer it had for it.
fn enter(
    callstack: &mut CallStack,
    head: &Arc<Head>,
    (code, hash): (Code, Int),
    chain_id: Int,
    gas_price: Int,
    blob_hashes: &[Int],
    state: &mut impl State,
) {
    const DELEGATECALL: u8 = 0xF4;
    const STATICCALL: u8 = 0xFA;
    let checkpoint = state.checkpoint();
    let (live, kept) = callstack.split();
    let caller = live.last_mut().expect("the frame that made the call");
    let entering = caller.evm.entering;
    // DELEGATECALL runs the code as the caller: its account, its sender and its value.
    let delegates = entering.op == DELEGATECALL;
    let (by, eth, this) = if delegates {
        (caller.call.by, caller.call.eth, caller.ctx.this)
    } else {
        (caller.ctx.this, Int::ZERO, entering.to)
    };
    let ctx = Context {
        origin: caller.ctx.origin,
        is_static: caller.ctx.is_static || entering.op == STATICCALL,
        depth: caller.ctx.depth + 1,
        this,
    };
    let (offset, size) = entering.args;
    let data = &caller.evm.memory[offset..offset + size];
    // A zero hash marks code whose hash is not known, which must not share a cached table.
    let frame = match kept {
        // The frame that last ended at this depth, set up again where it is.
        Some(frame) => {
            // If it ran this code, it keeps the code and its jump table, once that is fused
            // (see `prepare`).
            let same =
                !hash.is_zero() && frame.code_hash == hash && frame.evm.has_final_jump_table();
            if !same {
                // The table is looked up below; tell the state so now.
                if !hash.is_zero() {
                    state.expect_code(&hash);
                }
                frame.code_hash = hash;
            }
            let code = (!same).then_some(code);
            frame
                .evm
                .renew(head, code, entering.gas, chain_id, gas_price, blob_hashes);
            frame.call.by = by;
            frame.call.to = Some(entering.to);
            frame.call.gas = entering.gas;
            frame.call.eth = eth;
            crate::evm::empty(&mut frame.call.data.0);
            frame.call.data.0.extend_from_slice(data);
            frame.ctx = ctx;
            frame.checkpoint = checkpoint;
            frame.target = (0, 0);
            frame.is_create = false;
            frame.new_account = false;
            callstack.enter();
            if same {
                return;
            }
            callstack.last_mut().expect("the frame just entered")
        }
        None => {
            if !hash.is_zero() {
                state.expect_code(&hash);
            }
            let call = Call {
                by,
                to: Some(entering.to),
                gas: entering.gas,
                eth,
                data: Buf(data.to_vec()),
            };
            callstack.push(CallFrame {
                call,
                evm: Evm::new(
                    head.clone(),
                    code,
                    entering.gas,
                    chain_id,
                    gas_price,
                    blob_hashes.to_vec(),
                ),
                code_hash: hash,
                ctx,
                checkpoint,
                target: (0, 0),
                is_create: false,
                new_account: false,
            })
        }
    };
    if !hash.is_zero() {
        frame
            .evm
            .set_jump_table(state.jump_table(&hash, &frame.evm.code));
    }
}

/// Makes the frame of `call` the innermost live one of `callstack`. `callee_code` is the code
/// the frame runs, with its hash, if the instruction that made the call loaded it (resolving an
/// EIP-7702 delegation and warming the delegate); otherwise it is looked up here.
#[allow(clippy::too_many_arguments)]
async fn prepare(
    callstack: &mut CallStack,
    head: &Arc<Head>,
    mut call: Call,
    mode: CallMode,
    callee_code: Option<(Code, Int)>,
    ctx: Option<&Context>,
    chain_id: Int,
    gas_price: Int,
    blob_hashes: &[Int],
    state: &mut impl State,
    chain: &impl Chain,
) -> Result<()> {
    let is_create = matches!(mode, CallMode::Create(_) | CallMode::Create2(_));
    // A trace records the frame's code as read here, so it is read again.
    let callee_code = callee_code.filter(|_| !is_create && !state.records_trace());
    // The instruction already resolved the delegation, if any.
    let callee_code_loaded = callee_code.is_some();
    // The code hash, when the code is deployed code, keys its cached jump table.
    let (code, code_hash): (Code, Option<Int>) = if let Some((code, hash)) = callee_code {
        (code, Some(hash))
    } else if is_create {
        (std::mem::take(&mut call.data).into(), None)
    } else {
        let call_to = call.to.expect("checked non-create call");
        if let Some((code, hash)) = state.frame_code(&call_to) {
            (code, Some(hash))
        } else {
            fetch(Fetch::Account(call_to), state, chain).await?;
            match state.frame_code(&call_to) {
                Some((code, hash)) => (code, Some(hash)),
                None => (Code::default(), None),
            }
        }
    };
    // EIP-7702: resolve delegation after code is loaded.
    // Revm's `load_account_delegated` marks both the delegated account and the implementation
    // address warm when resolving code for a frame; mirror that so *CALL does not charge cold
    // access for an address already loaded for execution (see revm-context JournalInner).
    // A call runs the account's code, so the designator is read from it without looking the
    // account up again; a creation runs init code, so its account is asked.
    let delegate = if callee_code_loaded {
        None
    } else if is_create {
        call.to.and_then(|to| state.auth(&to))
    } else {
        code.delegation()
    };
    let (code, code_hash) = if let Some(delegate) = delegate {
        if let Some((code, hash)) = state.frame_code(&delegate) {
            state.warm_acc(&delegate);
            (code, Some(hash))
        } else {
            fetch(Fetch::Account(delegate), state, chain).await?;
            match state.frame_code(&delegate) {
                Some((code, hash)) => {
                    state.warm_acc(&delegate);
                    (code, Some(hash))
                }
                None => (Code::default(), None),
            }
        }
    } else {
        (code, code_hash)
    };
    let is_static = matches!(mode, CallMode::Static(_, _));
    let this = match mode {
        CallMode::Create(acc) => acc,
        CallMode::Create2(acc) => acc,
        CallMode::Call(_, _) | CallMode::Static(_, _) => call.to.expect("CALL must have 'to' set"),
        CallMode::CallCode(_, _) | CallMode::Delegate(_, _) => {
            ctx.map(|c| c.this).unwrap_or(call.by)
        }
    };
    let ctx = if let Some(ctx) = ctx {
        Context {
            origin: ctx.origin,
            is_static: ctx.is_static || is_static,
            depth: ctx.depth + 1,
            this,
        }
    } else {
        Context {
            origin: call.by,
            is_static,
            depth: 0,
            this,
        }
    };
    let is_create = matches!(mode, CallMode::Create(_) | CallMode::Create2(_));
    let checkpoint = state.checkpoint();
    let gas = call.gas;
    // A zero hash marks code whose hash is not known, which must not share a cached table.
    let code_hash = code_hash
        .filter(|hash| !hash.is_zero() && !code.is_empty())
        .unwrap_or(Int::ZERO);
    // GASPRICE returns the effective gas price (EIP-1559: min(max_fee, base_fee + priority)).
    let frame = match callstack.split().1 {
        // The frame that last ended at this depth, set up again where it is.
        Some(frame) => {
            // If it ran this code, it keeps the code and its jump table, once that is fused:
            // until then the state counts the code's jumps to decide when to fuse it.
            let same = !code_hash.is_zero()
                && frame.code_hash == code_hash
                && frame.evm.has_final_jump_table();
            let code = (!same).then_some(code);
            let renewed = code.is_some();
            frame
                .evm
                .renew(head, code, gas, chain_id, gas_price, blob_hashes);
            frame.call = call;
            frame.ctx = ctx;
            frame.checkpoint = checkpoint;
            frame.target = (0, 0);
            frame.is_create = is_create;
            frame.new_account = false;
            callstack.enter();
            let frame = callstack.last_mut().expect("the frame just entered");
            if !renewed {
                return Ok(());
            }
            frame.code_hash = code_hash;
            frame
        }
        // Built in the call stack rather than moved into it: the interpreter's state is most
        // of a frame, and a copy of it shows.
        None => callstack.push(CallFrame {
            call,
            evm: Evm::new(
                head.clone(),
                code,
                gas,
                chain_id,
                gas_price,
                blob_hashes.to_vec(),
            ),
            code_hash,
            ctx,
            checkpoint,
            target: (0, 0),
            is_create,
            new_account: false,
        }),
    };
    if !code_hash.is_zero() {
        frame
            .evm
            .set_jump_table(state.jump_table(&code_hash, &frame.evm.code));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cache::Cache, call::Block};
    use yevm_base::acc::acc;

    const SYSTEM: Acc = acc("0xfffffffffffffffffffffffffffffffffffffffe");
    const CONTRACT: Acc = acc("0x00000000000000000000000000000000000000c1");

    /// Code that stores 42 in slot 0.
    const STORE_42: [u8; 6] = [0x60, 0x2a, 0x60, 0x00, 0x55, 0x00];

    /// Serves one contract with the given code at `CONTRACT`; every other account is empty.
    struct OneContract(&'static [u8]);

    #[async_trait::async_trait]
    impl Chain for OneContract {
        async fn get(&self, _: &Acc, _: &Int) -> eyre::Result<Int> {
            Ok(Int::ZERO)
        }
        async fn acc(&self, acc: &Acc) -> eyre::Result<Account> {
            if *acc != CONTRACT {
                return Ok(Account::default());
            }
            let code = Buf::from(self.0.to_vec());
            let hash = keccak256(code.as_slice());
            Ok(Account {
                value: Int::ZERO,
                nonce: Int::ONE,
                code: (code.into(), hash),
            })
        }
        async fn code(&self, acc: &Acc) -> eyre::Result<(Buf, Int)> {
            self.acc(acc)
                .await
                .map(|account| (account.code.0.into(), account.code.1))
        }
        async fn nonce(&self, acc: &Acc) -> eyre::Result<u64> {
            self.acc(acc).await.map(|account| account.nonce.as_u64())
        }
        async fn balance(&self, acc: &Acc) -> eyre::Result<Int> {
            self.acc(acc).await.map(|account| account.value)
        }
        async fn head(&self, number: u64) -> eyre::Result<Head> {
            eyre::bail!("no block hash {number}")
        }
        async fn block(&self, number: u64) -> eyre::Result<Block> {
            eyre::bail!("no block {number}")
        }
        async fn chain_id(&self) -> eyre::Result<u64> {
            Ok(1)
        }
    }

    /// The executor charges the intrinsic gas through the frame's pending effects, which the fast
    /// path must not miss when the first instruction reads the gas.
    #[tokio::test]
    async fn gas_reads_include_intrinsic_gas_in_journal_only_mode() {
        // GAS PUSH1 0 SSTORE STOP
        const STORE_GAS: [u8; 5] = [0x5a, 0x60, 0x00, 0x55, 0x00];
        let call = Call {
            by: acc("0x00000000000000000000000000000000000000a5"),
            to: Some(CONTRACT),
            gas: 100_000,
            eth: Int::ZERO,
            data: Buf::default(),
        };
        let tx = Tx {
            chain_id: 1u64.into(),
            nonce: Int::ZERO,
            gas_price: Int::ZERO,
            max_fee_per_gas: Int::ZERO,
            max_priority_fee_per_gas: Int::ZERO,
            access_list: vec![],
            authorization_list: vec![],
            blob_versioned_hashes: vec![],
            max_fee_per_blob_gas: None,
            hash: Int::ZERO,
            index: Int::ZERO,
        };
        let head = Head {
            number: 1u64.into(),
            gas_limit: Int::from(1_000_000u64),
            ..Head::default()
        };
        let mut cache = Cache::new();
        cache.set_journal_only(true);

        Executor::new(call)
            .with_max_steps(None)
            .run(&tx, &head, &mut cache, &OneContract(&STORE_GAS))
            .await
            .unwrap();

        // 100_000 minus the intrinsic 21_000 and GAS's own 2.
        assert_eq!(
            cache.storage(&CONTRACT, &Int::ZERO),
            Some(Int::from(78_998u64))
        );
    }

    /// A legacy transaction signed without a chain id (before EIP-155) has none of its own:
    /// CHAINID answers with the id of the chain it runs on, as for any other transaction.
    #[tokio::test]
    async fn chainid_of_a_transaction_without_a_chain_id_is_the_chains() {
        // CHAINID PUSH1 0 SSTORE STOP
        const STORE_CHAINID: [u8; 5] = [0x46, 0x60, 0x00, 0x55, 0x00];
        let call = Call {
            by: acc("0x00000000000000000000000000000000000000a5"),
            to: Some(CONTRACT),
            gas: 100_000,
            eth: Int::ZERO,
            data: Buf::default(),
        };
        let tx = Tx {
            chain_id: 0u64.into(),
            nonce: Int::ZERO,
            gas_price: Int::ZERO,
            max_fee_per_gas: Int::ZERO,
            max_priority_fee_per_gas: Int::ZERO,
            access_list: vec![],
            authorization_list: vec![],
            blob_versioned_hashes: vec![],
            max_fee_per_blob_gas: None,
            hash: Int::ZERO,
            index: Int::ZERO,
        };
        let head = Head {
            number: 1u64.into(),
            gas_limit: Int::from(1_000_000u64),
            ..Head::default()
        };
        let mut cache = Cache::new();
        cache.set_chain_id(5);
        cache.set_journal_only(true);

        Executor::new(call)
            .with_max_steps(None)
            .run(&tx, &head, &mut cache, &OneContract(&STORE_CHAINID))
            .await
            .unwrap();

        assert_eq!(cache.storage(&CONTRACT, &Int::ZERO), Some(Int::from(5u64)));
    }

    /// A PUSH that runs past the end of the code pushes zero-padded bytes and stops execution,
    /// for both the short pushes that build a 64-bit word and the long ones.
    #[tokio::test]
    async fn truncated_push_at_the_end_of_the_code_stops() {
        const PUSHES: [&[u8]; 2] = [&[0x61, 0xab], &[0x7f, 0xab, 0xcd]];
        for code in PUSHES {
            let call = Call {
                by: acc("0x00000000000000000000000000000000000000a5"),
                to: Some(CONTRACT),
                gas: 100_000,
                eth: Int::ZERO,
                data: Buf::default(),
            };
            let tx = Tx {
                chain_id: 1u64.into(),
                nonce: Int::ZERO,
                gas_price: Int::ZERO,
                max_fee_per_gas: Int::ZERO,
                max_priority_fee_per_gas: Int::ZERO,
                access_list: vec![],
                authorization_list: vec![],
                blob_versioned_hashes: vec![],
                max_fee_per_blob_gas: None,
                hash: Int::ZERO,
                index: Int::ZERO,
            };
            let head = Head {
                number: 1u64.into(),
                gas_limit: Int::from(1_000_000u64),
                ..Head::default()
            };
            let mut cache = Cache::new();
            cache.set_journal_only(true);
            let result = Executor::new(call)
                .with_max_steps(None)
                .run(&tx, &head, &mut cache, &OneContract(code))
                .await
                .unwrap();

            // The intrinsic 21_000 and the PUSH's 3.
            assert!(
                matches!(&result, CallResult::Done { status, .. } if *status == Int::ONE),
                "{code:02x?}"
            );
            assert_eq!(result.gas().spent, 21_003, "{code:02x?}");
        }
    }

    #[tokio::test]
    async fn underfunded_value_transfer_fails_without_executing() {
        let sender = acc("0x00000000000000000000000000000000000000a5");
        let call = Call {
            by: sender,
            to: Some(CONTRACT),
            gas: 100_000,
            eth: Int::ONE,
            data: Buf::default(),
        };
        let tx = Tx {
            chain_id: 1u64.into(),
            nonce: Int::ZERO,
            gas_price: Int::ZERO,
            max_fee_per_gas: Int::ZERO,
            max_priority_fee_per_gas: Int::ZERO,
            access_list: vec![],
            authorization_list: vec![],
            blob_versioned_hashes: vec![],
            max_fee_per_blob_gas: None,
            hash: Int::ZERO,
            index: Int::ZERO,
        };
        let head = Head {
            number: 1u64.into(),
            gas_limit: Int::from(1_000_000u64),
            ..Head::default()
        };
        let mut cache = Cache::new();

        let result = Executor::new(call)
            .run(&tx, &head, &mut cache, &OneContract(&STORE_42))
            .await
            .unwrap();

        assert!(matches!(result, CallResult::Done { status, .. } if status.is_zero()));
        assert_eq!(result.gas().finalized, 21_000);
        assert_eq!(cache.nonce(&sender), Some(Int::ONE));
        assert_eq!(
            cache.storage(&CONTRACT, &Int::ZERO),
            None,
            "the call must not run"
        );
        assert!(
            cache
                .events
                .iter()
                .any(|trace| matches!(trace.event, Event::Halt(HaltReason::OutOfFunds, _)))
        );
    }

    #[tokio::test]
    async fn system_call_skips_nonce_fees_and_intrinsic_gas() {
        let call = Call {
            by: SYSTEM,
            to: Some(CONTRACT),
            // Above the block gas limit, which system calls ignore.
            gas: 30_000_000,
            eth: Int::ZERO,
            data: Buf::default(),
        };
        let tx = Tx {
            chain_id: 1u64.into(),
            nonce: Int::ZERO,
            gas_price: Int::ZERO,
            max_fee_per_gas: Int::ZERO,
            max_priority_fee_per_gas: Int::ZERO,
            access_list: vec![],
            authorization_list: vec![],
            blob_versioned_hashes: vec![],
            max_fee_per_blob_gas: None,
            hash: Int::ZERO,
            index: Int::ZERO,
        };
        let head = Head {
            number: 1u64.into(),
            gas_limit: Int::from(1_000_000u64),
            base_fee: Int::from(7u64),
            ..Head::default()
        };
        let mut cache = Cache::new();

        let result = Executor::system(call)
            .with_max_steps(None)
            .run(&tx, &head, &mut cache, &OneContract(&STORE_42))
            .await
            .unwrap();

        // SSTORE to a fresh slot (22_100 incl. cold access) plus three pushes.
        assert_eq!(result.gas().spent, 22_106);
        assert_eq!(cache.storage(&CONTRACT, &Int::ZERO), Some(Int::from(42u32)));
        assert!(
            cache.account(&SYSTEM).is_none(),
            "the system address must not be loaded"
        );
        assert!(
            cache.account(&head.coinbase).is_none(),
            "the coinbase must not be loaded"
        );
    }
    /// Serves contracts with given code; every other account is empty.
    struct Contracts(Vec<(Acc, Vec<u8>)>);

    #[async_trait::async_trait]
    impl Chain for Contracts {
        async fn get(&self, _: &Acc, _: &Int) -> eyre::Result<Int> {
            Ok(Int::ZERO)
        }
        async fn acc(&self, acc: &Acc) -> eyre::Result<Account> {
            let Some((_, code)) = self.0.iter().find(|(address, _)| address == acc) else {
                return Ok(Account::default());
            };
            // An account listed without code is one that only holds a balance.
            let hash = if code.is_empty() {
                Int::ZERO
            } else {
                keccak256(code)
            };
            Ok(Account {
                value: Int::from(1_000u64),
                nonce: Int::ONE,
                code: (code.clone().into(), hash),
            })
        }
        async fn code(&self, acc: &Acc) -> eyre::Result<(Buf, Int)> {
            self.acc(acc)
                .await
                .map(|account| (account.code.0.into(), account.code.1))
        }
        async fn nonce(&self, acc: &Acc) -> eyre::Result<u64> {
            self.acc(acc).await.map(|account| account.nonce.as_u64())
        }
        async fn balance(&self, acc: &Acc) -> eyre::Result<Int> {
            self.acc(acc).await.map(|account| account.value)
        }
        async fn head(&self, number: u64) -> eyre::Result<Head> {
            eyre::bail!("no block hash {number}")
        }
        async fn block(&self, number: u64) -> eyre::Result<Block> {
            eyre::bail!("no block {number}")
        }
        async fn chain_id(&self) -> eyre::Result<u64> {
            Ok(1)
        }
    }

    /// A small deterministic generator (xorshift), so failures reproduce.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn pick<T: Copy>(&mut self, items: &[T]) -> T {
            items[(self.next() % items.len() as u64) as usize]
        }
    }

    /// Calls and returns that `Evm::run` makes itself (`StepResult::Enter` and
    /// `StepResult::Exit`) against the generic path, which a recorded trace keeps every
    /// instruction on: random contracts that call one another, themselves, an account without
    /// code, precompiles, address zero and an account that delegates (EIP-7702), with CALL,
    /// STATICCALL and DELEGATECALL, with and without value, with every kind of gas, argument
    /// range and return range (empty, far, too large), and that end with RETURN, REVERT, STOP,
    /// an invalid instruction or the end of the code. Both paths must leave the same result,
    /// gas, outcome and state, before Amsterdam and from it.
    #[tokio::test]
    async fn calls_and_returns_match_the_generic_path() {
        const SENDER: Acc = acc("0x00000000000000000000000000000000000000a5");
        const EMPTY: Acc = acc("0x00000000000000000000000000000000000000ee");
        const DELEGATING: Acc = acc("0x00000000000000000000000000000000000000d7");
        let contracts: Vec<Acc> = (0..4u64).map(|i| Acc::from(0xc0 + i)).collect();
        let precompiles = [Acc::from(1u64), Acc::from(4u64)];

        fn push(code: &mut Vec<u8>, value: u64) {
            code.push(0x67); // PUSH8
            code.extend(value.to_be_bytes());
        }

        let offsets = [0, 0, 1, 31, 32, 64, 0x100, 0x1000, 0x2_0000, u64::MAX >> 16];
        let sizes = [0, 0, 1, 4, 32, 33, 64, 0x100, 0x1001, u64::MAX >> 8];
        let gases = [0, 700, 2_300, 30_000, 200_000, u64::MAX, u64::MAX, u64::MAX];

        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let (mut entered, mut reverted, mut failed) = (0, 0, 0);
        for round in 0..1500 {
            let mut codes: Vec<(Acc, Vec<u8>)> = Vec::new();
            for &contract in &contracts {
                let mut code = Vec::new();
                // What a frame is told about its call: who called, with what value and data,
                // and as which account. In storage (a halt in a static frame), or in memory,
                // where a RETURN below may take it from.
                let told = [0x33, 0x34, 0x30, 0x36, 0x32]; // CALLER CALLVALUE ADDRESS CALLDATASIZE ORIGIN
                match rng.next() % 3 {
                    0 => {
                        // Two of them: a first write to a slot is most of a small frame's gas.
                        for _ in 0..2 {
                            let slot = rng.next() % told.len() as u64;
                            code.push(told[slot as usize]);
                            push(&mut code, 0x80 + slot);
                            code.push(0x55); // SSTORE
                        }
                        if rng.next().is_multiple_of(2) {
                            code.extend([0x5F, 0x35]); // PUSH0 CALLDATALOAD
                            push(&mut code, 0x90);
                            code.push(0x55);
                        }
                    }
                    1 => {
                        for (word, op) in told.into_iter().enumerate() {
                            code.push(op);
                            push(&mut code, 0x300 + 32 * word as u64);
                            code.push(0x52); // MSTORE
                        }
                        code.extend([0x5F, 0x35]);
                        push(&mut code, 0x300 + 32 * told.len() as u64);
                        code.push(0x52);
                    }
                    _ => {}
                }
                // A slot set and cleared: a refund, which a frame that reverts loses.
                if rng.next().is_multiple_of(2) {
                    for value in [1, 0] {
                        push(&mut code, value);
                        push(&mut code, 0x70);
                        code.push(0x55);
                    }
                }
                for slot in 0..1 + rng.next() % 5 {
                    // Something in memory for the calls to pass on and the frame to return.
                    code.push(0x7F); // PUSH32
                    for _ in 0..4 {
                        code.extend(rng.next().to_be_bytes());
                    }
                    push(&mut code, rng.pick(&[0, 32, 64, 0x100]));
                    code.push(0x52); // MSTORE
                    // A call: the return range, the argument range, the value, the address, gas.
                    let op = rng.pick(&[0xF1, 0xF1, 0xF4, 0xFA, 0xFA]);
                    push(&mut code, rng.pick(&sizes[..9]));
                    push(&mut code, rng.pick(&offsets[..9]));
                    push(&mut code, rng.pick(&sizes));
                    push(&mut code, rng.pick(&offsets));
                    if op == 0xF1 {
                        push(&mut code, rng.pick(&[0, 0, 0, 1, 1, 2_000]));
                    }
                    let target = match rng.next() % 12 {
                        0 => EMPTY,
                        1 => rng.pick(&precompiles),
                        2 => Acc::ZERO,
                        3 | 4 => DELEGATING,
                        _ => rng.pick(&contracts),
                    };
                    code.push(0x73); // PUSH20
                    code.extend(target.as_ref());
                    push(&mut code, rng.pick(&gases));
                    code.push(op);
                    // Keep what came back where the result shows it: the status and the size of
                    // the return data in storage (a halt in a static frame), the data in memory.
                    match rng.next() % 4 {
                        0 => code.push(0x50), // POP
                        _ => {
                            push(&mut code, slot);
                            code.push(0x55); // SSTORE
                        }
                    }
                    if rng.next().is_multiple_of(2) {
                        code.extend([0x3D, 0x5F, 0x60, 0x80, 0x3E]); // RETURNDATACOPY of all, to 0x80
                        code.push(0x3D); // RETURNDATASIZE
                        push(&mut code, 0x40 + slot);
                        code.push(0x55);
                        // The first words of what came back.
                        for word in 0..2 {
                            push(&mut code, 0x80 + 32 * word);
                            code.push(0x51); // MLOAD
                            push(&mut code, 0x50 + 2 * slot + word);
                            code.push(0x55);
                        }
                    }
                }
                match rng.next() % 10 {
                    0 => code.push(0x00), // STOP
                    1 => code.push(0xFE), // INVALID
                    2 => {}               // the end of the code
                    n => {
                        // Often what the frame was told, where that is in memory.
                        let told = rng.next().is_multiple_of(2);
                        push(&mut code, if told { 0xC0 } else { rng.pick(&sizes) });
                        push(&mut code, if told { 0x300 } else { rng.pick(&offsets) });
                        code.push(if n < 6 { 0xFD } else { 0xF3 }); // REVERT, RETURN
                    }
                }
                codes.push((contract, code));
            }
            let delegate = rng.pick(&contracts);
            let mut designator = vec![0xEF, 0x01, 0x00];
            designator.extend(delegate.as_ref());
            codes.push((DELEGATING, designator));
            // The sender can pay the value the transaction sends.
            codes.push((SENDER, Vec::new()));

            let call = Call {
                by: SENDER,
                to: Some(contracts[0]),
                gas: rng.pick(&[60_000, 300_000, 3_000_000, 3_000_000]),
                eth: Int::from(rng.pick(&[0u64, 0, 7])),
                data: Buf(rng.next().to_be_bytes().to_vec()),
            };
            let tx = Tx {
                chain_id: 1u64.into(),
                nonce: Int::ZERO,
                gas_price: Int::ZERO,
                max_fee_per_gas: Int::ZERO,
                max_priority_fee_per_gas: Int::ZERO,
                access_list: vec![],
                authorization_list: vec![],
                blob_versioned_hashes: vec![],
                max_fee_per_blob_gas: None,
                hash: Int::ZERO,
                index: Int::ZERO,
            };
            for spec in [crate::Spec::Osaka, crate::Spec::Amsterdam] {
                let head = Head {
                    number: 1u64.into(),
                    gas_limit: Int::from(30_000_000u64),
                    spec,
                    ..Head::default()
                };
                let mut runs = Vec::new();
                for journal_only in [true, false] {
                    let mut cache = Cache::new();
                    cache.set_journal_only(journal_only);
                    assert_eq!(cache.records_trace(), !journal_only);
                    let mut executor = Executor::new(call.clone()).with_max_steps(None);
                    let result = executor
                        .run(&tx, &head, &mut cache, &Contracts(codes.clone()))
                        .await
                        .unwrap();
                    let CallResult::Done { status, ret, gas } = result else {
                        panic!("a call, not a creation");
                    };
                    runs.push((
                        status,
                        ret.0,
                        (gas.spent, gas.refund, gas.finalized, gas.state, gas.used),
                        executor.outcome(),
                        cache.snapshot(),
                    ));
                }
                let (direct, generic) = (&runs[0], &runs[1]);
                assert_eq!(direct, generic, "round {round}, {spec:?}: {codes:02x?}");
                if spec == crate::Spec::Osaka {
                    // That the rounds exercise what they are for: frames entered (seen as
                    // statuses stored), reverts, and failures.
                    let stored: usize = direct.4.iter().map(|(_, _, slots)| slots.len()).sum();
                    entered += usize::from(stored > 0);
                    reverted += usize::from(direct.3 == Some(Outcome::Revert));
                    failed += usize::from(matches!(direct.3, Some(Outcome::Halt(_))));
                }
            }
        }
        assert!(
            entered > 300 && reverted > 30 && failed > 100,
            "{entered} rounds stored, {reverted} reverted, {failed} halted"
        );
    }
    /// A call at the depth limit fails without a frame, on both paths at the same depth: a
    /// contract that counts its frames in storage and calls itself with all its gas runs in
    /// 1025 frames, the transaction's and 1024 below it.
    #[tokio::test]
    async fn the_depth_limit_matches_the_generic_path() {
        // PUSH0 SLOAD PUSH1 1 ADD PUSH0 SSTORE; five PUSH0 ADDRESS GAS CALL; STOP
        const RECURSE: [u8; 16] = [
            0x5F, 0x54, 0x60, 0x01, 0x01, 0x5F, 0x55, 0x5F, 0x5F, 0x5F, 0x5F, 0x5F, 0x30, 0x5A,
            0xF1, 0x00,
        ];
        // Enough that the 1/64 a frame keeps of its gas leaves the deepest one what it needs.
        let gas = 1u64 << 40;
        let call = Call {
            by: acc("0x00000000000000000000000000000000000000a5"),
            to: Some(CONTRACT),
            gas,
            eth: Int::ZERO,
            data: Buf::default(),
        };
        let tx = Tx {
            chain_id: 1u64.into(),
            nonce: Int::ZERO,
            gas_price: Int::ZERO,
            max_fee_per_gas: Int::ZERO,
            max_priority_fee_per_gas: Int::ZERO,
            access_list: vec![],
            authorization_list: vec![],
            blob_versioned_hashes: vec![],
            max_fee_per_blob_gas: None,
            hash: Int::ZERO,
            index: Int::ZERO,
        };
        let head = Head {
            number: 1u64.into(),
            gas_limit: Int::from(gas),
            ..Head::default()
        };
        let mut spent = Vec::new();
        for journal_only in [true, false] {
            let mut cache = Cache::new();
            cache.set_journal_only(journal_only);
            let result = Executor::new(call.clone())
                .with_max_steps(None)
                .run(&tx, &head, &mut cache, &OneContract(&RECURSE))
                .await
                .unwrap();
            assert_eq!(
                cache.storage(&CONTRACT, &Int::ZERO),
                Some(Int::from(MAX_CALL_DEPTH as u64 + 1)),
                "journal only: {journal_only}"
            );
            spent.push(result.gas().spent);
        }
        assert_eq!(spent[0], spent[1]);
    }
}
