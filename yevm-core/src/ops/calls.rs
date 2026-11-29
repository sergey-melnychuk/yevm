use yevm_base::math::lift;
use yevm_base::{Acc, Int};
use yevm_misc::keccak256;

use crate::{
    Call,
    evm::{self, CallMode, Context, Evm, EvmResult, EvmYield, Fetch, HaltReason},
    misc::{create_address, create2_address, is_precompile},
    state::State,
};

/// Loads the creator and the created address, which Amsterdam's checks read. Instructions
/// call it before they expand memory: a fetch reruns the instruction, and an expansion already
/// made would then go unpaid.
fn load_create_accounts<S: State>(ctx: &Context, address: &Acc, state: &mut S) -> EvmResult<()> {
    if !state.has_acc(&ctx.this) {
        return Err(EvmYield::Fetch(Fetch::Account(ctx.this)));
    }
    if !state.has_acc(address) {
        return Err(EvmYield::Fetch(Fetch::Account(*address)));
    }
    Ok(())
}

/// Amsterdam (EIP-8037): a creation that cannot start (too deep, the creator cannot pay the
/// value, or its nonce is at the maximum) fails before it charges the new account or withholds
/// gas, pushing zero. Returns whether it failed.
fn create_fails_early<S: State>(
    evm: &mut Evm,
    ctx: &Context,
    value: Int,
    state: &mut S,
) -> EvmResult<bool> {
    // EIP-7928: the creator is read once the creation's costs are paid.
    evm.access(&ctx.this);
    let balance = state.balance(&ctx.this).unwrap_or_default();
    let nonce = state.nonce(&ctx.this).unwrap_or_default();
    if balance < value || nonce >= Int::from(u64::MAX) || ctx.depth + 1 > 1024 {
        evm.ret.clear();
        evm.push(Int::ZERO)?;
        return Ok(true);
    }
    Ok(false)
}

/// EIP-7928 (Amsterdam): what a call reads once its gas checks pass. The target's account (its
/// code address for CALLCODE and DELEGATECALL) is read once the access, value and memory costs
/// are covered, and a delegated target's code address once its access is covered too.
fn record_call_access<S: State>(
    evm: &mut Evm,
    state: &mut S,
    address: &Acc,
    value: Int,
    regions: &[(usize, usize)],
) {
    let spec = evm.spec();
    if !spec.state_gas() {
        return;
    }
    let access = if state.is_cold_acc(address) {
        spec.cold_account()
    } else {
        100
    };
    let transfer = if value.is_zero() {
        0
    } else {
        spec.call_value()
    };
    let first = access + transfer + evm.mem_expand_cost(regions);
    if evm.gas_remaining() < first {
        return;
    }
    evm.access(address);
    if let Some(delegate) = state.auth(address) {
        let cold = delegate != *address && state.is_cold_acc(&delegate);
        let extra = if cold { spec.cold_account() } else { 100 };
        if evm.gas_remaining() >= first + extra {
            evm.access(&delegate);
        }
    }
}

/// Amsterdam (EIP-8037): a creation into an address that is not alive pays for the new account
/// before the child's gas is set aside; the caller gets it back if the creation fails.
fn charge_new_account<S: State>(evm: &mut Evm, address: &Acc, state: &mut S) -> EvmResult<()> {
    evm.access(address);
    if !crate::exe::is_alive(state, address) {
        evm.state_charge(crate::gas::NEW_ACCOUNT)?;
        evm.new_account_charged = true;
    }
    Ok(())
}

/// Allocate gas for a child frame per EIP-150 (63/64 rule).
fn sub_call_gas(evm: &Evm) -> u64 {
    let remaining = evm.gas_remaining().max(0) as u64;
    remaining - remaining / 64
}

pub fn create<S: State>(evm: &mut Evm, ctx: &Context, _: &Call, state: &mut S) -> EvmResult<()> {
    if ctx.is_static {
        return Err(EvmYield::Halt(HaltReason::NonStatic));
    }
    evm.gas_charge(evm.spec().create())?;
    let [value, offset, size] = evm.peek()?;
    evm::mem_check_int(offset, size)?;
    let (offset, size) = (offset.as_usize(), size.as_usize());
    // EIP-3860: oversized initcode aborts like running out of gas.
    if size > evm.spec().max_initcode_size() {
        return Err(EvmYield::Halt(HaltReason::OutOfGas));
    }
    let initcode_cost = 2 * ((size as i64 + 31) / 32);
    evm.gas_charge(initcode_cost)?;

    let Some(nonce) = state.nonce(&ctx.this).map(|x| x.as_u64()) else {
        return Err(EvmYield::Fetch(Fetch::Nonce(ctx.this)));
    };
    let address = create_address(&ctx.this, nonce);
    if evm.spec().state_gas() {
        load_create_accounts(ctx, &address, state)?;
    }

    let data = evm.mem_get(offset, size)?;
    let data: Vec<u8> = data.to_vec();
    if evm.spec().state_gas() {
        if create_fails_early(evm, ctx, value, state)? {
            return Ok(());
        }
        charge_new_account(evm, &address, state)?;
    }
    let gas = sub_call_gas(evm);
    evm.gas_charge(gas as i64)?;

    let call = Call {
        by: ctx.this,
        to: None,
        gas,
        eth: value,
        data: data.into(),
    };

    Err(EvmYield::Call(call, CallMode::Create(address)))
}

pub fn call<S: State>(evm: &mut Evm, ctx: &Context, _: &Call, state: &mut S) -> EvmResult<()> {
    let [
        gas_arg,
        address,
        value,
        args_offset,
        args_size,
        ret_offset,
        ret_size,
    ] = evm.peek()?;
    evm::mem_check_int(args_offset, args_size)?;
    evm::mem_check_int(ret_offset, ret_size)?;
    let (args_offset, args_size) = (args_offset.as_usize(), args_size.as_usize());
    let (ret_offset, ret_size) = (ret_offset.as_usize(), ret_size.as_usize());
    let address: Acc = address.to();

    if !state.has_acc(&ctx.this) {
        return Err(EvmYield::Fetch(Fetch::Account(ctx.this)));
    }
    if !state.has_acc(&address) {
        return Err(EvmYield::Fetch(Fetch::Account(address)));
    }
    // The account's code does not change before the access is charged below.
    let delegate = state.auth(&address);
    if let Some(delegate) = delegate
        && !state.has_acc(&delegate)
    {
        return Err(EvmYield::Fetch(Fetch::Account(delegate)));
    }

    if !(ctx.is_static && !value.is_zero()) {
        record_call_access(
            evm,
            state,
            &address,
            value,
            &[(args_offset, args_size), (ret_offset, ret_size)],
        );
    }
    // EIP-2929: warm/cold address access (use pending warm to survive Fetch+reset)
    let access_cost: i64 = if state.is_cold_acc(&address) {
        evm.spec().cold_account()
    } else {
        100
    };
    evm.warm_acc(&address);
    evm.gas_charge(access_cost)?;

    if let Some(delegate) = delegate {
        let access_cost: i64 = if evm.is_cold_acc(&*state, &delegate) {
            evm.spec().cold_account()
        } else {
            100
        };
        evm.warm_acc(&delegate);
        evm.gas_charge(access_cost)?;
    };

    // Value transfer cost
    let has_value = !value.is_zero();
    if ctx.is_static && has_value {
        return Err(EvmYield::Halt(HaltReason::NonStatic));
    }
    if has_value {
        evm.gas_charge(evm.spec().call_value())?;
    }

    // New account cost (sending value to dead account per EIP-161).
    // Applies to ALL addresses including precompiles — if the precompile address
    // is empty in the state, the 25000 cost is charged just like any other address.
    if has_value {
        if !state.has_acc(&address) {
            return Err(EvmYield::Fetch(Fetch::Account(address)));
        }
        let is_empty = state
            .acc(&address)
            .map(|a| a.value.is_zero() && a.nonce.is_zero() && a.code.0.is_empty())
            .unwrap_or(true);
        if is_empty && evm.spec().state_gas() {
            // EIP-8037: state gas for the new account, given back if the call fails.
            evm.state_charge(crate::gas::NEW_ACCOUNT)?;
            evm.new_account_charged = true;
        } else if is_empty {
            evm.gas_charge(25000)?;
        }
    }

    // Memory expansion for both args and return regions (AFTER all Fetch points so it survives reset)
    evm.mem_expand_max(&[(args_offset, args_size), (ret_offset, ret_size)])?;

    // 63/64 rule: cap the gas arg at available_gas * 63/64
    let available = evm.gas_remaining().max(0) as u64;
    let max_child = available - available / 64;
    let mut gas = gas_arg.as_u64_saturating().min(max_child);
    evm.gas_charge(gas as i64)?;
    evm.access(&ctx.this);

    // Gas stipend: add 2300 to child when sending value
    if has_value {
        gas += 2300;
    }

    let data = evm.mem_get(args_offset, args_size)?;

    let call = Call {
        by: ctx.this,
        to: Some(address),
        gas,
        eth: value,
        data: data.into(),
    };

    Err(EvmYield::Call(call, CallMode::Call(ret_offset, ret_size)))
}

pub fn callcode<S: State>(evm: &mut Evm, ctx: &Context, _: &Call, state: &mut S) -> EvmResult<()> {
    let [
        gas_arg,
        address,
        value,
        args_offset,
        args_size,
        ret_offset,
        ret_size,
    ] = evm.peek()?;
    evm::mem_check_int(args_offset, args_size)?;
    evm::mem_check_int(ret_offset, ret_size)?;
    let (args_offset, args_size) = (args_offset.as_usize(), args_size.as_usize());
    let (ret_offset, ret_size) = (ret_offset.as_usize(), ret_size.as_usize());
    let address: Acc = address.to();

    let is_precompile = is_precompile(&address);
    // Address 0 has no account but can be called (empty code returns success)
    let needs_account = address != Acc::ZERO && !is_precompile;
    if needs_account && !state.has_acc(&address) {
        return Err(EvmYield::Fetch(Fetch::Account(address)));
    };
    // The account's code does not change before the access is charged below.
    let delegate = state.auth(&address);
    if let Some(delegate) = delegate
        && !state.has_acc(&delegate)
    {
        return Err(EvmYield::Fetch(Fetch::Account(delegate)));
    }

    record_call_access(
        evm,
        state,
        &address,
        value,
        &[(args_offset, args_size), (ret_offset, ret_size)],
    );
    let access_cost: i64 = if state.is_cold_acc(&address) {
        evm.spec().cold_account()
    } else {
        100
    };
    evm.warm_acc(&address);
    evm.gas_charge(access_cost)?;

    if let Some(delegate) = delegate {
        let access_cost: i64 = if evm.is_cold_acc(&*state, &delegate) {
            evm.spec().cold_account()
        } else {
            100
        };
        evm.warm_acc(&delegate);
        evm.gas_charge(access_cost)?;
    };

    evm.mem_expand_max(&[(args_offset, args_size), (ret_offset, ret_size)])?;

    let has_value = !value.is_zero();
    if has_value {
        evm.gas_charge(evm.spec().call_value())?;
    }

    let available = evm.gas_remaining().max(0) as u64;
    let max_child = available - available / 64;
    let mut gas = gas_arg.as_u64_saturating().min(max_child);
    evm.gas_charge(gas as i64)?;
    evm.access(&ctx.this);

    if has_value {
        gas += 2300;
    }

    let data = evm.mem_get(args_offset, args_size)?;

    let call = Call {
        by: ctx.this,
        to: Some(address),
        gas,
        eth: value,
        data: data.into(),
    };

    Err(EvmYield::Call(
        call,
        CallMode::CallCode(ret_offset, ret_size),
    ))
}

pub fn r#return(evm: &mut Evm, _: &Context, _: &Call, _: &mut dyn State) -> EvmResult<()> {
    let [offset, size] = evm.peek()?;
    evm::mem_check_int(offset, size)?;
    let (offset, size) = (offset.as_usize(), size.as_usize());
    let mem = evm.mem_get(offset, size)?;
    Err(EvmYield::Return(mem))
}

pub fn delegatecall<S: State>(
    evm: &mut Evm,
    _ctx: &Context,
    call: &Call,
    state: &mut S,
) -> EvmResult<()> {
    let [
        gas_arg,
        address,
        args_offset,
        args_size,
        ret_offset,
        ret_size,
    ] = evm.peek()?;
    evm::mem_check_int(args_offset, args_size)?;
    evm::mem_check_int(ret_offset, ret_size)?;
    let (args_offset, args_size) = (args_offset.as_usize(), args_size.as_usize());
    let (ret_offset, ret_size) = (ret_offset.as_usize(), ret_size.as_usize());
    let address: Acc = address.to();

    let is_precompile = is_precompile(&address);
    // Address 0 has no account but can be called (empty code returns success)
    let needs_account = address != Acc::ZERO && !is_precompile;
    if needs_account && !state.has_acc(&address) {
        return Err(EvmYield::Fetch(Fetch::Account(address)));
    };
    // The account's code does not change before the access is charged below.
    let delegate = state.auth(&address);
    if let Some(delegate) = delegate
        && !state.has_acc(&delegate)
    {
        return Err(EvmYield::Fetch(Fetch::Account(delegate)));
    }

    record_call_access(
        evm,
        state,
        &address,
        Int::ZERO,
        &[(args_offset, args_size), (ret_offset, ret_size)],
    );
    let access_cost: i64 = if state.is_cold_acc(&address) {
        evm.spec().cold_account()
    } else {
        100
    };
    evm.warm_acc(&address);
    evm.gas_charge(access_cost)?;

    if let Some(delegate) = delegate {
        let access_cost: i64 = if evm.is_cold_acc(&*state, &delegate) {
            evm.spec().cold_account()
        } else {
            100
        };
        evm.warm_acc(&delegate);
        evm.gas_charge(access_cost)?;
    };

    evm.mem_expand_max(&[(args_offset, args_size), (ret_offset, ret_size)])?;

    let available = evm.gas_remaining().max(0) as u64;
    let max_child = available - available / 64;
    let gas = gas_arg.as_u64_saturating().min(max_child);
    evm.gas_charge(gas as i64)?;

    let data = evm.mem_get(args_offset, args_size)?;

    // DELEGATECALL preserves msg.sender and msg.value from the parent frame
    let inner_call = Call {
        by: call.by,
        to: Some(address),
        gas,
        eth: call.eth,
        data: data.into(),
    };

    Err(EvmYield::Call(
        inner_call,
        CallMode::Delegate(ret_offset, ret_size),
    ))
}

pub fn create2<S: State>(evm: &mut Evm, ctx: &Context, _: &Call, state: &mut S) -> EvmResult<()> {
    if ctx.is_static {
        return Err(EvmYield::Halt(HaltReason::NonStatic));
    }
    evm.gas_charge(evm.spec().create())?;
    let [value, offset, size, salt] = evm.peek()?;
    evm::mem_check_int(offset, size)?;
    let (offset, size) = (offset.as_usize(), size.as_usize());
    // EIP-3860: oversized initcode aborts like running out of gas.
    if size > evm.spec().max_initcode_size() {
        return Err(EvmYield::Halt(HaltReason::OutOfGas));
    }
    // EIP-3860 initcode word cost (2) + CREATE2 hash word cost (6) = 8 per word
    let word_cost = 8 * ((size as i64 + 31) / 32);
    evm.gas_charge(word_cost)?;

    let data = evm.mem_peek(offset, size);
    let init_code_hash = Int::from(keccak256(&data).as_ref());
    let address = create2_address(&ctx.this, &salt, &init_code_hash);
    if evm.spec().state_gas() {
        load_create_accounts(ctx, &address, state)?;
    }
    evm.mem_expand(offset, size)?;
    if evm.spec().state_gas() {
        if create_fails_early(evm, ctx, value, state)? {
            return Ok(());
        }
        charge_new_account(evm, &address, state)?;
    }

    let gas = sub_call_gas(evm);
    evm.gas_charge(gas as i64)?;

    let call = Call {
        by: ctx.this,
        to: None,
        gas,
        eth: value,
        data: data.into(),
    };

    Err(EvmYield::Call(call, CallMode::Create2(address)))
}

pub fn staticcall<S: State>(
    evm: &mut Evm,
    ctx: &Context,
    _: &Call,
    state: &mut S,
) -> EvmResult<()> {
    let [
        gas_arg,
        address,
        args_offset,
        args_size,
        ret_offset,
        ret_size,
    ] = evm.peek()?;
    evm::mem_check_int(args_offset, args_size)?;
    evm::mem_check_int(ret_offset, ret_size)?;
    let (args_offset, args_size) = (args_offset.as_usize(), args_size.as_usize());
    let (ret_offset, ret_size) = (ret_offset.as_usize(), ret_size.as_usize());
    let address: Acc = address.to();
    let is_precompile = is_precompile(&address);

    let needs_account = address != Acc::ZERO && !is_precompile;
    if needs_account && !state.has_acc(&address) {
        return Err(EvmYield::Fetch(Fetch::Account(address)));
    };
    // The account's code does not change before the access is charged below.
    let delegate = state.auth(&address);
    if let Some(delegate) = delegate
        && !state.has_acc(&delegate)
    {
        return Err(EvmYield::Fetch(Fetch::Account(delegate)));
    }

    record_call_access(
        evm,
        state,
        &address,
        Int::ZERO,
        &[(args_offset, args_size), (ret_offset, ret_size)],
    );
    // EIP-2929: warm/cold address access (applies to precompiles too)
    let access_cost: i64 = if state.is_cold_acc(&address) {
        evm.spec().cold_account()
    } else {
        100
    };
    evm.warm_acc(&address);
    evm.gas_charge(access_cost)?;

    if let Some(delegate) = delegate {
        let access_cost: i64 = if evm.is_cold_acc(&*state, &delegate) {
            evm.spec().cold_account()
        } else {
            100
        };
        evm.warm_acc(&delegate);
        evm.gas_charge(access_cost)?;
    };

    // Fetch before mem_expand_max so expansion/charge survive reset
    if !is_precompile && !state.has_acc(&address) {
        return Err(EvmYield::Fetch(Fetch::Account(address)));
    };

    evm.mem_expand_max(&[(args_offset, args_size), (ret_offset, ret_size)])?;

    let available = evm.gas_remaining().max(0) as u64;
    let max_child = available - available / 64;
    let gas = gas_arg.as_u64_saturating().min(max_child);
    evm.gas_charge(gas as i64)?;

    let data = evm.mem_get(args_offset, args_size)?;

    let call = Call {
        by: ctx.this,
        to: Some(address),
        gas,
        eth: Int::ZERO,
        data: data.into(),
    };

    Err(EvmYield::Call(call, CallMode::Static(ret_offset, ret_size)))
}

pub fn revert(evm: &mut Evm, _: &Context, _: &Call, _: &mut dyn State) -> EvmResult<()> {
    let [offset, size] = evm.peek()?;
    evm::mem_check_int(offset, size)?;
    let (offset, size) = (offset.as_usize(), size.as_usize());
    let mem = evm.mem_get(offset, size)?;
    Err(EvmYield::Revert(mem))
}

pub fn selfdestruct<S: State>(
    evm: &mut Evm,
    ctx: &Context,
    _: &Call,
    state: &mut S,
) -> EvmResult<()> {
    // EIP-214: SELFDESTRUCT in static context is an exceptional halt
    if ctx.is_static {
        return Err(EvmYield::Halt(HaltReason::NonStatic));
    }

    let [beneficiary] = evm.peek()?;
    let beneficiary: Acc = beneficiary.to();

    // Fetch beneficiary before gas accounting so is_empty check is accurate.
    if !state.has_acc(&beneficiary) {
        return Err(EvmYield::Fetch(crate::evm::Fetch::Account(beneficiary)));
    }

    evm.gas_charge(5_000)?;

    // EIP-2929: cold address surcharge for beneficiary (no warm cost — covered by 5000 base)
    if state.is_cold_acc(&beneficiary) {
        evm.gas_charge(evm.spec().cold_account())?;
    }
    evm.warm_acc(&beneficiary);

    let balance = state.balance(&ctx.this).unwrap_or(Int::ZERO);
    if evm.spec().state_gas() {
        // EIP-8037: Ether sent to an account that is not alive pays an account write and the
        // new account's state gas. EIP-8246: nothing is burned, the balance always moves, and
        // a contract destroyed in its creating transaction keeps what it holds.
        evm.access(&beneficiary);
        if !balance.is_zero() && !crate::exe::is_alive(state, &beneficiary) {
            evm.gas_charge(crate::gas::ACCOUNT_WRITE)?;
            evm.state_charge(crate::gas::NEW_ACCOUNT)?;
        }
        evm.access(&ctx.this);
        if beneficiary != ctx.this && !balance.is_zero() {
            let add = lift(|[a, b]| a + b);
            let to_bal = state.balance(&beneficiary).unwrap_or(Int::ZERO);
            state.set_value(&beneficiary, add([to_bal, balance]));
            state.set_value(&ctx.this, Int::ZERO);
            crate::exe::transfer_log(state, &ctx.this, &beneficiary, balance);
        }
        if state.created().contains(&ctx.this) {
            state.destroy(&ctx.this);
        }
        return Err(EvmYield::Return(vec![]));
    }
    if !balance.is_zero() && beneficiary != ctx.this {
        // EIP-161: creating empty account costs 25000 when transferring value
        let is_empty = state
            .acc(&beneficiary)
            .map(|a| a.value.is_zero() && a.nonce.is_zero() && a.code.0.is_empty())
            .unwrap_or(true);
        if is_empty {
            evm.gas_charge(25000)?;
        }
        let add = lift(|[a, b]| a + b);
        let to_bal = state.balance(&beneficiary).unwrap_or(Int::ZERO);
        state.set_value(&beneficiary, add([to_bal, balance]));
        state.set_value(&ctx.this, Int::ZERO);
    }

    // EIP-6780 (Cancun): only destroy if contract was created in same transaction
    if state.created().contains(&ctx.this) {
        // Its balance is zero from now on, so a contract that names itself as the beneficiary
        // burns the Ether, and later calls in this transaction see no balance.
        if !balance.is_zero() && beneficiary == ctx.this {
            state.set_value(&ctx.this, Int::ZERO);
        }
        state.destroy(&ctx.this);
    }
    Err(EvmYield::Return(vec![]))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{call, ctx, state};
    use super::*;
    use crate::call::Head;

    #[test]
    fn selfdestruct_to_self_burns_balance_of_new_contract() {
        let this = Acc::from(0xc0u64);
        let mut cache = crate::cache::Cache::new();
        let funded = crate::state::Account {
            value: Int::from(5u32),
            nonce: Int::ONE,
            code: Default::default(),
        };
        cache.create(this, funded);
        cache.warm_acc(&this);
        let ctx = Context {
            origin: this,
            is_static: false,
            depth: 0,
            this,
        };
        let mut evm = Evm::new(Head::default(), vec![], 100_000, Int::ONE, Int::ONE, vec![]);
        evm.stack = vec![crate::evm::word(this.to())];

        assert!(matches!(
            selfdestruct(&mut evm, &ctx, &call(), &mut cache),
            Err(EvmYield::Return(_))
        ));
        assert_eq!(cache.balance(&this), Some(Int::ZERO));
        assert_eq!(cache.destroyed(), vec![this]);
    }

    #[test]
    fn oversized_initcode_halts_create_and_create2() {
        let size = Int::from(crate::Spec::Osaka.max_initcode_size() + 1);
        let mut evm = Evm::new(
            Head::default(),
            vec![],
            10_000_000,
            Int::ONE,
            Int::ONE,
            vec![],
        );
        evm.stack = [Int::ZERO, size, Int::ZERO, Int::ZERO]
            .map(crate::evm::word)
            .to_vec();
        assert!(matches!(
            create2(&mut evm, &ctx(), &call(), &mut state()),
            Err(EvmYield::Halt(HaltReason::OutOfGas))
        ));
        evm.stack = [size, Int::ZERO, Int::ZERO].map(crate::evm::word).to_vec();
        assert!(matches!(
            create(&mut evm, &ctx(), &call(), &mut state()),
            Err(EvmYield::Halt(HaltReason::OutOfGas))
        ));
    }
}
