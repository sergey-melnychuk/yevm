//! Conversions between alloy, evm2 and yevm types.

use alloy_consensus::{Transaction, transaction::Recovered};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, Log, LogData, U256};
use evm2::SpecId;
use evm2::{
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::{LazyAuthorization, TxEnvelope},
    evm::AccountInfo,
    interpreter::InstrStop,
};
use yevm_core::{
    Acc, Call, Head, Int, Spec, Tx,
    call::{AccessListItem, AuthorizationListItem},
    evm::HaltReason,
    exe::Outcome,
    state::{Account, Code},
};
use yevm_misc::buf::Buf;

pub(crate) const fn acc(address: Address) -> Acc {
    Acc::new(address.0.0)
}

pub(crate) fn address(acc: &Acc) -> Address {
    Address::from_slice(acc.as_ref())
}

pub(crate) const fn int(value: U256) -> Int {
    Int::new(value.to_be_bytes::<32>())
}

pub(crate) const fn int_b256(value: B256) -> Int {
    Int::new(value.0)
}

pub(crate) fn u256(int: &Int) -> U256 {
    U256::from_be_slice(int.as_ref())
}

pub(crate) fn b256(int: &Int) -> B256 {
    B256::from_slice(int.as_ref())
}

/// Converts account info read from reth's state into a yevm account with its code loaded.
///
/// A missing account becomes yevm's default (empty) account: yevm does not distinguish missing
/// from empty accounts, which matches EIP-161 state clearing.
pub(crate) fn account(info: Option<&AccountInfo>, code: Option<&Bytecode>) -> Account {
    let Some(info) = info else {
        return Account::default();
    };
    // Shares the bytes reth read (or cached) instead of copying them.
    let code = code
        .map(|code| Code::from(code.original_bytes()))
        .unwrap_or_default();
    Account {
        value: int(info.balance),
        nonce: Int::from(info.nonce),
        code: (code, int_b256(info.code_hash)),
    }
}

/// Converts a yevm account back into reth account info, or `None` if it is empty (EIP-161).
///
/// yevm does not record which accounts a transaction touched, so an empty account that already
/// existed is removed even if the transaction only read it, where EIP-161 removes only touched
/// ones. `original` is the account before the transaction; its bytecode is reused when the code
/// did not change.
pub(crate) fn account_info(
    account: &Account,
    original: Option<&AccountInfo>,
) -> Option<AccountInfo> {
    let (code, code_hash) = &account.code;
    if account.value.is_zero() && account.nonce.is_zero() && code.is_empty() {
        return None;
    }
    let balance = u256(&account.value);
    let nonce = account.nonce.as_u64();
    let info = if code.is_empty() {
        AccountInfo::new(balance, nonce, KECCAK256_EMPTY, None)
    } else if let Some(original) = original.filter(|original| original.code_hash == b256(code_hash))
    {
        // yevm keeps the code hash it loaded or computed, so an equal hash is unchanged code.
        AccountInfo::new(balance, nonce, original.code_hash, original.code.clone())
    } else {
        let code = Bytecode::from_stored(Bytes::from(code.clone()));
        // yevm keeps the keccak of code it deploys with it (zero when unknown, which is
        // ignored), so the bytecode need not hash it again.
        code.seed_hash(b256(code_hash));
        AccountInfo::new(balance, nonce, code.hash_slow(), Some(code))
    };
    Some(info)
}

/// Whether [`account_info`] of `account` would equal `original` (as evm2 compares account info:
/// balance, nonce and code hash), decided without building it. `false` may also mean that it
/// cannot tell cheaply (code whose hash yevm does not know).
pub(crate) fn info_unchanged(original: Option<&AccountInfo>, account: &Account) -> bool {
    let (code, code_hash) = &account.code;
    let empty = account.value.is_zero() && account.nonce.is_zero() && code.is_empty();
    let Some(original) = original else {
        return empty;
    };
    if empty || account.nonce.as_u64() != original.nonce {
        return false;
    }
    let hash_unchanged = if code.is_empty() {
        original.code_hash == KECCAK256_EMPTY
    } else {
        original.code_hash == b256(code_hash)
    };
    hash_unchanged && u256(&account.value) == original.balance
}

/// Builds the yevm block header for a block environment under `spec`.
pub(crate) fn head(block: &BlockEnv, base_fee: U256, blob_base_fee: U256, spec: SpecId) -> Head {
    let spec = super::evm::yevm_spec(spec).unwrap_or_default();
    Head {
        spec,
        slot_number: spec.is(Spec::Amsterdam).then(|| int(block.slot_num)),
        number: block.number.saturating_to::<u64>().into(),
        gas_limit: int(block.gas_limit),
        coinbase: acc(block.beneficiary),
        timestamp: int(block.timestamp),
        base_fee: int(base_fee),
        blob_base_fee: Some(int(blob_base_fee)),
        prevrandao: int(block.prevrandao),
        ..Head::default()
    }
}

/// Builds the yevm message and transaction for a recovered transaction.
///
/// With `charge_fees` unset, all fee fields are zero, so yevm neither deducts nor credits fees.
pub(crate) fn call_and_tx(
    tx: &Recovered<TxEnvelope>,
    chain_id: u64,
    charge_fees: bool,
) -> (Call, Tx) {
    let call = Call {
        by: acc(tx.signer()),
        to: tx.kind().to().copied().map(acc),
        gas: tx.gas_limit(),
        eth: int(tx.value()),
        data: Buf(tx.input().to_vec()),
    };
    let fee = |value: u128| {
        if charge_fees {
            Int::from(value)
        } else {
            Int::ZERO
        }
    };
    let (max_fee_per_gas, max_priority_fee_per_gas) = if tx.is_dynamic_fee() {
        (
            fee(tx.max_fee_per_gas()),
            fee(tx.max_priority_fee_per_gas().unwrap_or_default()),
        )
    } else {
        (Int::ZERO, Int::ZERO)
    };
    let tx = Tx {
        chain_id: chain_id.into(),
        nonce: Int::from(tx.nonce()),
        gas_price: fee(tx.max_fee_per_gas()),
        max_fee_per_gas,
        max_priority_fee_per_gas,
        access_list: tx
            .access_list()
            .map(|list| {
                list.iter()
                    .map(|item| AccessListItem {
                        address: acc(item.address),
                        storage_keys: item.storage_keys.iter().copied().map(int_b256).collect(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        // The authorities reth already recovered (evm2 reuses them too), not recovered again.
        authorization_list: match tx.inner() {
            TxEnvelope::Eip7702(tx) => tx
                .authorizations()
                .map(|auth| {
                    let signed = match auth {
                        LazyAuthorization::Signed(signed)
                        | LazyAuthorization::Recovered {
                            authorization: signed,
                            ..
                        } => signed,
                    };
                    AuthorizationListItem {
                        address: acc(signed.address),
                        chain_id: int(signed.chain_id),
                        nonce: Int::from(signed.nonce),
                        r: int(signed.r()),
                        s: int(signed.s()),
                        y_parity: Int::from(signed.y_parity()),
                        authority: match auth {
                            LazyAuthorization::Recovered { authority, .. } => {
                                Some(authority.map(acc))
                            }
                            LazyAuthorization::Signed(_) => None,
                        },
                    }
                })
                .collect(),
            _ => Vec::new(),
        },
        blob_versioned_hashes: tx
            .blob_versioned_hashes()
            .map(|hashes| hashes.iter().copied().map(int_b256).collect())
            .unwrap_or_default(),
        max_fee_per_blob_gas: tx.max_fee_per_blob_gas().map(fee),
        hash: Int::ZERO,
        index: Int::ZERO,
    };
    (call, tx)
}

/// Converts the logs yevm recorded into alloy logs.
/// Takes the logs of a transaction: the data moves into `Bytes` without a copy, and the topics
/// convert in place (`Int` and `B256` are both 32 bytes).
pub(crate) fn logs(logs: Vec<(Acc, Buf, Vec<Int>)>) -> Vec<Log> {
    logs.into_iter()
        .map(|(acc, data, topics)| Log {
            address: address(&acc),
            data: LogData::new_unchecked(
                topics.into_iter().map(|topic| b256(&topic)).collect(),
                Bytes::from(data.0),
            ),
        })
        .collect()
}

/// Returns evm2's stop reason for a transaction that ended with `outcome`.
pub(crate) const fn stop_reason(
    success: bool,
    outcome: Option<Outcome>,
    empty_output: bool,
) -> InstrStop {
    match outcome {
        Some(Outcome::Return) if success && !empty_output => InstrStop::Return,
        Some(Outcome::Return) if success => InstrStop::Stop,
        Some(Outcome::Revert) => InstrStop::Revert,
        Some(Outcome::Halt(reason)) => halt_reason(reason),
        // The executor records an outcome for every transaction it runs to the end.
        Some(Outcome::Return) | None => {
            if success {
                InstrStop::Stop
            } else {
                InstrStop::OutOfGas
            }
        }
    }
}

const fn halt_reason(reason: HaltReason) -> InstrStop {
    match reason {
        HaltReason::OutOfGas | HaltReason::GasBelowStipend => InstrStop::OutOfGas,
        HaltReason::OutOfMemory => InstrStop::MemoryLimitOOG,
        HaltReason::BadCopyRange => InstrStop::OutOfOffset,
        HaltReason::BadJump(_) => InstrStop::InvalidJump,
        HaltReason::BadOpcode(0xfe) => InstrStop::InvalidFEOpcode,
        HaltReason::BadOpcode(_) => InstrStop::OpcodeNotFound,
        HaltReason::NonStatic => InstrStop::StateChangeDuringStaticCall,
        HaltReason::StackUnderflow => InstrStop::StackUnderflow,
        HaltReason::StackOverflow => InstrStop::StackOverflow,
        HaltReason::OutOfFunds => InstrStop::OutOfFunds,
        HaltReason::CreateCollision => InstrStop::CreateCollision,
        HaltReason::CodeSizeLimit => InstrStop::CreateContractSizeLimit,
        HaltReason::InvalidCodePrefix => InstrStop::CreateContractStartingWithEF,
        HaltReason::PrecompileFailure => InstrStop::PrecompileError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `info_unchanged` never claims an account unchanged when `account_info` differs.
    #[test]
    fn info_unchanged_agrees_with_account_info() {
        let code = Bytecode::new_raw(Bytes::from_static(&[0x60, 0x00, 0x00]));
        let code_hash = code.hash_slow();
        let infos = [
            None,
            Some(AccountInfo::new(U256::from(5), 1, KECCAK256_EMPTY, None)),
            Some(AccountInfo::new(U256::ZERO, 0, KECCAK256_EMPTY, None)),
            Some(AccountInfo::new(
                U256::from(5),
                1,
                code_hash,
                Some(code.clone()),
            )),
        ];
        let accounts = [
            Account::default(),
            account(infos[1].as_ref(), None),
            account(infos[3].as_ref(), Some(&code)),
            Account {
                value: Int::from(6u32),
                ..account(infos[1].as_ref(), None)
            },
            Account {
                nonce: Int::from(2u32),
                ..account(infos[3].as_ref(), Some(&code))
            },
            // Same code with an unknown (zero) hash: cannot tell cheaply.
            Account {
                code: (Code::from(code.original_bytes()), Int::ZERO),
                ..account(infos[3].as_ref(), Some(&code))
            },
        ];
        for original in &infos {
            for account in &accounts {
                let same = account_info(account, original.as_ref()).as_ref() == original.as_ref();
                if info_unchanged(original.as_ref(), account) {
                    assert!(same, "{original:?} {account:?}");
                }
            }
        }
        assert!(info_unchanged(infos[1].as_ref(), &accounts[1]));
        assert!(info_unchanged(infos[3].as_ref(), &accounts[2]));
        assert!(info_unchanged(None, &accounts[0]));
        // An existing empty account is removed (EIP-161), so it is changed.
        assert!(!info_unchanged(infos[2].as_ref(), &accounts[0]));
    }
}
