//! yevm as the node's executor, reporting silt's read touches.
//!
//! silt records what each block read by wrapping the node's EVM configuration
//! ([`SiltEvmConfig`]): the database of the EVM the engine executes a payload with is put behind
//! a recorder before the configuration inside sees it. That needs nothing from the executor but
//! reth's own traits, so yevm goes inside the wrapper as reth's own executor does.

use std::sync::Arc;

use reth_ethereum::{
    EthPrimitives,
    chainspec::ChainSpec,
    node::{
        api::{FullNodeTypes, NodeTypes},
        builder::{BuilderContext, components::ExecutorBuilder},
    },
};
use silt_node::{evm::SiltEvmConfig, reads::ReadTouchSink};
use yevm_reth::exec::{YevmEvmConfig, YevmExecutorBuilder};

/// Builds yevm's EVM configuration inside silt's wrapper: with a sink, the engine's EVM for each
/// payload files what the block read, with its values (silt PLAN D13/D16/D17). Without one it is
/// [`YevmExecutorBuilder`].
#[derive(Debug, Default, Clone)]
pub struct SiltYevmExecutorBuilder {
    reads: Option<Arc<ReadTouchSink>>,
}

impl SiltYevmExecutorBuilder {
    pub fn new(reads: Option<Arc<ReadTouchSink>>) -> Self {
        Self { reads }
    }
}

impl<Node> ExecutorBuilder<Node> for SiltYevmExecutorBuilder
where
    Node: FullNodeTypes<Types: NodeTypes<ChainSpec = ChainSpec, Primitives = EthPrimitives>>,
{
    type EVM = SiltEvmConfig<YevmEvmConfig>;

    async fn build_evm(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::EVM> {
        let inner = YevmExecutorBuilder::default().build_evm(ctx).await?;
        Ok(SiltEvmConfig::new(inner, self.reads))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Header;
    use alloy_primitives::{Address, B256, Bytes, U256};
    use reth_ethereum::chainspec::MAINNET;
    use reth_ethereum::evm::primitives::cached::{AccountInfo, Bytecode};
    use reth_ethereum::evm::primitives::{
        ConfigureEngineEvm, ConfigureEvm, Database, Evm, EvmEnvFor,
    };
    use reth_ethereum::rpc::types::engine::{
        ExecutionData, ExecutionPayload, ExecutionPayloadSidecar, ExecutionPayloadV1,
    };
    use silt_node::reads::{ReadTouches, ReadValues};
    use silt_wire::{AccountChange, KECCAK_EMPTY};

    /// One account with one slot.
    struct TestDb;

    const HELD: Address = Address::repeat_byte(1);
    const ABSENT: Address = Address::repeat_byte(2);

    impl Database for TestDb {
        type Error = std::io::Error;

        fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
            Ok((*address == HELD).then(|| AccountInfo {
                balance: U256::from(1000),
                nonce: 7,
                code_hash: B256::repeat_byte(0xC0),
                ..Default::default()
            }))
        }

        fn get_code_by_hash(&mut self, _: &B256) -> Result<Bytecode, Self::Error> {
            Ok(Bytecode::default())
        }

        fn get_storage(&mut self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
            Ok(if (*address, *key) == (HELD, U256::from(5)) {
                U256::from(55)
            } else {
                U256::ZERO
            })
        }

        fn get_block_hash(&mut self, _: &U256) -> Result<B256, Self::Error> {
            Ok(B256::ZERO)
        }
    }

    fn expected() -> ReadValues {
        ReadValues {
            accounts: vec![
                (
                    [1; 20],
                    AccountChange {
                        balance: U256::from(1000).to_be_bytes(),
                        nonce: 7,
                        code_hash: [0xC0; 32],
                    },
                ),
                (
                    [2; 20],
                    AccountChange {
                        balance: [0; 32],
                        nonce: 0,
                        code_hash: KECCAK_EMPTY,
                    },
                ),
            ],
            slots: vec![(
                [1; 20],
                U256::from(5).to_be_bytes(),
                U256::from(55).to_be_bytes(),
            )],
        }
    }

    fn payload(number: u64, hash: B256) -> ExecutionData {
        ExecutionData::new(
            ExecutionPayload::V1(ExecutionPayloadV1 {
                parent_hash: B256::repeat_byte(0xAA),
                fee_recipient: Address::ZERO,
                state_root: B256::ZERO,
                receipts_root: B256::ZERO,
                logs_bloom: Default::default(),
                prev_randao: B256::ZERO,
                block_number: number,
                gas_limit: 30_000_000,
                gas_used: 0,
                timestamp: 0,
                extra_data: Bytes::new(),
                base_fee_per_gas: U256::from(7),
                block_hash: hash,
                transactions: vec![],
            }),
            ExecutionPayloadSidecar::none(),
        )
    }

    type Config = SiltEvmConfig<YevmEvmConfig>;

    fn env_at(config: &Config, number: u64) -> EvmEnvFor<Config> {
        config
            .evm_env(&Header {
                number,
                ..Default::default()
            })
            .unwrap()
    }

    /// What a block's execution loads from the state, through yevm's own EVM.
    fn reads(evm: &mut impl Evm) {
        let db = evm.state_db_mut();
        db.get_account(&HELD).unwrap();
        db.get_account(&ABSENT).unwrap();
        db.get_storage(&HELD, &U256::from(5)).unwrap();
    }

    /// silt's wrapper around yevm's configuration, in the engine's sequence: the payload is
    /// announced, and the yevm EVM created next on the thread files what it loaded when it
    /// goes. An EVM nobody announced a payload for files nothing.
    #[test]
    fn the_announced_blocks_yevm_evm_files_its_reads() {
        let sink = Arc::new(ReadTouchSink::new(8));
        let config = SiltEvmConfig::new(YevmEvmConfig::new(MAINNET.clone()), Some(sink.clone()));
        let hash = B256::repeat_byte(0x10);

        config.context_for_payload(&payload(10, hash)).unwrap();
        let mut evm = config.evm_with_env(TestDb, env_at(&config, 10));
        reads(&mut evm);
        drop(evm);
        assert_eq!(sink.take(10, &hash.0), Some(expected()));

        // No ticket: an RPC call, a prewarm worker, the payload builder.
        let mut evm = config.evm_with_env(TestDb, env_at(&config, 11));
        reads(&mut evm);
        drop(evm);
        assert_eq!(sink.take(11, &[0x11; 32]), None);
        assert_eq!(ReadTouchSink::claim_ticket(), None);
    }
}
