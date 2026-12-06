//! `Chain` implementation that reads state and blocks directly from a local
//! reth MDBX datadir instead of JSON-RPC.
//!
//! Scope: state at the datadir's *state frontier* by default (see
//! [`RethDb::state_frontier`]), plus any earlier block still within the
//! node's retained account/storage history via [`RethDb::pin`] -- see the
//! `account_history`/`storage_history` prune distance in `reth.toml`. No
//! reorg handling, and nothing older than that retained window -- `pin`
//! fails naturally past it rather than guessing.
//!
//! State is never read via `ProviderFactory::latest()`: since reth 2.10 a
//! live node persists blocks with *state masking* (the newest
//! `--engine.num-state-masking-blocks`, 30 by default, of the persisted
//! blocks get their hashed-state/trie writes deferred, and keys they touch
//! are left stale on disk). With `storage_v2` (hashed state only, no plain
//! state tables) `latest()` therefore returns a mix of block heights for
//! hot keys. The node itself only ever reads that range through its
//! in-memory chain; from disk alone, state is exact only up to
//! `FinishCheckpoint::partial_state_trie`, reached through reth's overlay
//! (`BlockchainProvider::history_by_block_number`, which reverts changesets
//! back from the persisted tip).
//!
//! One more thing a second process has to mind: reth keeps the account and storage history
//! indexes in RocksDB, which it opens as a *secondary* instance here, and such an instance can
//! go on answering from an older copy of an index entry after the node flushes that table
//! (see [`RethDb::pin`]). With state masking a missed index entry is not an error but an older
//! value, so `pin` reopens the datadir whenever the node's store has started a new log file.
//!
//! API verified against reth's own `examples/db-access` and
//! `examples/full-contract-state` at tag `v2.5.1`
//! (<https://github.com/paradigmxyz/reth/tree/v2.5.1/examples>); bumped to
//! reth main rev `46731e9`, past `v2.10.1` (evm2-based; needs reth's
//! `[patch]` entries mirrored in the workspace `Cargo.toml`).
//!
//! Deliberately **not** using `tokio::task::spawn_blocking` around these
//! MDBX reads: they're memory-mapped point lookups against a page cache
//! reth's own live node keeps warm, microsecond-scale -- likely cheaper
//! than the thread-hop + wakeup `spawn_blocking` itself costs. The calling
//! pattern (`yevm-core`'s interpreter `.await`s each fetch before it can
//! execute the next opcode) is inherently sequential, so there's no
//! concurrent async work on the same thread to protect from blocking. The
//! one real risk is a cold-page fault stalling the calling task's worker
//! thread -- rare in steady state, and nothing else runnable is waiting
//! on that thread at that moment anyway.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, B256, U256};
use eyre::Context;
use reth_db::DatabaseEnv;
use reth_ethereum::{
    TransactionSigned,
    chainspec::ChainSpecBuilder,
    node::EthereumNode,
    provider::{
        AccountReader, BlockNumReader, BlockReader, ChainSpecProvider, HeaderProvider,
        ReceiptProvider, StageCheckpointReader, StateProvider, StateProviderBox,
        StateProviderFactory, TransactionVariant,
        providers::{BlockchainProvider, DatabaseProviderRO, ProviderFactory, ReadOnlyConfig},
    },
    tasks::{RayonConfig, Runtime, RuntimeBuilder, RuntimeConfig, TokioConfig},
};
use reth_node_types::NodeTypesWithDBAdapter;
use reth_stages_types::StageId;

use yevm_base::{Acc, Int};
use yevm_core::{
    call::{AccessListItem, AuthorizationListItem, Block, Head, Tx, TxCall, TxFull},
    chain::Chain,
    state::{Account, Code},
};
use yevm_misc::buf::Buf;

pub mod exec;
pub mod held;
pub mod pending;

pub type Factory = ProviderFactory<NodeTypesWithDBAdapter<EthereumNode, DatabaseEnv>>;
pub type Provider =
    DatabaseProviderRO<DatabaseEnv, NodeTypesWithDBAdapter<EthereumNode, DatabaseEnv>>;

/// The folder a read-only open leaves in the datadir, removed when this is dropped.
///
/// reth opens the node's RocksDB store as a secondary instance, which needs a folder of its own
/// for a log file: `rocksdb-secondary-tmp-<pid>`, next to the store. reth removes the folder
/// when the last handle to the store is dropped, but a watched read-only factory (the default
/// `ReadOnlyConfig`) gives a clone of itself to its `ro-sync` thread, which runs until the
/// process exits, so that never happens: every process that opened a datadir left a folder
/// behind. Removing it under that thread is harmless: the instance holds nothing there but the
/// open log file. ([`RethDb`] opens unwatched; `dump` still opens watched.)
///
/// Create it before the open and drop it after the factory.
pub struct SecondaryDir(PathBuf);

impl SecondaryDir {
    /// The folder reth creates for a read-only open with `config`.
    pub fn of(config: &ReadOnlyConfig) -> Self {
        let store = &config.rocksdb_dir;
        let name = format!("rocksdb-secondary-tmp-{}", std::process::id());
        Self(store.parent().unwrap_or(store).join(name))
    }
}

impl Drop for SecondaryDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `open_read_only()` requires a `reth_tasks::Runtime`, and `Runtime::test()`
/// -- reth's own "lightweight" constructor -- still unconditionally builds
/// *eight* separate rayon thread pools (`cpu`, `rpc`, `storage`, two proof
/// worker pools, prewarming, BAL streaming, state-trie-overlay), 2 threads
/// each, sized for full-node workloads (parallel trie computation, block
/// prewarming, proof generation) that a read-only point-lookup `Chain`
/// never touches. `RuntimeBuilder::build()` has no way to skip a pool
/// entirely -- every field in `RayonConfig` picks its thread count, not
/// whether it exists -- so the best available fix is sizing every pool
/// down to 1 thread instead of `test()`'s 2. Confirmed via `strace -c` on
/// `RethDb::latest()`: >90% of traced time was `futex` (thread-pool
/// readiness barriers) and `clone3` (thread creation), not any disk I/O
/// against the datadir itself.
fn minimal_runtime() -> eyre::Result<Runtime> {
    let tokio = match tokio::runtime::Handle::try_current() {
        Ok(handle) => TokioConfig::existing_handle(handle),
        Err(_) => TokioConfig::default(),
    };
    let config = RuntimeConfig::default()
        .with_tokio(tokio)
        .with_rayon(RayonConfig {
            cpu_threads: Some(1),
            reserved_cpu_cores: 0,
            rpc_threads: Some(1),
            storage_threads: Some(1),
            max_blocking_tasks: 16,
            proof_storage_worker_threads: Some(1),
            proof_account_worker_threads: Some(1),
            prewarming_threads: Some(1),
            bal_streaming_threads: Some(1),
            state_trie_overlay_worker_threads: Some(1),
        });
    Ok(RuntimeBuilder::new(config).build()?)
}

/// See [`RethDb::state_frontier`].
fn state_frontier(provider: &Provider) -> eyre::Result<u64> {
    let finish = provider
        .get_stage_checkpoint(StageId::Finish)?
        .ok_or_else(|| eyre::eyre!("reth: datadir has no Finish stage checkpoint"))?;
    Ok(finish
        .finish_stage_checkpoint()
        .and_then(|finish| finish.partial_state_trie())
        .unwrap_or(finish.block_number))
}

/// Post-state of `block`, through reth's overlay rather than
/// `ProviderFactory::latest()` (see module docs). `BlockchainProvider` is
/// built fresh per call so its view of the tip matches the caller's just-
/// refreshed `frontier`; it's a handful of point reads, not a real cost.
fn state_at(factory: &Factory, block: u64, frontier: u64) -> eyre::Result<StateProviderBox> {
    eyre::ensure!(
        block <= frontier,
        "reth: state after block {block} is not exactly readable from disk yet \
         (state frontier is {frontier}; the node defers state writes for its newest \
         persisted blocks, see `--engine.num-state-masking-blocks`)"
    );
    let state = BlockchainProvider::new(factory.clone())
        .context("reth: BlockchainProvider::new")?
        .history_by_block_number(block)
        .with_context(|| format!("reth: history_by_block_number({block})"))?;
    // The overlay is built lazily on first read -- force it now so an
    // unreachable block (e.g. changesets already pruned) fails here, in
    // `pin`, rather than mid-replay inside some `Chain` call.
    state
        .basic_account(&Address::ZERO)
        .with_context(|| format!("reth: building state overlay at block {block}"))?;
    // The view also takes its iterator over each RocksDB history table on the first lookup
    // there and keeps it: one storage read, so both are taken now, while `pin` is checking.
    state
        .storage(Address::ZERO, B256::ZERO)
        .with_context(|| format!("reth: building state overlay at block {block}"))?;
    Ok(state)
}

/// The number of the newest log file in the node's RocksDB store, `None` if it has none (or
/// there is no such store: a datadir from before `storage_v2`).
///
/// The store starts a log file whenever it switches a table to a new write buffer to flush
/// the full one, so a new number means a flush since the last look.
fn newest_log(rocksdb_dir: &Path) -> eyre::Result<Option<u64>> {
    let entries = match std::fs::read_dir(rocksdb_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("reth: listing the RocksDB store"),
    };
    let mut newest = None;
    for entry in entries {
        let name = entry
            .context("reth: listing the RocksDB store")?
            .file_name();
        let number = name
            .to_str()
            .and_then(|name| name.strip_suffix(".log"))
            .and_then(|number| number.parse::<u64>().ok());
        newest = newest.max(number);
    }
    Ok(newest)
}

/// One read-only open of a datadir.
struct Open {
    factory: Factory,
    /// Opened once and reused for `best_block_number`/`head`/`block`.
    /// `factory.provider()` opens a fresh MDBX read transaction *and* calls
    /// reth's internal `sync_providers_if_needed()` (re-syncing against the
    /// live node's static-file/checkpoint state) on every call -- real,
    /// measurable cost if paid once per call instead of once per process.
    /// Re-opened by [`RethDb::refresh_provider`] (and so by `pin`).
    provider: Provider,
    /// [`newest_log`] from just before the open: a log file the node starts while the open
    /// runs then shows as newer than this.
    log: Option<u64>,
}

impl Open {
    fn new(datadir: &Path, runtime: &Runtime) -> eyre::Result<Self> {
        let spec = ChainSpecBuilder::mainnet().build();
        // Not the default, watched `ReadOnlyConfig`: that one hands a clone of the factory to
        // a thread that lives as long as the process, so the store behind it could never be
        // closed and opened again. Every `factory.provider()` call syncs with the node's
        // writes as it is, which is all the watching added.
        let config = ReadOnlyConfig::from_datadir(datadir).no_watch();
        let log = newest_log(&config.rocksdb_dir)?;
        let factory = EthereumNode::provider_factory_builder().open_read_only(
            spec.into(),
            config,
            runtime.clone(),
        )?;
        let provider = factory.provider().context("reth: provider")?;
        Ok(Self {
            factory,
            provider,
            log,
        })
    }
}

/// What a transaction did on chain, from the datadir's receipts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxReceipt {
    pub success: bool,
    pub gas_used: u64,
    pub logs: usize,
}

pub struct RethDb {
    datadir: PathBuf,
    /// Pinned state view (see [`RethDb::pin`]) -- does *not* auto-advance
    /// as the node keeps writing. `None` after [`RethDb::unpin`].
    state: Mutex<Option<StateProviderBox>>,
    /// The open datadir, replaced by a fresh open when `pin` finds a new log file in the
    /// node's RocksDB store. `None` only after a reopen that failed; the next `pin` tries again.
    open: Mutex<Option<Open>>,
    /// The one runtime every open shares.
    runtime: Runtime,
    reopens: AtomicU64,
    /// Last, so it is dropped after the handles above. reth removes the folder itself when an
    /// unwatched open is closed; this covers a clone of the factory that is never dropped.
    _secondary: SecondaryDir,
}

impl RethDb {
    /// Opens `datadir` read-only alongside the running node and pins state
    /// at the current [state frontier](Self::state_frontier) -- the newest
    /// block whose post-state is exactly readable from disk, *not* the
    /// persisted tip. Synchronous like `refresh()` -- see module docs on why
    /// these don't go through `spawn_blocking`.
    pub fn latest(datadir: impl Into<PathBuf>) -> eyre::Result<Self> {
        let datadir = datadir.into();
        let secondary = SecondaryDir::of(&ReadOnlyConfig::from_datadir(&datadir));
        let db = Self {
            datadir,
            state: Mutex::new(None),
            open: Mutex::new(None),
            runtime: minimal_runtime()?,
            reopens: AtomicU64::new(0),
            _secondary: secondary,
        };
        db.pin_at(None)?;
        Ok(db)
    }

    fn with_open<T>(&self, f: impl FnOnce(&Open) -> eyre::Result<T>) -> eyre::Result<T> {
        let open = self.open.lock().unwrap();
        let open = open
            .as_ref()
            .ok_or_else(|| eyre::eyre!("reth: datadir is not open (reopening it failed)"))?;
        f(open)
    }

    /// Re-opens the reused provider handle. A `DatabaseProviderRO` is a
    /// single MDBX read transaction -- an MVCC snapshot frozen at the
    /// moment it was opened, "monitored" `ReadOnlyConfig` or not (that
    /// mode keeps the *factory* ready to hand out correct fresh
    /// transactions on request; it does not make an already-open one see
    /// later writes). Call this before `best_block_number()` whenever you
    /// need it to reflect blocks persisted since the last call -- e.g.
    /// once per poll tick when watching for the tip to move.
    pub fn refresh_provider(&self) -> eyre::Result<()> {
        let mut open = self.open.lock().unwrap();
        let open = open
            .as_mut()
            .ok_or_else(|| eyre::eyre!("reth: datadir is not open (reopening it failed)"))?;
        open.provider = open.factory.provider().context("reth: provider")?;
        Ok(())
    }

    /// Pins state to right before block `target` executes -- i.e. the
    /// state resulting from block `target - 1` -- via reth's overlay
    /// (changeset reverts back from the persisted tip). Works for any
    /// `target - 1` from the [state frontier](Self::state_frontier) back to
    /// the oldest block still within the node's retained account/storage
    /// history (`account_history`/`storage_history` prune distance in
    /// `reth.toml` -- 10064 blocks / ~1.4 days by default on a `--minimal`
    /// node). Errors outside that window -- in particular for
    /// `target > state_frontier() + 1`, even when that block is already
    /// persisted (see module docs on state masking).
    ///
    /// Refreshes the provider first, so the frontier it checks against is
    /// never stale from an earlier call.
    ///
    /// Reopens the datadir first if the node's RocksDB store has started a new log file since
    /// it was opened ([`Self::reopens`] counts them). That takes as long as the first open: the
    /// new instance reads every log file the store keeps, seconds on a node that has been up
    /// for a day. It is what keeps the view right. reth's read-only RocksDB instance follows
    /// the node by reading its manifest and then its logs. When the node has flushed a history
    /// table, the instance learns from the manifest that the table's older log entries are in
    /// a file now and skips them, but it keeps the write buffer it had filled from those logs
    /// before, so the last entries written before the flush exist for it only in the file,
    /// under a write buffer that still holds their older versions. A point read answers from
    /// the buffer at once. An iterator, which is what reth's history lookup uses, does once the
    /// node has merged the file into the bottom level: that resets sequence numbers to zero,
    /// and the buffer's older versions then rank as the newer ones. A history lookup that
    /// finds no later write for a key falls back to the state tables, which state masking
    /// leaves at an older value for exactly the keys the newest blocks touch (see module docs),
    /// so the read returns that older value and no error. An instance that has not followed
    /// the node across a flush has nothing older to answer from, and every flush starts a log
    /// file, so a view built by an open that has seen no new log file is exact.
    /// `tests::a_read_only_store_misses_history_after_a_flush_until_reopened` shows both halves
    /// in reth's own store.
    pub fn pin(&self, target: u64) -> eyre::Result<()> {
        eyre::ensure!(target > 0, "reth: there is no state before genesis");
        self.pin_at(Some(target - 1))
    }

    /// Pins the post-state of `block`, or of the state frontier.
    fn pin_at(&self, block: Option<u64>) -> eyre::Result<()> {
        let rocksdb_dir = ReadOnlyConfig::from_datadir(&self.datadir).rocksdb_dir;
        let mut open = self.open.lock().unwrap();
        // A log file started while a view is being built sends it round again; one flush takes
        // the node well under a second, and they come the better part of an hour apart.
        for _ in 0..4 {
            match open.as_mut() {
                Some(current) if current.log == newest_log(&rocksdb_dir)? => {
                    current.provider = current.factory.provider().context("reth: provider")?;
                }
                _ => {
                    // Closed before the new one opens: two instances would share one folder
                    // for their own logs, and hold the store's write buffers twice. The old
                    // view goes with it: it keeps the store open too.
                    self.unpin();
                    if open.take().is_some() {
                        self.reopens.fetch_add(1, Ordering::Relaxed);
                    }
                    *open = Some(Open::new(&self.datadir, &self.runtime)?);
                }
            }
            let current = open.as_ref().expect("opened above");
            let frontier = state_frontier(&current.provider)?;
            let state = state_at(&current.factory, block.unwrap_or(frontier), frontier)?;
            if current.log == newest_log(&rocksdb_dir)? {
                *self.state.lock().unwrap() = Some(state);
                return Ok(());
            }
        }
        eyre::bail!("reth: the node's RocksDB store kept starting log files while pinning state")
    }

    /// How many times [`Self::pin`] has reopened the datadir.
    pub fn reopens(&self) -> u64 {
        self.reopens.load(Ordering::Relaxed)
    }

    /// Drops the pinned state view and with it its MDBX read transaction,
    /// until the next [`Self::pin`]. A long-lived reader holds pages the
    /// node can't reuse during its commits (and trips MDBX's long-read
    /// warning), so a tool that pins, works, then waits should unpin
    /// while it waits. State reads fail until the next `pin`.
    pub fn unpin(&self) {
        *self.state.lock().unwrap() = None;
    }

    fn with_state<T>(
        &self,
        f: impl FnOnce(&dyn StateProvider) -> eyre::Result<T>,
    ) -> eyre::Result<T> {
        let state = self.state.lock().unwrap();
        let state = state
            .as_deref()
            .ok_or_else(|| eyre::eyre!("reth: no state pinned (unpinned; call `pin` first)"))?;
        f(state)
    }

    /// The newest block whose *post*-state can be read exactly from this
    /// datadir (as of the last `latest()`/`refresh_provider()` call), and so
    /// the newest block `target - 1` that [`Self::pin`] accepts -- i.e. the
    /// next block that can be replayed is `state_frontier() + 1`.
    ///
    /// This is `FinishCheckpoint::partial_state_trie` when the node is
    /// state-masking (reth >= 2.10 default: up to 30 blocks behind
    /// [`Self::best_block_number`]), and equal to it otherwise (e.g. a node
    /// run with `--engine.num-state-masking-blocks 0`).
    pub fn state_frontier(&self) -> eyre::Result<u64> {
        self.with_open(|open| state_frontier(&open.provider))
    }

    /// The highest block number actually *persisted* to this datadir as of
    /// the last `latest()`/`refresh_provider()` call. Block data (headers,
    /// bodies, receipts) is readable up to here, but state only up to
    /// [`Self::state_frontier`]. Can lag the number
    /// an RPC's `eth_blockNumber`/`"latest"` reports by a few blocks even
    /// when fresh (a live-following node holds recent blocks in an
    /// in-memory canonical chain before flushing them to MDBX/static
    /// files, and RPC serves from that in-memory view), and can lag
    /// further still if `self.provider` itself is stale -- call
    /// `refresh_provider()` first if this needs to reflect blocks
    /// persisted since construction/the last refresh.
    pub fn best_block_number(&self) -> eyre::Result<u64> {
        self.with_open(|open| Ok(open.provider.best_block_number()?))
    }

    /// What each transaction of block `number` did on chain, in block order, as of the last
    /// `latest()`/`refresh_provider()` call. `None` if the datadir has no such block; shorter
    /// than the block (usually empty) if its receipts are pruned.
    pub fn receipts(&self, number: u64) -> eyre::Result<Option<Vec<TxReceipt>>> {
        let receipts = self.with_open(|open| {
            open.provider
                .receipts_by_block(number.into())
                .context("reth: receipts_by_block")
        })?;
        Ok(receipts.map(|receipts| {
            let mut before = 0;
            receipts
                .iter()
                .map(|receipt| {
                    let gas_used = receipt.cumulative_gas_used - before;
                    before = receipt.cumulative_gas_used;
                    TxReceipt {
                        success: receipt.success,
                        gas_used,
                        logs: receipt.logs.len(),
                    }
                })
                .collect()
        }))
    }

    fn addr(acc: &Acc) -> Address {
        Address::from_slice(acc.as_ref())
    }

    fn acc(addr: Address) -> Acc {
        Acc::from(addr.as_slice())
    }

    fn key(int: &Int) -> B256 {
        B256::from_slice(int.as_ref())
    }

    fn int(u: U256) -> Int {
        Int::from(u.to_be_bytes::<32>().as_slice())
    }

    fn hash(b: B256) -> Int {
        Int::from(b.as_slice())
    }

    /// `BlockHeader` is implemented uniformly for `alloy_consensus::Header`
    /// regardless of wrapper (`SealedHeader`, plain `Header`, ...), so this
    /// works for both `head()` (header-only) and `block()` (via the header
    /// of a `RecoveredBlock`).
    fn head_of(header: &impl alloy_consensus::BlockHeader, hash: B256) -> Head {
        Head {
            number: header.number().into(),
            hash: Self::hash(hash),
            gas_limit: Int::from(header.gas_limit()),
            coinbase: Self::acc(header.beneficiary()),
            timestamp: Int::from(header.timestamp()),
            base_fee: Int::from(header.base_fee_per_gas().unwrap_or_default()),
            excess_blob_gas: header.excess_blob_gas().map(Int::from),
            blobhash: None,
            blob_base_fee: None,
            prevrandao: Self::hash(header.mix_hash().unwrap_or_default()),
            parent_hash: Self::hash(header.parent_hash()),
            parent_beacon_block_root: header.parent_beacon_block_root().map(Self::hash),
            ..Head::default()
        }
    }

    /// Maps one signed transaction + its recovered sender into yevm's
    /// `TxFull`. `alloy_consensus::Transaction` is implemented uniformly
    /// across tx types (legacy/2930/1559/4844/7702), so no per-variant
    /// matching is needed -- except for the legacy/2930 vs. dynamic-fee
    /// split below, which yevm itself keys off `max_fee_per_gas == 0`
    /// (see `exe::intrinsic`), so it must be preserved exactly: a real
    /// legacy tx's `Transaction::max_fee_per_gas()` returns its
    /// `gas_price` (nonzero), not zero, so that trait method alone can't
    /// be used to fill yevm's field directly.
    fn tx_full(tx: &TransactionSigned, sender: Address, index: u64) -> TxFull {
        let (gas_price, max_fee_per_gas, max_priority_fee_per_gas) = match tx.gas_price() {
            // Legacy / EIP-2930: no dynamic fee fields.
            Some(price) => (Int::from(price), Int::ZERO, Int::ZERO),
            // EIP-1559/4844/7702: `gas_price` is unused by yevm once
            // `max_fee_per_gas` is nonzero (see `exe::intrinsic`).
            None => (
                Int::ZERO,
                Int::from(tx.max_fee_per_gas()),
                Int::from(tx.max_priority_fee_per_gas().unwrap_or_default()),
            ),
        };

        let access_list = tx
            .access_list()
            .map(|list| {
                list.iter()
                    .map(|item| AccessListItem {
                        address: Self::acc(item.address),
                        storage_keys: item.storage_keys.iter().map(|k| Self::hash(*k)).collect(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let authorization_list = tx
            .authorization_list()
            .map(|list| {
                list.iter()
                    .map(|auth| {
                        // Stored, already-included authorizations are valid by
                        // construction -- the signature was checked at block
                        // execution time.
                        let sig = auth.signature().expect("valid stored authorization");
                        AuthorizationListItem {
                            address: Self::acc(auth.address),
                            chain_id: Self::int(auth.chain_id),
                            nonce: Int::from(auth.nonce),
                            r: Self::int(sig.r()),
                            s: Self::int(sig.s()),
                            y_parity: Int::from(sig.v() as u64),
                            authority: None,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let blob_versioned_hashes = tx
            .blob_versioned_hashes()
            .map(|hashes| hashes.iter().map(|h| Self::hash(*h)).collect())
            .unwrap_or_default();

        TxFull {
            call: TxCall {
                to: tx.to().map(Self::acc),
                from: Self::acc(sender),
                input: Buf(tx.input().to_vec()),
                value: Self::int(tx.value()),
                gas: Int::from(tx.gas_limit()),
            },
            tx: Tx {
                chain_id: tx.chain_id().unwrap_or_default().into(),
                nonce: Int::from(tx.nonce()),
                gas_price,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                access_list,
                authorization_list,
                blob_versioned_hashes,
                max_fee_per_blob_gas: tx.max_fee_per_blob_gas().map(Int::from),
                hash: Self::hash(*tx.tx_hash()),
                index: Int::from(index),
            },
        }
    }

    fn withdrawal(w: &alloy_eips::eip4895::Withdrawal) -> yevm_core::call::Withdrawal {
        yevm_core::call::Withdrawal {
            index: Int::from(w.index),
            validator_index: Int::from(w.validator_index),
            address: Self::acc(w.address),
            amount: Int::from(w.amount),
        }
    }

    /// The factory of the current open. A clone: [`Self::pin`] may replace the open, and the
    /// clone then keeps reading the one it came from.
    pub fn factory(&self) -> eyre::Result<Factory> {
        self.with_open(|open| Ok(open.factory.clone()))
    }
}

/// yevm's view of a header (`hash` is the header's own hash).
pub fn yevm_head(header: &impl alloy_consensus::BlockHeader, hash: B256) -> Head {
    RethDb::head_of(header, hash)
}

/// yevm's view of one signed transaction from `sender`, at `index` in its
/// block (e.g. a pool transaction, at 0).
pub fn yevm_tx(tx: &TransactionSigned, sender: Address, index: u64) -> TxFull {
    RethDb::tx_full(tx, sender, index)
}

/// yevm's view of a recovered reth block: header, transactions with their
/// senders, withdrawals.
pub fn yevm_block(
    recovered: &reth_primitives_traits::RecoveredBlock<reth_ethereum_primitives::Block>,
) -> Block {
    let head = RethDb::head_of(recovered.header(), recovered.hash());
    let txs = recovered
        .transactions_with_sender()
        .enumerate()
        .map(|(index, (sender, tx))| RethDb::tx_full(tx, *sender, index as u64))
        .collect();
    let withdrawals = recovered
        .body()
        .withdrawals
        .iter()
        .flat_map(|list| list.iter())
        .map(RethDb::withdrawal)
        .collect();
    Block {
        head,
        txs,
        withdrawals,
    }
}

/// Storage slot `key` of `acc` in `state` (shared by [`RethDb`] and
/// [`StateChain`], so both read state the same way).
fn read_storage(state: &dyn StateProvider, acc: &Acc, key: &Int) -> eyre::Result<Int> {
    let val = state
        .storage(RethDb::addr(acc), RethDb::key(key))
        .context("reth: storage")?;
    Ok(RethDb::int(val.unwrap_or_default()))
}

/// The whole account `acc` in `state`, code included.
fn read_account(state: &dyn StateProvider, acc: &Acc) -> eyre::Result<Account> {
    let addr = RethDb::addr(acc);
    // One point lookup gets nonce + balance + the code hash together.
    // `StateProvider::account_code()`'s default impl would look this
    // account up *again* internally before fetching the bytecode, and
    // re-hash the full bytecode with keccak256 even though the trie
    // already handed us the correct hash -- go straight to
    // `bytecode_by_hash` with the hash we already have instead.
    let account = state.basic_account(&addr).context("reth: basic_account")?;
    let code_hash = account.as_ref().and_then(|a| a.bytecode_hash);
    let (code, hash) = match code_hash.filter(|h| *h != alloy_consensus::constants::KECCAK_EMPTY) {
        Some(code_hash) => {
            let code = state
                .bytecode_by_hash(&code_hash)
                .context("reth: bytecode_by_hash")?;
            let code = code
                .map(|c| Code::from(c.original_bytes()))
                .unwrap_or_default();
            (code, RethDb::hash(code_hash))
        }
        None => (Code::default(), Int::ZERO),
    };
    Ok(Account {
        value: account
            .as_ref()
            .map(|a| RethDb::int(a.balance))
            .unwrap_or_default(),
        nonce: account
            .as_ref()
            .map(|a| Int::from(a.nonce))
            .unwrap_or_default(),
        code: (code, hash),
    })
}

fn read_nonce(state: &dyn StateProvider, acc: &Acc) -> eyre::Result<u64> {
    let account = state
        .basic_account(&RethDb::addr(acc))
        .context("reth: basic_account")?;
    Ok(account.map(|a| a.nonce).unwrap_or_default())
}

fn read_balance(state: &dyn StateProvider, acc: &Acc) -> eyre::Result<Int> {
    let account = state
        .basic_account(&RethDb::addr(acc))
        .context("reth: basic_account")?;
    Ok(account.map(|a| RethDb::int(a.balance)).unwrap_or_default())
}

#[async_trait::async_trait]
impl Chain for RethDb {
    async fn get(&self, acc: &Acc, key: &Int) -> eyre::Result<Int> {
        self.with_state(|state| read_storage(state, acc, key))
    }

    async fn acc(&self, acc: &Acc) -> eyre::Result<Account> {
        self.with_state(|state| read_account(state, acc))
    }

    async fn code(&self, acc: &Acc) -> eyre::Result<(Buf, Int)> {
        let (code, hash) = self.acc(acc).await?.code;
        Ok((code.into(), hash))
    }

    async fn nonce(&self, acc: &Acc) -> eyre::Result<u64> {
        self.with_state(|state| read_nonce(state, acc))
    }

    async fn balance(&self, acc: &Acc) -> eyre::Result<Int> {
        self.with_state(|state| read_balance(state, acc))
    }

    async fn head(&self, number: u64) -> eyre::Result<Head> {
        self.with_open(|open| {
            let sealed = open
                .provider
                .sealed_header(number)
                .context("reth: sealed_header")?
                .ok_or_else(|| eyre::eyre!("reth: header {number} not found"))?;
            Ok(Self::head_of(sealed.header(), sealed.hash()))
        })
    }

    async fn block(&self, number: u64) -> eyre::Result<Block> {
        self.with_open(|open| {
            let recovered = open
                .provider
                .sealed_block_with_senders(number.into(), TransactionVariant::WithHash)
                .context("reth: sealed_block_with_senders")?
                .ok_or_else(|| eyre::eyre!("reth: block {number} not found"))?;
            Ok(yevm_block(&recovered))
        })
    }

    async fn chain_id(&self) -> eyre::Result<u64> {
        self.with_open(|open| Ok(open.factory.chain_spec().chain().id()))
    }
}

/// A `Chain` over one state view from a live provider: inside the node,
/// `state_by_block_hash(parent)` from its `BlockchainProvider`, which
/// layers the in-memory blocks over the database (silt PLAN M6, T6.4).
/// State reads are the same code as [`RethDb`]'s; headers (`BLOCKHASH`)
/// come from the same provider. `block` is not supported: simulations
/// don't ask for whole blocks.
pub struct StateChain<P> {
    state: Mutex<StateProviderBox>,
    headers: P,
    chain_id: u64,
}

impl<P> StateChain<P> {
    pub fn new(state: StateProviderBox, headers: P, chain_id: u64) -> Self {
        Self {
            state: Mutex::new(state),
            headers,
            chain_id,
        }
    }
}

#[async_trait::async_trait]
impl<P> Chain for StateChain<P>
where
    P: HeaderProvider + Send + Sync,
{
    async fn get(&self, acc: &Acc, key: &Int) -> eyre::Result<Int> {
        read_storage(&**self.state.lock().unwrap(), acc, key)
    }

    async fn acc(&self, acc: &Acc) -> eyre::Result<Account> {
        read_account(&**self.state.lock().unwrap(), acc)
    }

    async fn code(&self, acc: &Acc) -> eyre::Result<(Buf, Int)> {
        let (code, hash) = self.acc(acc).await?.code;
        Ok((code.into(), hash))
    }

    async fn nonce(&self, acc: &Acc) -> eyre::Result<u64> {
        read_nonce(&**self.state.lock().unwrap(), acc)
    }

    async fn balance(&self, acc: &Acc) -> eyre::Result<Int> {
        read_balance(&**self.state.lock().unwrap(), acc)
    }

    async fn head(&self, number: u64) -> eyre::Result<Head> {
        let sealed = self
            .headers
            .sealed_header(number)
            .context("reth: sealed_header")?
            .ok_or_else(|| eyre::eyre!("reth: header {number} not found"))?;
        Ok(RethDb::head_of(sealed.header(), sealed.hash()))
    }

    async fn block(&self, number: u64) -> eyre::Result<Block> {
        eyre::bail!("StateChain: block {number}: whole blocks are not supported")
    }

    async fn chain_id(&self) -> eyre::Result<u64> {
        Ok(self.chain_id)
    }
}

/// A local database has nothing to fetch ahead (silt PLAN M6): reads are
/// cheap page lookups, taken on demand.
impl silt_cache::sim::Prefetch for RethDb {}

impl<P: Send + Sync> silt_cache::sim::Prefetch for StateChain<P> {}

#[cfg(test)]
mod tests {
    use reth_ethereum::provider::providers::RocksDBProvider;

    use super::*;

    /// The folder is where reth puts it, and the instance works on without it.
    #[test]
    fn the_folder_of_a_read_only_open_is_removed() {
        let datadir = std::env::temp_dir().join(format!("yevm-reth-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&datadir);
        std::fs::create_dir_all(&datadir).unwrap();
        let config = ReadOnlyConfig::from_datadir(&datadir);
        // The store a node would have written.
        let node = RocksDBProvider::builder(&config.rocksdb_dir)
            .with_default_tables()
            .build()
            .unwrap();

        let secondary = SecondaryDir::of(&config);
        let folder = secondary.0.clone();
        assert!(!folder.exists());
        let store = RocksDBProvider::builder(&config.rocksdb_dir)
            .with_default_tables()
            .with_read_only(true)
            .build()
            .unwrap();
        assert!(folder.join("LOG").exists(), "reth keeps its log elsewhere");

        // Dropped with the instance still open, as it is under the `ro-sync` thread.
        drop(secondary);
        assert!(!folder.exists());
        store.try_catch_up_with_primary().unwrap();

        drop(store);
        drop(node);
        std::fs::remove_dir_all(&datadir).unwrap();
    }

    /// A new log file in the node's store makes `pin` open the datadir again, once, and the
    /// view reads the same state after.
    #[tokio::test(flavor = "multi_thread")]
    async fn pin_reopens_the_datadir_when_the_store_starts_a_log_file() {
        use reth_db::{
            BlockNumberList, models::storage_sharded_key::StorageShardedKey, table::Table,
            tables::StoragesHistory,
        };
        use reth_ethereum::provider::providers::StaticFileProviderBuilder;

        let datadir = std::env::temp_dir().join(format!("yevm-reth-reopen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&datadir);
        let config = ReadOnlyConfig::from_datadir(&datadir);
        std::fs::create_dir_all(&config.static_files_dir).unwrap();
        let spec = std::sync::Arc::new(ChainSpecBuilder::mainnet().build());
        let (holder, balance) = spec
            .genesis
            .alloc
            .iter()
            .map(|(address, account)| (*address, account.balance))
            .next()
            .expect("mainnet's genesis has accounts");
        // What a node leaves after writing the genesis block.
        {
            let node: Factory = ProviderFactory::new(
                reth_db::init_db(&config.db_dir, Default::default()).unwrap(),
                spec,
                StaticFileProviderBuilder::read_write(&config.static_files_dir)
                    .build()
                    .unwrap(),
                RocksDBProvider::builder(&config.rocksdb_dir)
                    .with_default_tables()
                    .build()
                    .unwrap(),
                minimal_runtime().unwrap(),
            )
            .unwrap();
            reth_db_common::init::init_genesis(&node).unwrap();
        }

        let db = RethDb::latest(&datadir).unwrap();
        assert_eq!(db.state_frontier().unwrap(), 0);
        let held = |db: &RethDb| {
            db.with_state(|state| read_balance(state, &RethDb::acc(holder)))
                .unwrap()
        };
        assert_eq!(held(&db), RethDb::int(balance));

        // Pinning again finds the store as it was.
        db.pin(1).unwrap();
        assert_eq!(db.reopens(), 0);

        // The node flushes a table, which starts a log file.
        let store = RocksDBProvider::builder(&config.rocksdb_dir)
            .with_default_tables()
            .build()
            .unwrap();
        let key = StorageShardedKey::last(holder, B256::ZERO);
        store
            .put::<StoragesHistory>(key, &BlockNumberList::new_pre_sorted([1]))
            .unwrap();
        store.flush(&[StoragesHistory::NAME]).unwrap();

        db.pin(1).unwrap();
        assert_eq!(db.reopens(), 1);
        assert_eq!(held(&db), RethDb::int(balance));
        db.pin(1).unwrap();
        assert_eq!(db.reopens(), 1);

        drop(db);
        drop(store);
        assert!(
            !config
                .rocksdb_dir
                .with_file_name(format!("rocksdb-secondary-tmp-{}", std::process::id()))
                .exists()
        );
        std::fs::remove_dir_all(&datadir).unwrap();
    }

    /// What [`RethDb::pin`] works around, in reth's own store: a read-only instance that
    /// follows the node loses a storage-history entry when the node flushes and compacts the
    /// table, and a fresh read-only open has it.
    #[test]
    fn a_read_only_store_misses_history_after_a_flush_until_reopened() {
        use reth_db::table::Table;
        use reth_db::{
            BlockNumberList, models::storage_sharded_key::StorageShardedKey,
            tables::StoragesHistory,
        };

        let datadir = std::env::temp_dir().join(format!("yevm-reth-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&datadir);
        std::fs::create_dir_all(&datadir).unwrap();
        let config = ReadOnlyConfig::from_datadir(&datadir);
        let _secondary = SecondaryDir::of(&config);
        let open = |read_only| {
            RocksDBProvider::builder(&config.rocksdb_dir)
                .with_default_tables()
                .with_read_only(read_only)
                .build()
                .unwrap()
        };
        let node = open(false);
        let reader = open(true);

        let (address, slot) = (Address::repeat_byte(0xaa), B256::repeat_byte(0x01));
        let shard = || StorageShardedKey::last(address, slot);
        // "Which block after 10 wrote the slot?", with blocks up to 20 on disk.
        let first_write_after_10 = |store: &RocksDBProvider| {
            let info = store
                .snapshot()
                .storage_history_info(address, slot, 11, None, 20)
                .unwrap();
            format!("{info:?}")
        };

        // History the node already has on disk: its neighbours, flushed to a file.
        for other in [0x00, 0x02] {
            let key = StorageShardedKey::last(address, B256::repeat_byte(other));
            node.put::<StoragesHistory>(key, &BlockNumberList::new_pre_sorted([1]))
                .unwrap();
        }
        node.flush(&[StoragesHistory::NAME]).unwrap();

        // Block 10 writes the slot, and the reader follows.
        node.put::<StoragesHistory>(shard(), &BlockNumberList::new_pre_sorted([10]))
            .unwrap();
        reader.try_catch_up_with_primary().unwrap();
        assert_eq!(first_write_after_10(&reader), "InPlainState");

        // Block 12 writes it again. That fills the write buffer: the node flushes the table,
        // and with enough files at level 0 merges them into the bottom level.
        node.put::<StoragesHistory>(shard(), &BlockNumberList::new_pre_sorted([10, 12]))
            .unwrap();
        node.flush(&[StoragesHistory::NAME]).unwrap();
        node.flush_and_compact().unwrap();
        assert_eq!(first_write_after_10(&node), "InChangeset(12)");

        // The reader catches up and still answers from the list it had before.
        reader.try_catch_up_with_primary().unwrap();
        assert_eq!(
            first_write_after_10(&reader),
            "InPlainState",
            "reth's read-only store no longer goes stale here: `RethDb::pin` need not reopen"
        );

        // A fresh read-only open is right, which is what `RethDb::pin` relies on.
        drop(reader);
        let reader = open(true);
        assert_eq!(first_write_after_10(&reader), "InChangeset(12)");

        drop(reader);
        drop(node);
        std::fs::remove_dir_all(&datadir).unwrap();
    }
}
