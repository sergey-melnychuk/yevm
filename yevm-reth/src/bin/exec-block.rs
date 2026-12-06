//! Executes one block from a reth datadir with evm2 and with yevm on the same pre-block state, and
//! reports time and state reads per transaction for both.
//!
//! The datadir is opened read-only, so this runs next to the live node. The state before the
//! block comes from reth's history (changeset reverts back from the persisted tip), so the block
//! must be within the node's retained history. Each engine runs twice: the first pass reads
//! mostly cold pages, the second pass reads pages the first one loaded.
//!
//! Given a range `<block>..<last>` (inclusive), it executes every block in it with three engines:
//! evm2 as reth's engine runs it, evm2 without the precompile result cache the engine gives it
//! ("evm2-nc"), and yevm. It prints one line per block, sums each engine's time (total, in state
//! reads, and the rest) and says whether the receipts and post-states agree. Each engine keeps
//! for the range what a node keeps for it from block to block: evm2 its precompile results
//! (yevm keeps its own), and every engine the bytecode it has read.
//!
//! Two figures come out of a range, and they answer different questions:
//!
//! - **First runs:** each engine's first execution of each block, which is the only one a node
//!   makes. Nothing an engine keeps (yevm's fused code, evm2's precompile results) comes from an
//!   earlier run of the same block, only from the blocks before it in the range. evm2-nc runs
//!   first on every block and takes the storage reads nobody made before it: on a history state
//!   those cost hundreds of milliseconds against tens for the execution, and not all of that
//!   lands inside the timed reads. evm2 and yevm follow it, in an order that alternates from
//!   block to block. `EXEC_BLOCK_PASSES=1` runs nothing else.
//! - **Fastest runs:** each engine's fastest of `EXEC_BLOCK_PASSES` runs of a block (two unless
//!   set), the one least disturbed by other work on the machine. It is the quieter figure, and
//!   it flatters whatever an engine caches: a later run of a block finds yevm's code fused and
//!   evm2's precompile results cached (which is what evm2-nc is there to show).
//!
//! `EXEC_BLOCK_ONLY=<engine>` (evm2, evm2-nc or yevm) executes the range once with that engine
//! alone, for `perf stat` to count what it does.
//!
//! `EXEC_BLOCK_WARMUP=<n>` first executes the n blocks before the range once with every engine,
//! untimed, for the state of a node that has been running: the engines keep what they learned
//! from the code those blocks ran. Without it, a range starts as a node does after a restart.
//! Either way the KZG trusted setup is loaded before the first block, for both engines.
//!
//! Usage:
//!   cargo run --release -p yevm-reth --bin exec-block -- <datadir> <block>[..<last>] [top]

// The node's allocator (jemalloc with the default features), so both engines allocate as they
// do in the node.
#[global_allocator]
static ALLOC: reth_ethereum::cli::allocator::Allocator =
    reth_ethereum::cli::allocator::new_allocator();

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

use alloy_primitives::{Address, B256, U256, hex, map::B256Map};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, Database},
    interpreter::Word,
};
use reth_chainspec::MAINNET;
use reth_ethereum::provider::{
    BlockReader, StateProvider, StateProviderBox, StateProviderFactory, TransactionVariant,
    providers::BlockchainProvider,
};
use reth_ethereum_primitives::{Block, EthPrimitives, Receipt};
use reth_evm::{
    BlockExecutorFactory, BundleState, ConfigureEvm, Evm, EvmEnv, SpecFor,
    database::StateProviderDatabase, execute::BlockExecutor, precompile_cache::PrecompileCacheMap,
};
use reth_evm_ethereum::{EthEvmConfig, EvmFactory, RethEvmFactory};
use reth_primitives_traits::RecoveredBlock;
use yevm_reth::{Factory, RethDb, exec::YevmEvmConfig};

/// State reads and the time spent in them.
#[derive(Clone, Copy, Default)]
struct Reads {
    accounts: u64,
    storage: u64,
    code: u64,
    hashes: u64,
    time: Duration,
}

impl Reads {
    fn since(self, start: Self) -> Self {
        Self {
            accounts: self.accounts - start.accounts,
            storage: self.storage - start.storage,
            code: self.code - start.code,
            hashes: self.hashes - start.hashes,
            time: self.time - start.time,
        }
    }

    fn total(self) -> u64 {
        self.accounts + self.storage + self.code + self.hashes
    }
}

/// The bytecode an engine has read, by code hash.
type Codes = Rc<RefCell<B256Map<Bytecode>>>;

/// A database that counts and times the reads that reach it. With `codes`, code is read once
/// and kept there: see [`Kept`].
struct Counted<D> {
    db: D,
    reads: Rc<Cell<Reads>>,
    codes: Option<Codes>,
}

impl<D: Database> Counted<D> {
    fn count<T>(&mut self, kind: fn(&mut Reads), read: impl FnOnce(&mut D) -> T) -> T {
        let start = Instant::now();
        let value = read(&mut self.db);
        let mut reads = self.reads.get();
        kind(&mut reads);
        reads.time += start.elapsed();
        self.reads.set(reads);
        value
    }
}

impl<D: Database> Database for Counted<D> {
    type Error = D::Error;

    fn is_fatal(error: &Self::Error) -> bool {
        D::is_fatal(error)
    }

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        self.count(|reads| reads.accounts += 1, |db| db.get_account(address))
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        if let Some(codes) = &self.codes
            && let Some(code) = codes.borrow().get(code_hash)
        {
            return Ok(code.clone());
        }
        let code = self.count(|reads| reads.code += 1, |db| db.get_code_by_hash(code_hash))?;
        if let Some(codes) = &self.codes {
            codes.borrow_mut().insert(*code_hash, code.clone());
        }
        Ok(code)
    }

    fn get_storage(&mut self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        self.count(
            |reads| reads.storage += 1,
            |db| db.get_storage(address, key),
        )
    }

    fn get_block_hash(&mut self, number: &Word) -> Result<B256, Self::Error> {
        self.count(|reads| reads.hashes += 1, |db| db.get_block_hash(number))
    }
}

/// One transaction's execution time and state reads.
#[derive(Clone, Copy)]
struct TxRun {
    time: Duration,
    reads: Reads,
}

/// One engine's execution of the block.
struct Run {
    time: Duration,
    reads: Reads,
    txs: Vec<TxRun>,
    receipts: Vec<Receipt>,
    post: PostState,
}

impl Run {
    /// The time outside state reads.
    fn outside(&self) -> Duration {
        self.time.saturating_sub(self.reads.time)
    }
}

/// The state a block leaves, as an engine reports it: each account whose info or storage it
/// changed, with its balance, nonce and code hash (`None` once it no longer exists), whether it
/// was destroyed, and the final values of its changed slots, sorted. Receipts alone would miss a
/// wrong write that no log or gas figure shows.
type PostState = Vec<(Address, Option<(U256, u64, B256)>, bool, Vec<(U256, U256)>)>;

fn post_state(bundle: &BundleState) -> PostState {
    let info = |info: &Option<AccountInfo>| {
        info.as_ref()
            .map(|info| (info.balance, info.nonce, info.code_hash))
    };
    let mut post: PostState = bundle
        .state
        .iter()
        .filter_map(|(address, account)| {
            let mut slots: Vec<_> = account
                .storage
                .iter()
                .filter(|(_, slot)| slot.previous_or_original_value != slot.present_value)
                .map(|(key, slot)| (*key, slot.present_value))
                .collect();
            let destroyed = account.status.was_destroyed();
            let current = info(&account.info);
            if current == info(&account.original_info) && slots.is_empty() && !destroyed {
                return None;
            }
            slots.sort_unstable();
            Some((*address, current, destroyed, slots))
        })
        .collect();
    post.sort_unstable_by_key(|(address, ..)| *address);
    post
}

fn state_before(factory: &Factory, block: u64) -> eyre::Result<StateProviderBox> {
    Ok(BlockchainProvider::new(factory.clone())?.history_by_block_number(block - 1)?)
}

/// What a node keeps for an engine from block to block, which the state of one block read
/// straight from the database does not give it.
struct Kept<S> {
    /// Precompile results, if the engine is evm2 with reth's factory: reth's engine hands
    /// every EVM it creates one such cache for the life of the node, and the block executor a
    /// configuration creates on its own gets none. (yevm keeps its own for the process;
    /// evm2-nc keeps none.)
    precompiles: PrecompileCacheMap<S>,
    /// The bytecode the engine has read. reth keeps code by hash in its execution cache, so a
    /// node's engine runs code that was decoded long ago. Read for every block, the code an
    /// engine runs was decoded a moment before, inside the read that is not timed, and is
    /// still in the processor's cache: which helps an engine that runs the decoded bytes
    /// (evm2), and not one that runs its own copy of them (yevm). `EXEC_BLOCK_CODE_CACHE=0`
    /// reads code for every block.
    codes: Option<Codes>,
}

impl<S> Kept<S> {
    fn new() -> Self {
        let codes = std::env::var("EXEC_BLOCK_CODE_CACHE").map_or(true, |value| value != "0");
        Self {
            precompiles: PrecompileCacheMap::default(),
            codes: codes.then(Codes::default),
        }
    }
}

/// Executes `block` on `state` with `evm_config`'s engine, which has `kept`.
fn run<C: ConfigureEvm<Primitives = EthPrimitives>>(
    evm_config: &C,
    kept: &Kept<SpecFor<C>>,
    state: StateProviderBox,
    block: &RecoveredBlock<Block>,
) -> eyre::Result<Run> {
    let reads = Rc::new(Cell::new(Reads::default()));
    let mut db = Counted {
        db: StateProviderDatabase::new(state.into_evm_state_provider()),
        reads: reads.clone(),
        codes: kept.codes.clone(),
    };
    let start = Instant::now();
    // `executor_for_block`, with the precompile cache.
    let env = evm_config.evm_env(block.header())?;
    let evm = evm_config.evm_with_precompile_cache(&mut db, env, kept.precompiles.clone(), false);
    let context = evm_config.context_for_block(block.sealed_block())?;
    let mut executor = evm_config
        .block_executor_factory()
        .create_executor(evm, context);
    // The node always streams state updates to its state root task.
    executor.set_state_hook(|_| {});
    executor.apply_pre_execution_changes()?;
    let mut txs = Vec::with_capacity(block.body().transactions.len());
    for transaction in block.transactions_recovered() {
        let (before, tx_start) = (reads.get(), Instant::now());
        executor.execute_transaction(transaction)?;
        txs.push(TxRun {
            time: tx_start.elapsed(),
            reads: reads.get().since(before),
        });
    }
    let output = executor.finish()?;
    Ok(Run {
        time: start.elapsed(),
        reads: reads.get(),
        txs,
        receipts: output.result.receipts,
        post: post_state(&output.state),
    })
}

/// [`run`] for a run that is timed, in a frame of its own so that a profile can tell these runs
/// from the warm-up's.
#[inline(never)]
fn measured<C: ConfigureEvm<Primitives = EthPrimitives>>(
    evm_config: &C,
    kept: &Kept<SpecFor<C>>,
    state: StateProviderBox,
    block: &RecoveredBlock<Block>,
) -> eyre::Result<Run> {
    // Not a tail call, which would leave no frame.
    std::hint::black_box(run(evm_config, kept, state, block))
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// One engine's time over a range of blocks, summed over one run of each block.
#[derive(Default)]
struct Totals {
    time: Duration,
    db: Duration,
}

impl Totals {
    fn add(&mut self, run: &Run) {
        self.time += run.time;
        self.db += run.reads.time;
    }

    /// The time outside state reads.
    fn exec(&self) -> Duration {
        self.time.saturating_sub(self.db)
    }
}

/// The value at `q` (0 to 1) of sorted `values`.
fn quantile(values: &[f64], q: f64) -> f64 {
    values[((values.len() - 1) as f64 * q).round() as usize]
}

/// reth's EVM factory with its precompile result cache off (a custom factory's is, unless it
/// says otherwise), to time evm2's own precompiles: with reth's factory evm2 answers a
/// precompile call it has seen from the cache it is handed (see [`run`]).
#[derive(Clone, Debug, Default)]
struct Uncached(RethEvmFactory);

impl EvmFactory for Uncached {
    type Types = evm2::BaseEvmTypes;
    type SpecId = evm2::SpecId;

    fn spec_id(&self, spec: evm2::SpecId) -> evm2::SpecId {
        self.0.spec_id(spec)
    }

    fn tx_registry(
        &self,
        spec: evm2::SpecId,
    ) -> evm2::registry::TxRegistry<Self::Types, evm2::TxResult<Self::Types>> {
        self.0.tx_registry(spec)
    }

    fn configure_evm(&self, evm: &mut evm2::Evm<'_, Self::Types>) {
        self.0.configure_evm(evm)
    }
}

/// The engines a range runs: evm2 as reth configures it (with the shared precompile cache),
/// evm2 without that cache, and yevm (which has none).
const ENGINES: [&str; 3] = ["evm2", "evm2-nc", "yevm"];

/// Loads what each engine loads when a block first verifies a KZG proof: for evm2 the trusted
/// setup with c-kzg's tables, two seconds or more; for yevm two fixed points. A node has them
/// long before the blocks a range replays; here they would be charged to whichever block first
/// needs them.
fn load_kzg() -> eyre::Result<()> {
    yevm_core::pre::warm_up();
    // c-kzg's `verify_kzg_proof_case_correct_proof_4_4`.
    let commitment = hex!(
        "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7"
    );
    let z = hex!("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000");
    let y = hex!("1522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e9");
    let proof = hex!(
        "a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c"
    );
    evm2::precompiles::crypto()
        .verify_kzg_proof(&z, &y, &commitment, &proof)
        .map_err(|halt| eyre::eyre!("evm2 rejects a valid KZG proof: {halt:?}"))
}

/// What a range prints for one choice of runs (each engine's first, or its fastest).
#[derive(Default)]
struct Summary {
    totals: [Totals; 3],
    /// yevm's time outside reads over evm2's and over uncached evm2's, per block.
    ratios: Vec<f64>,
    ratios_nc: Vec<f64>,
}

impl Summary {
    /// Adds a block's runs, in the order of [`ENGINES`], and returns the two ratios.
    fn add(&mut self, runs: [&Run; 3]) -> (f64, f64) {
        let exec = |run: &Run| ms(run.outside()).max(1e-3);
        let [evm2, nc, yevm] = runs;
        let (ratio, ratio_nc) = (exec(yevm) / exec(evm2), exec(yevm) / exec(nc));
        for (totals, run) in self.totals.iter_mut().zip(runs) {
            totals.add(run);
        }
        self.ratios.push(ratio);
        self.ratios_nc.push(ratio_nc);
        (ratio, ratio_nc)
    }

    fn print(&mut self, title: &str, mgas: f64, nc_note: &str) {
        println!("\n{title}:");
        println!(
            "{:<8} {:>10} {:>10} {:>10} {:>9} {:>12}",
            "", "total ms", "db ms", "exec ms", "Mgas/s", "exec Mgas/s"
        );
        for (name, totals) in ENGINES.iter().zip(&self.totals) {
            println!(
                "{name:<8} {:>10.1} {:>10.1} {:>10.1} {:>9.1} {:>12.1}{}",
                ms(totals.time),
                ms(totals.db),
                ms(totals.exec()),
                mgas / totals.time.as_secs_f64(),
                mgas / totals.exec().as_secs_f64(),
                if *name == "evm2-nc" { nc_note } else { "" },
            );
        }
        let yevm = self.totals[2].exec().as_secs_f64();
        for (name, engine, ratios) in [
            ("evm2", 0, &mut self.ratios),
            ("evm2-nc", 1, &mut self.ratios_nc),
        ] {
            ratios.sort_by(f64::total_cmp);
            println!(
                "yevm/{name} time outside reads: summed {:.3}; per block: median {:.2}, p10 {:.2}, p90 {:.2}",
                yevm / self.totals[engine].exec().as_secs_f64(),
                quantile(ratios, 0.5),
                quantile(ratios, 0.1),
                quantile(ratios, 0.9),
            );
        }
    }
}

/// Executes blocks `from..=to` with every engine, `EXEC_BLOCK_PASSES` times each (twice unless
/// set), on the same pre-block state, and sums each engine's first run and its fastest run
/// outside reads. evm2-nc goes first on a block and takes the cold reads; evm2 and yevm follow
/// in an order that alternates from block to block.
fn range(factory: &Factory, from: u64, to: u64) -> eyre::Result<()> {
    eyre::ensure!(from <= to, "empty range {from}..{to}");
    let evm2 = EthEvmConfig::new(MAINNET.clone());
    let evm2_uncached = EthEvmConfig::new_with_evm_factory(MAINNET.clone(), Uncached::default());
    let yevm = YevmEvmConfig::new(MAINNET.clone());
    let passes = std::env::var("EXEC_BLOCK_PASSES")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(2)
        .max(1);
    let warmup = std::env::var("EXEC_BLOCK_WARMUP")
        .ok()
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(0);
    load_kzg()?;
    // What each engine keeps for the range, as in a node.
    let kept: [Kept<evm2::SpecId>; 3] = [Kept::new(), Kept::new(), Kept::new()];
    for number in from.saturating_sub(warmup)..from {
        let block = factory
            .provider()?
            .recovered_block(number.into(), TransactionVariant::WithHash)?
            .ok_or_else(|| eyre::eyre!("block {number} is not in the datadir"))?;
        run(&evm2, &kept[0], state_before(factory, number)?, &block)?;
        run(
            &evm2_uncached,
            &kept[1],
            state_before(factory, number)?,
            &block,
        )?;
        run(&yevm, &kept[2], state_before(factory, number)?, &block)?;
    }
    if warmup > 0 {
        println!("warm-up: the {warmup} blocks before {from}, once with every engine");
    }
    let (mut first, mut fastest) = (Summary::default(), Summary::default());
    let (mut txs, mut gas) = (0usize, 0u64);
    let mut differ = Vec::new();

    // Times are outside reads; "1st" is each engine's first run of the block, the rest its
    // fastest.
    println!(
        "{:>9} {:>5} {:>7} | {:>9} {:>9} {:>6} | {:>9} {:>9} {:>9} {:>9} | {:>6} {:>6}",
        "block",
        "txs",
        "Mgas",
        "evm2 1st",
        "yevm 1st",
        "y/e",
        "evm2 ms",
        "nc ms",
        "yevm ms",
        "db ms",
        "y/e",
        "y/nc"
    );
    for number in from..=to {
        let block = factory
            .provider()?
            .recovered_block(number.into(), TransactionVariant::WithHash)?
            .ok_or_else(|| eyre::eyre!("block {number} is not in the datadir"))?;
        let once = |engine: usize| -> eyre::Result<Run> {
            let state = state_before(factory, number)?;
            match engine {
                0 => measured(&evm2, &kept[0], state, &block),
                1 => measured(&evm2_uncached, &kept[1], state, &block),
                _ => measured(&yevm, &kept[2], state, &block),
            }
        };
        let order = if number % 2 == 0 {
            [1, 0, 2]
        } else {
            [1, 2, 0]
        };
        let mut first_runs: [Option<Run>; 3] = Default::default();
        let mut fastest_runs: [Option<Run>; 3] = Default::default();
        for pass in 0..passes {
            for engine in order {
                let run = once(engine)?;
                if pass == 0 {
                    first_runs[engine] = Some(run);
                } else if fastest_runs[engine]
                    .as_ref()
                    .or(first_runs[engine].as_ref())
                    .is_none_or(|best| run.outside() < best.outside())
                {
                    fastest_runs[engine] = Some(run);
                }
            }
        }
        let [Some(evm2_first), Some(nc_first), Some(yevm_first)] = first_runs else {
            unreachable!("every engine ran")
        };
        // A later run replaced the first one where it was faster.
        let [evm2_run, nc_run, yevm_run] = fastest_runs;
        let (evm2_run, nc_run, yevm_run) = (
            evm2_run.as_ref().unwrap_or(&evm2_first),
            nc_run.as_ref().unwrap_or(&nc_first),
            yevm_run.as_ref().unwrap_or(&yevm_first),
        );

        let (first_ratio, _) = first.add([&evm2_first, &nc_first, &yevm_first]);
        let (ratio, ratio_nc) = fastest.add([evm2_run, nc_run, yevm_run]);
        println!(
            "{number:>9} {:>5} {:>7.2} | {:>9.3} {:>9.3} {first_ratio:>6.2} | {:>9.3} {:>9.3} {:>9.3} {:>9.2} | {ratio:>6.2} {ratio_nc:>6.2}",
            block.body().transactions.len(),
            block.header().gas_used as f64 / 1e6,
            ms(evm2_first.outside()),
            ms(yevm_first.outside()),
            ms(evm2_run.outside()),
            ms(nc_run.outside()),
            ms(yevm_run.outside()),
            ms(yevm_run.reads.time),
        );
        let same = |run: &Run| run.receipts == evm2_first.receipts && run.post == evm2_first.post;
        if nc_first.receipts != evm2_first.receipts
            || !same(&yevm_first)
            || !same(yevm_run)
            || !same(evm2_run)
        {
            differ.push(number);
        }
        txs += block.body().transactions.len();
        gas += block.header().gas_used;
    }

    let mgas = gas as f64 / 1e6;
    println!(
        "\n{} blocks {from}..={to}: {txs} txs, {mgas:.1} Mgas",
        to - from + 1
    );
    first.print(
        "each engine's first run of a block",
        mgas,
        "  (ran first: it took the cold reads)",
    );
    if passes > 1 {
        fastest.print(
            &format!("each engine's fastest of {passes} runs of a block"),
            mgas,
            "",
        );
    }
    if differ.is_empty() {
        println!("\nreceipts and post-states match in every block");
    } else {
        println!(
            "\nreceipts or post-states differ in {} blocks: {differ:?}",
            differ.len()
        );
    }
    Ok(())
}

/// Executes blocks `from..=to` once each with one of [`ENGINES`] and nothing else, and prints
/// its times: for counting what that engine does (instructions, branch misses) with `perf
/// stat`, which counts a range's three engines together.
fn alone(factory: &Factory, from: u64, to: u64, engine: &str) -> eyre::Result<()> {
    let index = ENGINES
        .iter()
        .position(|name| *name == engine)
        .ok_or_else(|| eyre::eyre!("EXEC_BLOCK_ONLY is one of {ENGINES:?}"))?;
    let evm2 = EthEvmConfig::new(MAINNET.clone());
    let evm2_uncached = EthEvmConfig::new_with_evm_factory(MAINNET.clone(), Uncached::default());
    let yevm = YevmEvmConfig::new(MAINNET.clone());
    load_kzg()?;
    let kept = Kept::<evm2::SpecId>::new();
    let mut totals = Totals::default();
    for number in from..=to {
        let block = factory
            .provider()?
            .recovered_block(number.into(), TransactionVariant::WithHash)?
            .ok_or_else(|| eyre::eyre!("block {number} is not in the datadir"))?;
        let state = state_before(factory, number)?;
        let run = match index {
            0 => measured(&evm2, &kept, state, &block),
            1 => measured(&evm2_uncached, &kept, state, &block),
            _ => measured(&yevm, &kept, state, &block),
        }?;
        totals.add(&run);
    }
    println!(
        "{engine} alone, {} blocks {from}..={to}: {:.1} ms, {:.1} ms of it in state reads, {:.1} ms outside",
        to - from + 1,
        ms(totals.time),
        ms(totals.db),
        ms(totals.exec()),
    );
    Ok(())
}

fn main() -> eyre::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: exec-block <datadir> <block>[..<last>] [top]";
    let datadir = args.next().ok_or_else(|| eyre::eyre!(usage))?;
    let blocks = args.next().ok_or_else(|| eyre::eyre!(usage))?;
    if let Some((from, to)) = blocks.split_once("..") {
        let db = RethDb::latest(datadir)?;
        let (from, to) = (from.parse()?, to.parse()?);
        return match std::env::var("EXEC_BLOCK_ONLY") {
            Ok(engine) => alone(&db.factory()?, from, to, &engine),
            Err(_) => range(&db.factory()?, from, to),
        };
    }
    let number: u64 = blocks.parse()?;
    let top: usize = args
        .next()
        .map(|top| top.parse())
        .transpose()?
        .unwrap_or(10);

    let db = RethDb::latest(datadir)?;
    let factory = &db.factory()?;
    let block = factory
        .provider()?
        .recovered_block(number.into(), TransactionVariant::WithHash)?
        .ok_or_else(|| eyre::eyre!("block {number} is not in the datadir"))?;
    let evm2 = EthEvmConfig::new(MAINNET.clone());
    let yevm = YevmEvmConfig::new(MAINNET.clone());
    let kept = [Kept::<evm2::SpecId>::new(), Kept::new()];

    println!(
        "block {number}: {} txs, {:.2} Mgas",
        block.body().transactions.len(),
        block.header().gas_used as f64 / 1e6
    );
    println!(
        "{:<8} {:>10} {:>10} {:>9} {:>9} {:>7} {:>7}",
        "run", "total ms", "db ms", "accounts", "storage", "code", "hashes"
    );
    let mut runs = Vec::new();
    for pass in 1..=2 {
        for (name, result) in [
            (
                "evm2",
                run(&evm2, &kept[0], state_before(factory, number)?, &block),
            ),
            (
                "yevm",
                run(&yevm, &kept[1], state_before(factory, number)?, &block),
            ),
        ] {
            let result = result?;
            let reads = result.reads;
            println!(
                "{:<8} {:>10.1} {:>10.1} {:>9} {:>9} {:>7} {:>7}",
                format!("{name} #{pass}"),
                ms(result.time),
                ms(reads.time),
                reads.accounts,
                reads.storage,
                reads.code,
                reads.hashes
            );
            runs.push(result);
        }
    }

    let (evm2_run, yevm_run) = (&runs[2], &runs[3]);
    println!(
        "receipts match: {}",
        runs.iter().all(|run| run.receipts == evm2_run.receipts)
    );

    let gas = |index: usize| {
        let cumulative = |index: usize| evm2_run.receipts[index].cumulative_gas_used;
        cumulative(index) - index.checked_sub(1).map_or(0, cumulative)
    };
    let mut order: Vec<usize> = (0..yevm_run.txs.len()).collect();
    order.sort_by_key(|&index| core::cmp::Reverse(yevm_run.txs[index].time));
    println!("\nslowest {top} transactions on yevm (pass 2):");
    println!(
        "{:>4} {:<12} {:>9} | {:>9} {:>9} {:>6} | {:>9} {:>9} {:>6} {:>6} {:>5}",
        "idx",
        "hash",
        "gas",
        "evm2 ms",
        "db ms",
        "reads",
        "yevm ms",
        "db ms",
        "acc",
        "slots",
        "code"
    );
    for &index in order.iter().take(top) {
        let (evm2_tx, yevm_tx) = (evm2_run.txs[index], yevm_run.txs[index]);
        let hash = block.body().transactions[index].tx_hash();
        println!(
            "{index:>4} {:<12} {:>9} | {:>9.2} {:>9.2} {:>6} | {:>9.2} {:>9.2} {:>6} {:>6} {:>5}",
            &hash.to_string()[..12],
            gas(index),
            ms(evm2_tx.time),
            ms(evm2_tx.reads.time),
            evm2_tx.reads.total(),
            ms(yevm_tx.time),
            ms(yevm_tx.reads.time),
            yevm_tx.reads.accounts,
            yevm_tx.reads.storage,
            yevm_tx.reads.code
        );
    }

    // Engine prewarming executes each transaction alone on the pre-block state, with nonce and
    // balance checks disabled, to load its state into the shared cache.
    let evm2_prewarm = prewarm!(evm2, factory, &block, number);
    let yevm_prewarm = prewarm!(yevm, factory, &block, number);
    let ran = |error: &Option<String>| match error {
        None => true,
        Some(error) => error.contains("executed-transaction views"),
    };
    let (evm2_ran, yevm_ran) = (
        evm2_prewarm.iter().filter(|(error, _)| ran(error)).count(),
        yevm_prewarm.iter().filter(|(error, _)| ran(error)).count(),
    );
    println!(
        "\nprewarm: evm2 executed {evm2_ran}/{n}, yevm executed {yevm_ran}/{n}",
        n = block.body().transactions.len()
    );
    println!("transactions whose prewarm differs:");
    for (index, ((evm2_error, evm2_reads), (yevm_error, yevm_reads))) in
        evm2_prewarm.iter().zip(&yevm_prewarm).enumerate()
    {
        if ran(evm2_error) != ran(yevm_error) || evm2_reads.total() != yevm_reads.total() {
            println!(
                "{index:>4} {:<12} evm2: {} reads, {} | yevm: {} reads, {}",
                &block.body().transactions[index].tx_hash().to_string()[..12],
                evm2_reads.total(),
                evm2_error.as_deref().unwrap_or("ok"),
                yevm_reads.total(),
                yevm_error.as_deref().unwrap_or("ok"),
            );
        }
    }
    Ok(())
}

/// Executes each transaction of `$block` alone on the state before it, like engine prewarming,
/// and returns each one's error, if any, and state reads.
macro_rules! prewarm {
    ($evm_config:expr, $factory:expr, $block:expr, $number:expr) => {{
        let env = $evm_config
            .evm_env($block.header())?
            .with_nonce_check_disabled()
            .with_balance_check_disabled();
        let mut results = Vec::new();
        for transaction in $block.transactions_recovered() {
            let reads = Rc::new(Cell::new(Reads::default()));
            let mut db = Counted {
                db: StateProviderDatabase::new(
                    state_before($factory, $number)?.into_evm_state_provider(),
                ),
                reads: reads.clone(),
                codes: None,
            };
            let mut evm = $evm_config.evm_with_env(&mut db, env.clone());
            let error = evm
                .transact_and_discard(&transaction.cloned().convert(), |_| ())
                .err()
                .map(|error| error.to_string());
            drop(evm);
            results.push((error, reads.get()));
        }
        results
    }};
}
use prewarm;
