//! Ethereum node that executes blocks with yevm.
//!
//! This is the standard Ethereum node with one component replaced through reth's node builder:
//! [`YevmExecutorBuilder`] puts [`YevmEvmConfig`](yevm_reth::exec::YevmEvmConfig) where reth's
//! own EVM configuration goes, so block validation, payload building and `eth_call` style RPCs
//! execute on yevm. See [`yevm_reth::exec`] for the limitations, most importantly that only
//! Osaka and Amsterdam blocks can be executed: on an existing chain, sync with `--snap.v2` so
//! that only blocks after the snap target are executed.
//!
//! Everything else is stock reth's `main` (the jemalloc allocator, the account-extension guard,
//! the SIGSEGV handler, backfill; and reth's default features, see Cargo.toml), so this node and
//! stock reth built with the same profile differ only in the executor. Nothing is installed
//! beside it; the `yevm-node` crate's bin is this node with silt.

#[global_allocator]
static ALLOC: reth_ethereum::cli::allocator::Allocator =
    reth_ethereum::cli::allocator::new_allocator();

// Required for "override_allocator_on_supported_platforms" (as reth's main).
#[cfg(all(feature = "jemalloc", unix))]
use reth_ethereum::cli::allocator::tikv_jemalloc_sys as _;

use reth_ethereum::{
    cli::interface::Cli,
    node::{EthereumNode, node::EthereumAddOns, snap::EthereumBackfill},
};
use yevm_reth::exec::YevmExecutorBuilder;

fn main() {
    // Ethereum does not use account extensions (as reth's main).
    if let Err(err) = reth_ethereum::primitives::ensure_no_account_extensions() {
        eprintln!("Error: {err}: this binary was built with the `account-ext` feature");
        std::process::exit(1);
    }
    reth_ethereum::cli::sigsegv_handler::install();
    // Enable backtraces unless a RUST_BACKTRACE value has already been explicitly provided.
    if std::env::var_os("RUST_BACKTRACE").is_none() {
        // SAFETY: single-threaded here, before the runtime starts.
        unsafe { std::env::set_var("RUST_BACKTRACE", "1") };
    }

    if let Err(err) = Cli::parse_args().run(async move |builder, _| {
        tracing::info!(target: "reth::cli", "Launching node with the yevm executor");
        let backfill = EthereumBackfill::new(builder.config());
        let handle = builder
            .with_types::<EthereumNode>()
            .with_components(EthereumNode::components().executor(YevmExecutorBuilder::default()))
            .with_add_ons(EthereumAddOns::default())
            .launch_with_debug_capabilities_and_backfill(backfill)
            .await?;
        handle.wait_for_node_exit().await
    }) {
        eprintln!("Error: {err:?}");
        std::process::exit(1);
    }
}
