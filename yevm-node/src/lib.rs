//! yevm and silt together.
//!
//! `yevm-reth` is yevm as a reth executor and knows nothing about silt. silt extends a reth node
//! and knows nothing about yevm. Both go through reth's public API, and this crate is where they
//! meet:
//!
//! - the `yevm-node` bin: a reth node that executes with yevm and has silt installed
//!   ([`exec::SiltYevmExecutorBuilder`] puts yevm's EVM configuration inside silt's wrapper);
//! - [`chain::SiltChain`]: a silt cache as yevm's state source;
//! - [`sim`]: one simulation workload, timed the same way on any state source;
//! - [`pending`]: the pool worker behind silt's pending read touches, run with yevm;
//! - the tools: `sim-bench` (silt against reth's database), `silt-sim` and `silt-replay`.

pub mod chain;
pub mod exec;
pub mod pending;
pub mod sim;
