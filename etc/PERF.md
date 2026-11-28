# yevm — Performance

yevm is written to be read: it is a way to learn how the EVM works, it runs in the browser and on
small devices, and yevm-core has no `unsafe` code (`#![forbid(unsafe_code)]`). The performance
work here stops where going further would cost that simplicity.

**Where it stands:** on mainnet blocks inside reth, yevm takes about **1.2×** evm2's time
outside state reads (2.41× when this round started), and its receipts match evm2's in every block.

---

## How it is measured

`exec-block` (yevm-reth) opens a reth datadir read-only and executes a range of blocks on the
same pre-block state with three engines:

- `evm2`: reth's EVM, as the node runs it;
- `evm2-nc`: evm2 without reth's shared precompile result cache, so its warm run cannot reuse
  the precompile outputs of its first run;
- `yevm`: yevm through `YevmEvmConfig`.

```
cargo run --profile maxperf -p yevm-reth --bin exec-block -- <datadir> 26493712..26493811
```

- Range: 100 consecutive mainnet blocks (26493712..26493811).
- Allocator: jemalloc, the node's allocator, for every engine.
- Passes: each engine runs each block twice and keeps the warm pass. `EXEC_BLOCK_PASSES=<n>`
  runs n passes and keeps the last, for profiling.
- Pinning: runs are pinned to four performance cores with `taskset`. On a hybrid CPU, a run
  that lands on efficiency cores is meaningless.
- Metric: for each block, yevm's time outside state reads divided by evm2's, with the median,
  p10 and p90 over the range.
- Why outside state reads: both engines read the same database through the same reth
  provider, so read time is shared. It is reported, but left out of the ratio.

Profiles were taken with `perf record -e cpu_core/cycles/u --call-graph fp`, on a build with
frame pointers and line tables. Samples were split into execution and database time at the
state-read wrapper, then grouped by area (interpreter, precompiles, state, memcpy, keccak,
frames, alloc).

Run-to-run noise is several percent. In the last two runs, evm2 alone took between 1859 ms and
2086 ms of execution on the same blocks. Compare ratios from the same run, not milliseconds
across runs.

---

## This round (branch `amsterdam`)

Each row gives the yevm/evm2 median after the change.

| Commit | Change | yevm/evm2 |
|--------|--------|-----------|
| — | starting point | 2.41× |
| 2ab5b87 | Jump analysis with evm2's SIMD routine; libsecp256k1 for ecrecover; bn254 on arkworks with one multi-pairing per call; ecMul reduces scalars mod r | 1.54× |
| 5b3aef8 | bn254 on mcl, KZG point evaluation on c-kzg (blst), the libraries evm2 uses | 1.39× |
| 888f96d | Reuse the jump tables reth stores with legacy bytecode | 1.33× |
| 24eb20f | Account code as a shared `Code` (`Bytes`) instead of a copied `Buf` | 1.27× |
| 6bee1b4 | Leaner fast path, frame buffers pooled per thread, SHA3 through alloy's cached keccak, KZG setup loaded in the background | 1.17× |
| ab7af4e | Jump tables as byte bitmaps in evm2's layout | 1.16× |
| 3c27b24 | No `unsafe`: the stack is a plain `Vec` again, mcl through its safe API only | 1.21× (p10 1.13, p90 1.31) |

### Precompiles: native libraries on native targets

Before this round, roughly half of block time went to elliptic-curve precompiles, so this was
most of the early gain. Each precompile now uses the same C library as evm2 on native builds.
The wasm and ESP-IDF builds keep pure Rust, so they still build without a C toolchain.

| Precompile | Native | wasm / ESP-IDF |
|------------|--------|----------------|
| ecrecover (0x01) | libsecp256k1 (`secp256k1`) | `k256` |
| bn254 add/mul/pairing (0x06–0x08) | herumi mcl (`mcl_rust`, safe API) | arkworks 0.6 |
| KZG point evaluation (0x0a) | c-kzg (blst) | `kzg-rs` |

- Pairing: one Miller loop per pair, a product of the results, then a single final
  exponentiation, instead of a full pairing per pair.
- G2 inputs: checked with mcl's own subgroup test.
- Cross-check: a test compares mcl with arkworks on random and edge-case inputs, including G2
  points outside the subgroup. Tests always build the arkworks backend.
- KZG setup: c-kzg's trusted setup is loaded once, by `pre::warm_up()`. yevm-reth calls it on a
  background thread when it creates its first `YevmEvmConfig`, so the first block with a point
  evaluation doesn't pay for the load.
- Result: once these changes were in, precompiles and keccak took about the same time in both
  engines.

### Jump tables

- **SIMD analysis:** jump-destination analysis uses evm2's SIMD routine
  (`evm2::bytecode::analyze_legacy`).
- **Stored tables:** reth stores legacy bytecode together with its jump table. yevm-reth takes
  that table from the code loaded for the transaction instead of analysing the code again. It
  still analyses init code and code first loaded by an earlier transaction.
- **Byte bitmaps:** yevm's `JumpTable` is a byte bitmap with the lowest bit first, the same
  layout as evm2's. Taking a table from evm2 or from reth is a plain copy, and a lookup is
  `bits[pc / 8] & (1 << (pc % 8))`.

### Shared account code

An account's code is a `Code`, a wrapper around `alloy_primitives::Bytes`.

- **No copies:** cloning an account, reading its code or running it in a call frame copies no
  bytes.
- **Zero-copy from reth:** yevm-reth wraps the bytes reth read without copying them.
- **Compatible:** `Code` serializes like `Buf`, and the `Chain` trait still returns `Buf`.

### Interpreter fast path

- **Gas:** remaining gas lives in a local and is written back on exit.
- **Steps:** they are counted only when there is a step limit, through a const generic
  (`fast_run::<COUNT>`), so the usual unlimited run doesn't count them.
- **Pooled buffers:** finished frames return their stack and memory to a thread-local pool (`mod
  spare` in `evm.rs`). New frames take them from it.
  - Pooled stacks already hold the full 1024 words, so a push never reallocates, even with a
    plain `Vec`.
  - Memories over 64 KiB are not kept, so one large frame doesn't hold memory for the rest of
    the thread.
- **SHA3:** hashing uses `alloy_primitives::keccak256`, assembly keccak on native targets. The
  node builds it with reth's `keccak-cache-global`, which caches repeated hashes.

### No `unsafe` (3c27b24)

- **What 6bee1b4 did:** its fast path wrote the stack through a raw pointer, with one bound
  check per push.
- **What 3c27b24 did:** it went back to a `Vec` (indexing, `push`, `truncate`) and moved mcl to
  its safe API. It also added `#![forbid(unsafe_code)]` to yevm-core.
- **Cost:** 1.16× → 1.21×, part of which is noise: evm2 itself measured about 12% slower in
  that run.

---

## Where the remaining time goes

This profile was taken late in the round, at about 1.16×. It counts cycles samples in execution
only, outside state reads, over the 100 blocks.

| Area | evm2 | yevm | yevm − evm2 |
|------|-----:|-----:|-----:|
| Interpreter core | 15223 | 16176 | +953 |
| Precompiles | 5186 | 5428 | +242 |
| State (caches, maps) | 2364 | 3457 | +1093 |
| memcpy / memcmp | 698 | 1636 | +938 |
| Keccak | 967 | 1066 | +99 |
| Calls / frames | 576 | 764 | +188 |
| Tx / block setup | 543 | 742 | +199 |
| Allocation | 505 | 693 | +188 |
| Other | 88 | 118 | +30 |
| **Total** | 26150 | 30080 | +3930 |

As shares of evm2's execution time, the gap is roughly:

- Interpreter core: about 6%.
- State: about 4%. yevm keeps its own hash-map cache of accounts and storage (`Cache`), and
  reth's state sits under it.
- Frame data copies: about 3%. Calldata, return data and memory slices are copied into owned
  buffers.
- Commit conversions: about 1%. yevm's state changes are converted to reth's structs.

Branch mispredictions were about the same for both engines (within about 8%). The gap is how
much work is done, not how predictably: earlier in the round, yevm retired about 1.45× evm2's
instructions.

**Yield-aware design:** yevm's state access is built so that execution can pause while state is
fetched, which the browser and light clients need. Inside reth, `DbState` loads synchronously,
so execution never actually pauses. These numbers therefore show that the design costs little
when it isn't used. They don't measure what it gains when it is.

---

## Earlier: single-block bench

The bench used block 24929490 (373 transactions) with prefetched state, run 1000 times. It
went from 0.36 s to 0.077 s.

| Item | Change | Result |
|------|--------|--------|
| §1 | Build `Event::Step` only when tracing (`is_tracing()`) | 0.36 s → 0.096 s (3.75×) |
| §6 | `ahash` for the cache's maps and sets | ~2% |
| §A | `dispatch<S: State>` match instead of a function-pointer table; generic state handlers | §A–§D together: 0.094 s → 0.077 s (~18%) |
| §B | PUSH reads its immediate into a stack `[u8; 32]`, no allocation | (in §A–§D) |
| §C | `mem_put` writes memory directly; `pending_mem_stores` removed | (in §A–§D) |
| §D | Pending warm-up buffers as a fixed array and an `Option`, not `Vec`s | (in §A–§D) |
| §E | libsecp256k1 for ecrecover on native | done in 2ab5b87 |
| §F | One final exponentiation per pairing call, not one per pair | done in 2ab5b87 (arkworks), kept on mcl |

---

## Possible next steps, and why they were not taken

Each step below would close part of the remaining gap. None was taken, because each would
cost readability, portability or the no-`unsafe` rule, which matter more for yevm than the last
20%.

- **Raw-pointer stack, unchecked operand access.**
  - Gain: about 0.05×. It was built and measured (6bee1b4, 1.16×) and then removed.
  - Cost: needs `unsafe` in the hottest loop of the code people read to learn the EVM.
- **Threaded or tail-call dispatch.** Each handler would jump straight to the next handler
  instead of returning to a central `match`.
  - Gain: part of the ~6% interpreter gap, which is mostly dispatch and bound checks.
  - Cost: stable Rust doesn't guarantee tail calls (`become` is unstable), so it needs
    `unsafe`, macros or a very different code shape. The `match` in `dispatch` reads like the
    opcode table it implements.
- **Per-block gas charging.** Charge the static gas of a whole straight-line run of opcodes at
  once, as some interpreters do.
  - Gain: fewer gas checks.
  - Cost: precomputed metadata per code hash, a separate path for out-of-gas inside a run, and
    gas accounting that no longer sits next to each opcode.
- **Flatter state cache.** Replace yevm's hash maps with dense slots, or read through to
  reth's cache instead of keeping a second one.
  - Gain: part of the ~4% state gap.
  - Cost: `Cache` is shared by every target (browser, light client, ESP32, tests), and its
    revert log is what makes yielding and tracing simple. Shaping it around reth's storage
    would tie yevm-core to one host.
- **Shared slices for frame data.** Pass calldata, return data and copied memory as `Bytes`
  views instead of owned `Vec`s.
  - Gain: most of the ~3% copy gap.
  - Cost: reference-counted buffers and offsets spread through the frame and opcode APIs.
    Owned buffers are easier to follow, and to check against the spec.
- **Native commit to reth structs.** Have yevm-reth build reth's state changes directly instead
  of converting yevm's.
  - Gain: about 1%.
  - Cost: the conversion is a clean boundary, which keeps yevm-core free of reth types.
- **mcl through FFI.** Use mcl's batched Miller loop and a hand-written endomorphism subgroup
  check through raw FFI (the 5b3aef8 version).
  - Gain: a little on multi-pair calls.
  - Cost: `unsafe`. The safe API's per-pair loop and single final exponentiation keep almost
    all of the gain.
- **A precompile result cache, like reth's.**
  - Gain: little. evm2 with and without its cache gives the same ratio (1.21× and 1.22×), so
    it barely matters on this range.
  - Cost: another layer to explain.
- **Quieter measurements.** Longer ranges, more passes, an otherwise idle machine.
  - Gain: tighter numbers for the current state; nothing for the code.
  - When: worth doing before quoting a ratio more precise than "about 1.2×".
