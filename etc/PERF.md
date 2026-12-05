# yevm — Performance

yevm is written to be read: it is a way to learn how the EVM works, it runs in the browser and on
small devices, and on its main line yevm-core has no `unsafe` code (`#![forbid(unsafe_code)]`).
The performance work there stops where going further would cost that simplicity.

The `maxperf` branch drops that limit to see how close yevm can get to evm2. It allows `unsafe`
in the interpreter's hot paths (each use states why it is sound) and trades some simplicity for
speed.

**Where it stands:** on mainnet blocks inside reth, yevm takes about **1.2×** evm2's time
outside state reads on branch `amsterdam` (2.41× when that round started), and about
**0.86×** on branch `maxperf`: each engine's first execution of 1,000 consecutive blocks from
a cold start, summed (0.855–0.863 in three rounds; see "First runs" below; the median block is
at 0.86–0.87×). Its receipts and post-states match evm2's in every block on both. On a second
machine, a 64-bit Arm server, the same blocks give **0.875×** (see "A second machine" under
the `maxperf` table). Those figures are against the evm2 of reth 2.11.0, the
newest release; against **evm2 1.0.0**, which is faster, it is **0.91–0.92×** on stable Rust
and 0.92× on nightly, on both machines (see "Against evm2 1.0.0").

The branch rests there for now. What is left, in the order to try it, is at the end, under
"On `maxperf`: what to try next".

An earlier figure for `maxperf`, 0.98–0.99×, was each engine's fastest of three runs of a block
after a warm-up over 300 blocks. Measured as first runs, that build stood at 0.96–0.97×, and
at 1.00× as fastest runs without the warm-up.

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

- Range: 100 consecutive mainnet blocks (26493712..26493811 on `amsterdam`; see below for
  `maxperf`).
- Allocator: jemalloc, the node's allocator, for every engine.
- Passes: each engine runs each block twice and keeps the warm pass. `EXEC_BLOCK_PASSES=<n>`
  runs n passes. On `maxperf`, each engine keeps its fastest pass (the one least disturbed by
  other work on the machine); on `amsterdam`, the last.
- Warm-up (`maxperf`, from 012911a): `EXEC_BLOCK_WARMUP=<n>` first executes the n blocks before
  the range once with every engine, untimed. A node has executed those blocks, and the engines
  keep what they learned from the code they ran: yevm fuses the instructions of code that has
  run enough, evm2 keeps precompile results. Without it, a range of 100 blocks charges yevm for
  fusing code that a node fused long before. The rows from 9b6c098 on use 300 blocks.
- Pinning: runs are pinned to four performance cores with `taskset`. On a hybrid CPU, a run
  that lands on efficiency cores is meaningless.
- Metric: for each block, yevm's time outside state reads divided by evm2's, with the median,
  p10 and p90 over the range.
- Why outside state reads: both engines read the same database through the same reth
  provider, so read time is shared. It is reported, but left out of the ratio.

### First runs (`maxperf`, from 129710c)

A node executes a block once. The fastest of several runs of a block is the quiet figure, and
it flatters whatever an engine keeps: a later run finds yevm's code fused, and its caches warm
with exactly this block. From 129710c a range also reports each engine's **first** run of each
block, and the `maxperf` figures from there on are those:

```
EXEC_BLOCK_PASSES=1 exec-block <datadir> 26541000..26541999
```

- **Nothing from an earlier run of the block.** What an engine has kept comes from the blocks
  before it in the range, as in a node, and the range starts as a node does after a restart.
  There is no warm-up.
- **The cold reads go to a third engine.** The first engine to execute a block makes the
  storage reads nobody made before it. On a history state those take hundreds of milliseconds
  against tens for the execution, and the engine that made them also ran about twice as slow
  outside the timed reads. `evm2-nc` now runs first on every block and takes them; `evm2` and
  `yevm` follow, in an order that alternates from block to block.
- **The KZG setup is loaded before the first block,** for both engines. evm2 (with c-kzg, as
  reth builds it) took two to three seconds in the block that first verified a proof, and yevm
  one second before 040cbb2.
- **evm2 has the precompile cache reth's engine gives it** (from 67a0f53). The engine creates
  its EVMs with a cache of precompile results that it keeps for the life of the node; the block
  executor a configuration creates on its own has none, so until then `evm2` and `evm2-nc`
  were the same engine. yevm keeps results of its own from 5e01b4b.
- **Every engine keeps the bytecode it has read** (from 6686a22), as reth's execution cache
  keeps it for a node. Read from the database for every block, the code an engine ran had
  been decoded a moment before, inside a read that is not timed, and was still in the
  processor's cache: an advantage for the engine that runs the decoded bytes (evm2) over the
  one that runs a copy of its own (yevm's holds the fused instructions), which a node does not
  give it. It was worth 2% of the ratio: 0.930, 0.930, 0.937 with the code kept against 0.953,
  0.951, 0.954 with `EXEC_BLOCK_CODE_CACHE=0`, on 300 blocks.
- **The engines no longer change each other's settings.** Both run bn254 on mcl, whose curve
  and settings are global to the process. evm2 turns off mcl's check that a G2 point is in the
  subgroup (it has a faster one); yevm set mcl up again when it first needed it, which turned
  the check back on for evm2. Whichever came second decided what both paid for a pairing, and
  yevm, which relied on mcl's check, accepted points outside the subgroup after evm2 had set
  mcl up (f721c59 fixes that; a pairing with such a point must fail). yevm-reth now sets mcl
  up once, in a fixed order, and yevm checks membership itself.
- **Figure:** yevm's time outside state reads over evm2's, summed over the range, and the
  median of the per-block ratios. The sum is what a node's throughput follows; it is lower than
  the median because yevm gains most on the heaviest blocks.
- **Noise:** three rounds of 1,000 blocks agree within 0.01 (the machine runs a node next to
  them, and absolute times move by 10% from round to round). A range of 300 blocks resolves
  about 0.01, so a change is measured in three rounds that alternate with its parent, and a
  change worth less than that by sampling, per engine, the instructions each retires in its
  timed runs (`perf record -e instructions` with call graphs: about 0.3% between runs).
- **What the processor counts** (from f9f9934): a profile shows which function a cycle went to,
  not why it was slow there. The engines are also compared by the processor's own counters,
  sampled with call graphs like the cycles and split by engine and area the same way: the
  pipeline slots retired, lost to mispredictions, left empty by the front end and not taken by
  the back end (`uops_retired.slots`, `topdown.bad_spec_slots`, `idq_bubbles.core`,
  `topdown.backend_bound_slots`), mispredicted indirect jumps, loads blocked on store forwarding
  (`ld_blocks.store_forward`), cycles stalled on the instruction cache, and micro-operations
  from the legacy decoder. The period goes inside each event, as in
  `cpu_core/ld_blocks.store_forward,period=1009/u`: a `-c` after the events sets the period of
  all of them. Counts repeat within 1–2% between runs, where the time of 200 blocks moves by 1%,
  so a count shows what a change did when the time cannot.
- **Cold start:** the first blocks of a range are the slowest for yevm relative to evm2: code
  is fused only once it has run enough, and fusing is 2.2% of yevm's samples over the first
  200 blocks. By hundreds of blocks, 67a0f53 measured 0.97–0.99, 0.95, 0.93 and then
  0.90–0.94 for the other seven: a node that has been running is at the last figure.

Profiles were taken with `perf record -e cpu_core/cycles/u --call-graph fp`, on a build with
frame pointers and line tables. Samples were split into execution and database time at the
state-read wrapper, then grouped by area (interpreter, precompiles, state, memcpy, keccak,
frames, alloc).

Run-to-run noise is several percent. In the last two runs, evm2 alone took between 1859 ms and
2086 ms of execution on the same blocks. Compare ratios from the same run, not milliseconds
across runs.

- **With the node stopped:** kernel time is under 0.4% for either engine, so page faults and
  memory mapping are not part of the gap. The profile ratio of one build still moves between
  1.062 and 1.082 on an idle machine (turbo and thermals on a mobile CPU).
- **Load on the bench machine:** with the node it hosts busy, the profile ratio of one build
  moved between 1.061 and 1.088 within an hour, and the timing median stayed at 1.09 for builds
  the profiles told apart. Changes below about 1.5% are judged by alternating runs and by the
  profile area they touch (memcpy, frames), not by a single ratio.
- **A busy window:** in the window 82f6e1d was measured in, HEAD alone read between 1.051
  and 1.098; four alternating rounds put the change ahead in three, by 0.7% on average. It was
  kept because a hit does strictly less work and an entry keyed by the full hash cannot be
  wrong, not because the benchmark resolved it.
- **Throttled sampling:** under load, perf's sampling interrupts took long enough that the
  kernel lowered `kernel.perf_event_max_sample_rate` step by step to 1,000 per second (it logs
  "perf: interrupt took too long"). Profiles then held about 2,000 samples per engine instead of
  about 24,000, and identical binaries varied by 3–4%. That window included 82f6e1d's rounds.
  Check the sysctl, or the kernel log, before trusting a profile ratio; setting
  `kernel.perf_cpu_time_max_percent=0` stops the lowering.
- **Baselines from the same window:** a profile of the old build kept from an earlier session
  is not a baseline. The block cache looked even against a HEAD profile taken on the idle
  machine and was 2% slower against HEAD recorded alternately with it. Each variant is now
  built once into its own binary, and the binaries are recorded in turn, several rounds each.
- **Ratio noise:** even with the fastest of four passes, the median ratio moves by about ±0.01
  between runs, so a change worth less than about 1% does not show. Changes that small were
  judged by repeated, alternating runs of the old and new builds, and by profiles.
- **Ranges:** a ratio belongs to its range. A node prunes the history needed to replay old
  blocks, so `maxperf` moved from 26513000..26513099 to 26523500..26523599 midway; the same
  build measured 1.10–1.12 on the second range. It moved again, to 26536000..26536099, where
  705ead7 measures 1.06 with the warm-up.
- **Profile ratio:** for changes below the timing noise, `maxperf` compares engines by their
  cycles samples in one profiled run (execution only, the KZG setup left out), over 20 blocks
  and six passes. This ratio moves by about ±0.008 between runs of the same build. From 012911a
  it counts the timed runs only (they run under a frame of their own, `measured`), not the
  warm-up.
- **What a profile charges that the timing does not:** the six passes of a profile run the same
  blocks again and again, and code crosses the threshold for fusing during them, so a profile
  holds about 350 samples of fusing (1%) even after a warm-up. The timing keeps each block's
  fastest pass, which has none. A profile ratio of 1.00 is a timing median of about 0.99.
- **evm2 against itself:** `evm2` and `evm2-nc` run the same interpreter, and in one profile
  their samples differ by up to 1.8%. A single profile ratio does not resolve less than that;
  the same holds for one timing run. The rows below 1.02 were measured in three rounds that
  alternate with the baseline binary.
- **Leaf functions without a frame pointer:** libc's `memmove` and `memcmp` keep none, so a
  profile attributes their samples to the caller of the function that called them. The
  executor's "memmove" was `Evm::run`'s (memory instructions) and `prepare`'s (the frame).
- **Correctness:** every run checks that both engines produce the same receipts and the same
  post-state (changed accounts, changed slots, destroyed accounts) in every block.
- **Stale builds:** copying a tree to the bench machine with its timestamps preserved can leave
  cargo believing a binary is up to date when it is not. Some early `maxperf` comparisons that
  switched back to an older tree measured the wrong build; the commits in the table were
  measured after the fix (copies get fresh timestamps).
- **Left behind in the datadir (until c0b407b):** when the node keeps part of its data in
  RocksDB, every read-only open left a folder `rocksdb-secondary-tmp-<pid>` in the datadir,
  holding one log file. reth removes it when its last handle to that store is dropped, and a
  watched read-only factory hands one to a thread that never ends. A session of runs left
  hundreds. yevm-reth now removes the folder itself; binaries built before that still leave it.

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

## Branch `maxperf`

Each row gives the yevm/evm2 median after the change. Rows down to ea134dd were measured on
26513000..26513099, the rest on 26523500..26523599.

| Commit | Change | yevm/evm2 |
|--------|--------|-----------|
| — | starting point (3c27b24, on `amsterdam`'s range) | 1.21× |
| 1a8daa1 | Raw-pointer stack; state and copy instructions on the fast path | 1.16× |
| ded564c | Word-wise comparison of addresses and words; journal reused across blocks | 1.17× |
| 0b595e1 | EIP-7702 authorities taken from reth, which already recovered them | 1.13× |
| ac3a2d6 | Jump table looked up once per run; addresses and words hashed word by word | 1.13× |
| ff4027c | Stack capacity fixed on the fast path; PUSH values built from 8-byte loads | 1.10× |
| 7ed0ab1 | SWAP through registers; the fast-path `match` covers every opcode | 1.11× |
| ea134dd | Opcodes and PUSH data read from code padded with 33 zero bytes, without bound checks | 1.11× |
| 516da46 | SSTORE reads, prices and writes its slot in one lookup; tracing step boxed | 1.09–1.10× |
| 7ba8d15 | Commit skips unchanged accounts without converting them | (with 516da46) |
| eac3c74 | MODEXP inverts field elements instead of exponentiating, as evm2 does | 1.08× |
| 4972738 | LOG, RETURN and REVERT copy their data from memory once | 1.09× |
| 569fa30 | Logs, outputs and precompile results moved instead of copied | 1.09–1.10× |
| 448b4c9 | Deployed code hashed once (reth's bytecode is seeded with yevm's hash) | profile: keccak at parity |
| 3214ee6 | CALLDATALOAD of a whole word copies a constant length | 1.08–1.09× |
| 96ecfa8 | Small memory growth without `memset`; CALLDATALOAD as one load | profile: memcpy 1.4× → 1.25× evm2's |
| f841373 | Call frames built on the call stack and dropped in place, not moved | profile: 1.075 → 1.057 |
| 4d073b8 | A frame's EIP-7702 delegation read from the code it loaded, not looked up again | profile: 1.055 → 1.050 (5 rounds each); 1.07× |
| 82f6e1d | Recent jump tables in a 256-slot direct-mapped array in front of the map | profile: 1.079 → 1.072 (4 rounds each) |
| 830b9f8 | One lookup for the account a call instruction calls; its code handed to the new frame | 1.048 → 1.044 (exec time, 3 rounds each) |

The exec-block changes (104bcb7, fastest pass; 04bfad4, post-state comparison) are
measurement changes only.

The rows below were measured on 26536000..26536099 after a warm-up over the 300 blocks before
it, three rounds each. The rounds of 9b6c098 and of 5555f3a alternated with the binary of
705ead7.

| Commit | Change | yevm/evm2 |
|--------|--------|-----------|
| — | starting point (705ead7) on this range | 1.06× (six rounds: 1.06–1.07) |
| 59b2c60 | MULMOD by Barrett reduction for a modulus used again and again | (with 9b6c098) |
| 9b6c098 | 79 fused instruction sequences, fused once code has run enough; instruction pointer, stack top and gas in registers | 1.00×, 1.01×, 1.02× |
| b17924a | Commit passes over accounts the transaction did not write | (with 9b6c098) |
| 25744aa | A step result of 56 bytes: the call stays in the frame | profile: 1.019 → 1.022, noise |
| 38dd684 | Undo records built where they are pushed; one account lookup per SSTORE | profile: 1.022 → 1.020 (with 9b4304c) |
| 9b4304c | A frame's jump table prefetched while the call is set up | (with 38dd684) |
| 42ce7bb | The journal's maps cut back after a small transaction; storage maps pooled per slot-holding account | profile: 1.020 → 1.001; 0.99×, 0.99×, 1.00× |
| 5555f3a | The interpreter built in its frame; the call stack's allocation reused | 0.99×, 0.98×, 0.98× |

Summed over the 100 blocks, yevm's time outside state reads in the last row's rounds was
0.971, 0.981 and 0.990 of evm2's (1.059, 1.052 and 1.059 for 705ead7 in the same rounds).
Against `evm2-nc` the medians were 0.99, 0.99 and 0.98.

The rows below are first runs (see "First runs"): yevm's time over evm2's, summed, with the
median block in brackets. Ranges are 26541000..26541999 (1,000 blocks) or its first 300 blocks,
three rounds each; rounds on 300 blocks alternate with the parent's binary.

| Commit | Change | yevm/evm2, first runs |
|--------|--------|-----------|
| 4094576 | the build of the table above, measured this way | 0.969, 0.961, 0.967 (0.98) on 1,000 blocks; fastest of three runs without a warm-up: 0.99 (1.00) |
| 040cbb2 | KZG proofs checked on blst with the pairing's two fixed points precomputed | 30% off a point evaluation; they are 0.2% of these blocks |
| f721c59 | G2 subgroup membership checked by yevm itself; mcl set up once | 0.962, 0.954, 0.964 (0.99) on 300 blocks, 4094576 at 0.958, 0.975, 0.967 (1.00): a fix, and the end of the interference described above |
| 43022ff | Frames kept built and set up in place; plain calls and returns made by `Evm::run`, without the generic step | 0.918, 0.924, 0.934 (0.96–0.97) on 300 blocks, parent at 0.970, 0.957, 0.943 (0.98–1.00) |
| 5e01b4b | Precompile results kept for the process | (with 67a0f53) |
| 67a0f53 | exec-block: evm2 with the cache reth's engine gives it | 0.927, 0.931, 0.928 (0.93–0.94) on 1,000 blocks |
| 7f02707 | 23 more fused sequences (102 in all) | 0.7% fewer instructions retired; 0.944, 0.947, 0.950 on 300 blocks, parent at 0.950, 0.944, 0.951 |
| 27f38f5 | One copy of the block header for a block's transactions | (with ffae5c2) |
| ffae5c2 | No copy of every account a transaction loads | 0.5% fewer instructions retired |
| 6686a22 | exec-block: every engine keeps the bytecode it has read | 0.919, 0.915, 0.920 (0.92–0.93) on 1,000 blocks; 0.932, 0.934 with the code read for every block |
| 228922a | the same build a day later, in the rounds of the rows below | 0.912, 0.913 (0.92) on 1,000 blocks; 0.928, 0.938 on the first 200, sampled (a third round was disturbed) |
| f9f9934 | Stack words written whole, one 32-byte store each | 0.910, 0.887, 0.891 on the first 200 blocks, sampled |
| 8fc4b55 | Memory expansion checked without rounding the range's end to a word | (with 8c5f3f7) |
| 8c5f3f7 | Fused instructions on a list of words, each written once | 0.871, 0.875, 0.882 on the first 200 blocks, sampled; **0.855, 0.863, 0.859 (0.86–0.87) on 1,000 blocks** |

The rounds on the first 200 blocks alternate the three builds and run under the sampling of
"What the processor counts"; those on 1,000 blocks alternate 8c5f3f7 with 228922a, unsampled.
In the sampled rounds yevm's cycles were 0.957, 0.927 and 0.897 of evm2's for the three
builds, each within 0.007 over its three rounds. Every block of every round matched evm2's
receipts and post-state. The whole-word store is compiled for x86-64 only, so yevm-core's
tests and the EEST state tests were also run on the bench machine, built with its features.

At 6686a22, two other ranges of 300 blocks measured 0.913 (26538000..26538299) and 0.920
(26540000..26540299), one round each, every block matching.

**A second machine** (at 5cbc0ce, which runs 8c5f3f7's code): a 64-bit Arm server with cores of
one kind and no frequency scaling, which also runs a node. `exec-block` was built there with
`-C target-cpu=native`, as on the bench machine (the repository's cargo configuration sets it
for x86-64 Linux only), and run pinned to four cores. First runs, summed, with the median block
in brackets; the two builds alternate:

| Range | 228922a | 5cbc0ce |
|-------|---------|---------|
| 26541000..26541999, the bench machine (from the table above) | 0.912, 0.913 (0.92) | 0.855, 0.863, 0.859 (0.86–0.87) |
| 26541000..26541999, Arm | 0.892, 0.893, 0.894 (0.90) | 0.875, 0.875, 0.875 (0.88) |
| 26547000..26547999, Arm | 0.893, 0.893, 0.893 (0.89) | 0.873, 0.875, 0.874 (0.87) |

Every block of every round matched evm2's receipts and post-state. Two things follow. The
figure does not depend on the range: the two ranges are 0.001 apart on the machine quiet
enough to tell. And it carries to another architecture, less the part written for x86-64:
this round is worth 0.02 on Arm against 0.05, because a stack word is written whole only on
x86-64 with AVX (yevm was further ahead on Arm before the round, at 0.893 against 0.912).
Whether words written in pieces cost the same there has not been measured.

**Against evm2 1.0.0** (at 1f8f34e). evm2 1.0.0 came out on 3 December 2026. Every figure
above is against the evm2 that reth 2.11.0 pins (66687c1, of 10 November), which is 69 commits
older. One of those commits adds a way to dispatch instructions, `match`, and 1.0.0 selects it
on stable Rust for x86-64 and Arm in place of `packed` (its build script: where it measured
faster). On nightly Rust it selects its tail-call backend, as before. reth builds its releases
on stable Rust, and evm2's JIT is off unless a node is started with `--jit`.

reth 2.11.0 does not compile against evm2 1.0.0. `etc/evm2-1.0.0/setup.sh` sets a checkout up
for the comparison: a copy of reth 2.11.0 with the edits reth itself made for the evm2
revisions up to 1.0.0 (three source files), evm2 at v1.0.0, and the one line of yevm-reth's
executor that the same change of evm2's interface asks for. yevm is the same code in every
row. Built with Rust 1.100.1, which evm2 1.0.0 needs, on the bench machine; first runs of
26555000..26555999 (1,000 blocks, 280,131 transactions), summed, with the median block in
brackets; the builds of a set of rounds alternate. The backend is the one each build's evm2
reported selecting.

| evm2 | Rust | evm2's backend | yevm/evm2, first runs |
|------|------|----------------|-----------|
| 66687c1, as in reth 2.11.0 | 1.100.1 | packed | 0.858, 0.861, 0.860 (0.86–0.87) |
| 1.0.0 | 1.100.1 | match | 0.919, 0.913, 0.909 (0.91–0.92) in the rounds of the row above; 0.911, 0.916 (0.91) in those of the row below |
| 1.0.0 | nightly 1.101 (both engines) | tail calls | 0.922, 0.923 (0.93) |

Every block of every run matched evm2's receipts and post-state.

- **evm2 1.0.0 takes about 6% less time than the evm2 of reth 2.11.0** on these blocks (0.86
  against 0.914). How much of that is the new backend and how much the other commits was not
  separated: a build of 1.0.0 with `EVM2_DISPATCH_BACKEND=packed` would tell.
- **yevm is 8.5% ahead of evm2 1.0.0 built as reth builds it,** and 8% ahead of it on nightly
  Rust, where evm2 dispatches by tail calls and yevm is compiled by the same nightly. In the
  rounds that alternate the two, evm2 took 22.8 and 22.9 s with tail calls against 23.5 and
  23.0 s with `match`: its nightly backend is worth 3% at most here.
- **Not measured:** evm2's JIT.

The same on the Arm machine, built there from the pushed commit with the setup script (Rust
1.100.1, and nightly 2026-11-28 for the last row); the same 1,000 blocks, three rounds that
alternate the three builds:

| evm2 | Rust | evm2's backend | yevm/evm2, first runs |
|------|------|----------------|-----------|
| 66687c1, as in reth 2.11.0 | 1.100.1 | packed | 0.865, 0.865, 0.865 (0.87) |
| 1.0.0 | 1.100.1 | match | 0.919, 0.917, 0.917 (0.92) |
| 1.0.0 | nightly (both engines) | tail calls | 0.923, 0.923, 0.923 (0.93) |

Every block matched there too. The two machines agree within 0.005 on every row. evm2 took
13.0 s on `packed`, 12.2 s on `match` and 12.2–12.3 s on tail calls: on Arm its nightly
backend is no faster than `match`.

**Nearly all the history a node keeps,** in one pass on the Arm machine (75e4322, set up the
same way, stable Rust): 26550637..26560301, 9,665 consecutive blocks with 2,958,466
transactions and 293,418 Mgas. Every block's receipts and post-state match evm2 1.0.0's.
yevm's time over evm2's is 0.906 summed (median block 0.91, tenth and ninetieth percentiles
0.87 and 0.95); outside state reads evm2 executed 2,505 Mgas/s and yevm 2,766.

### What paid off

- **Stack words written whole (f9f9934):** the processor's counters showed what no profile had.
  In yevm's interpreter, 28 million loads per 200 blocks were blocked on store forwarding, ten
  times evm2's. A load is served from the store buffer only by one store that covers it. Sums,
  constants and flags come out of general registers and were written limb by limb, or as two
  halves, and the instructions that move words (DUP, SWAP, AND, MSTORE) loaded them whole a
  moment later: each such load waited about a dozen cycles for the stores to reach the cache. A
  stack word is now written as one 32-byte store, which serves whatever reads it next, whole or
  by limbs. Left to itself the compiler writes a vector it put together from two halves as two
  stores, so the vector first passes through an empty assembly block, which hides where it came
  from. Blocked loads in the interpreter fell to 5.8 million and yevm's time by 3%, for the
  least code of any gain on the branch. This is for x86-64 with AVX; elsewhere words are written
  as before.
- **Fused instructions on a list of words (8c5f3f7):** a fused instruction ran its instructions
  one after another on the stack, as the plain ones do. `PUSH1 x; ADD` wrote the constant to the
  stack to read it back and overwrite it, and the checks of gas and stack came out as sixteen
  instructions of flag arithmetic. The instructions of a sequence now expand over a list of the
  words at the top of the stack, which the macro keeps while it expands: PUSH adds a word to the
  list, DUP, SWAP and POP only reorder it, the others replace words by a value in registers, and
  at the end the words that are not where the stack already has them are written, each once. A
  comparison that a conditional jump consumes stays a `bool`, and a destination pushed for a
  jump stays a constant: built as 256-bit words and tested again, they were a blocked load at
  every such jump (the version without this was no faster than its parent). The interpreter
  retires 11% fewer instructions, a tenth fewer of its micro-operations come through the legacy
  decoder, and yevm's time fell by another 3%.
- **Frames kept built, and calls that skip the step (43022ff):** the largest gain since the
  fused instructions, 3% of yevm's time. Entering and leaving frames took 6% of it: the
  executor, the frame's setup, the generic step function and the call instructions. A frame
  that ends now stays built above the live ones, and the next frame at its depth is set up in
  it, keeping its stack, memory and buffers, and its code and jump table too when it is asked
  to run the code it ran last. Plain calls (no value, a callee with code that is no precompile)
  and RETURN, REVERT and STOP are made by `Evm::run` where the fast path stops: all checks
  first, and anything that fails one goes to the generic path untouched, so the two only have
  to agree where the direct one answers. The call's data goes from the caller's memory to the
  frame, and the return data from the frame's memory to the caller, with no buffer between.
  In the profile, calls and frames went from 1.8 times evm2's samples to under them.
- **Measuring first runs (129710c, 67a0f53):** not a speedup, but it changed what counted. The
  fastest-run figure hid the cost of fusing and of cold caches behind later runs, the warm-up
  hid it again, and the two engines' shared library settings and the missing cache on evm2's
  side moved the ratio by a percent or two in either direction (see "First runs").
- **Fused instructions (9b6c098):** mainnet code is cold for the branch predictor. A block
  runs hundreds of contracts a little each, so the indirect jump that dispatches each
  instruction mispredicts often, and that is where the loop's time went: instruction for
  instruction it had been at parity with evm2's. Executing the 79 commonest sequences as one
  instruction each removes about 43% of the dispatches. Together with the loop changes below,
  the interpreter went from parity to about 10% under evm2's (16,276 samples against 18,052 in
  the last profile), which is what pays for yevm's costlier state and frames.
- **Fusing only code that keeps running:** fusing costs about a nanosecond per byte of code,
  and most code a block runs it runs briefly. Fusing every table when it is built charges all
  of that code for a pass over it, in the first pass over a block, which is the only one a
  node makes (and the one a fastest-pass benchmark hides). A table is now fused once the jumps
  taken in its code reach an eighth of the code's length, by when fusing from the start would
  just have repaid itself.
- **The loop's registers:** on x86-64 the compiler kept the gas left and the top of the stack
  in memory for the whole loop (444 loads from the stack frame in the loop's code) because two
  closures borrowed them: the SSTORE gas check and the LOG topics. Giving the closures copies
  brought both back into registers. The rule: nothing in the loop may borrow a hot local.
- **Words read back the way they were written:** a 256-bit load of a word just written as two
  halves or four limbs waits for the stores to leave the store buffer. The loop read such words
  limb by limb where it tested them (is a word zero, are two equal); the instructions that copy
  words still loaded them whole until f9f9934, which writes them whole instead. The same stall,
  in the journal: an undo record was put together on the stack and then copied in wider pieces
  (38dd684); that copy was half of what a cold SLOAD spent in its own function.
- **Small maps (42ce7bb):** the largest gain outside the interpreter, 1.5–2%. The journal's
  maps kept the capacity of the largest transaction they had served, and a hash map's entries
  lie all over its table: the few accounts and slots of a typical transaction, looked up in a
  table of 200 KiB, were never in the processor's cache. This is the "a lookup costs its cache
  misses, not its hash" of the section below, and the misses were ours to remove. Maps are now
  cut back to 32 buckets when a transaction used little of them, and a storage map is handed
  out with an account's first slot, so the same few maps serve one transaction after another.
  The commit got cheaper too, since it walks those maps.
- **The fast path (earlier):** a raw-pointer stack and code padded past its end let the hot
  loop run without bound checks, and PUSH, SWAP and DUP work on registers and 8-byte loads.
  Together with fewer state lookups, this took most of the earlier gain (1.21× → 1.10×).
- **MODEXP:** contracts invert field elements as `base^(p - 2) mod p`. For the six well-known
  256-bit primes (BN254, secp256k1 and secp256r1 fields and orders), yevm now computes the
  inverse with the extended Euclidean algorithm. MODEXP had been about 5% of yevm's time on the
  range, 16 times evm2's; the shortcut cut total execution time by about 3% and brought
  precompiles to parity.
- **Deployed code hashed twice:** yevm hashed new code when it deployed it, and the bytecode
  handed to reth hashed it again. Seeding it with yevm's hash brought keccak to parity.

### What did not

- **Keeping the journal across a block's transactions.** yevm clears its journal per
  transaction and reloads every account and slot it touches through reth's cache, about 3% of
  its time. A version that kept the journal (tracking the accounts each transaction touched,
  for commit and for the per-transaction reset) passed every test, but was no faster and was
  reverted. Hot contracts (tokens, pools) are touched by most transactions, so their storage
  maps grow over the block, and resetting each slot's original value and warmth and scanning
  for changed slots then costs more per transaction than the reloads saved.
- **The same, with epochs.** A second version did the redesign: each slot and account entry
  carries the epoch of the transaction that last touched it, and each account keeps the list
  of slots the current transaction touched, so neither the reset nor commit scans a contract's
  whole storage. It passed every test and matched evm2's post-state in every block, and cut
  loads through reth's cache by 55% for accounts and 25% for slots. It was still no faster
  (profile ratio 1.074 and 1.083 against 1.081 and 1.065 without it): a load that hits reth's
  in-memory cache is cheap, and the epoch checks and larger maps cost about as much. It was not
  committed.
- **Jump tables kept with the account.** `prepare` looked up each frame's jump table by code
  hash, about 1% of yevm's time, mostly a cache miss. Keeping the table in the journal entry
  next to the code passed every test but was slower (profile ratio 1.084 and 1.075 against
  1.061 and 1.066): few frames run an account's code twice in a transaction, and every entry
  grew by 48 bytes.
- **Both together.** With the journal kept across transactions, the table kept with an account
  would be reused by every later transaction calling it. All tests passed, but the profile ratio
  was 1.078 and 1.067 against 1.054 and 1.074: allocation grew with the per-transaction slot
  lists, and frame time did not fall.
- **A block cache under the journal.** The journal stayed per transaction; below it, the
  adapter kept every account and slot the block had read, already converted, and updated it
  with what `commit_in_place` committed (any other write to the overlay cleared it). It replaced
  the `originals` map, and jump tables came from the overlay's code map. All tests passed and
  every block matched evm2's post-state. Loads through reth's cache fell to about 40% (174 to 66
  samples per 10,000 of evm2's), but the new cache's own slot lookups cost as much (18 to 127).
  Measured against a profile of HEAD taken on the idle machine, it first looked even; recorded
  alternately with HEAD it was about 2% slower (1.070 and 1.068 against 1.057 and 1.038). The
  reload cost is the hash lookup itself, not cloning or converting, so a second map in front of
  reth's only adds one.
- **Code that carries its jump table.** With the block cache keeping one `Code` per contract for
  the block, `Code` held its jump table once a frame had found it, so later frames skipped the
  lookup by code hash. Frames got cheaper (`prepare` and the account map about 110 samples per
  10,000 of evm2's), but `Evm::run` got slower by more, both with the bytes behind the `Arc`
  and kept inline: profile ratio 1.100 and 1.126, recorded alternately with HEAD.
- **A smaller `Evm::run`.** `Evm::run` was 109 KB of code: the fast path twice (with and
  without a step limit) and the generic path with every instruction inlined. Moving the counted
  fast path and `step` out of line brought it to 26 KB. All 20 profiled blocks matched, but
  alternating with HEAD the profile ratio was 1.054, 1.042 and 1.071 against 1.051, 1.047 and
  1.041: `Evm::run` lost what `step` and the out-of-line CALL and RETURN functions gained. Code
  size was not costing the loop anything, and the interpreter core measured at parity with
  evm2's (−39 and −74 samples) in the same profiles.
- **A synchronous executor (not built).** The executor is `async` so that yevm can fetch
  missing state; over reth, state never misses. A precise profile attributed by source line
  showed no cost of the async machinery itself: the executor's and `prepare`'s samples were the
  jump-table lookup by code hash (about a quarter), `Arc` reference counts, moving and matching
  call results, and many lines of 1–3 samples. A synchronous executor would keep all of them, so
  it was not built. The lookup was made cheaper instead (82f6e1d).
- **Fewer account lookups per call (830b9f8).** Counting showed yevm asking its journal about
  four times as many account questions as evm2 (see "Account lookups per operation"), most on
  the call path. `State::call_target` now answers warmth, emptiness and code in one lookup, and
  the call instruction hands the code to the new frame. Over the 20 profiled blocks the call
  path's lookups fell from about 279,000 to about 101,000 and every block matched, but time
  against evm2 moved only from 1.048 to 1.044 (100 blocks, three alternating timing rounds
  each), within noise. These are lookups of an account the same instruction has just touched,
  so they hit the cache: about 10 ns or less each, not the 25–45 ns the prediction assumed. It
  was kept because it does strictly less work and shortens the call instructions. The rest of
  the planned state redesign (warmth and original values kept in the account entry, about
  80,000 lookups) would be worth 0.1–0.3% at that cost, and was not done.
- **Four changes that did what they were meant to (after 8c5f3f7).** Each was measured in
  rounds that alternate the builds, on the first 200 blocks, and none moved the time; the
  build without them measured 0.876, 0.861 and 0.883 in the same rounds.
  - *Stack bounds as addresses:* `top` compared with a floor and a ceiling, instead of a depth
    computed from two pointers. 1.5% fewer instructions retired in the interpreter; 0.875,
    0.881, 0.881.
  - *A conditional jump without a branch:* the next instruction selected by a conditional
    move, so that only the dispatch is left to predict. As many mispredicted dispatches as
    before; 0.867, 0.881, 0.885.
  - *Fusing twice as soon* (`REPAID` 16): 2.4% fewer mispredicted dispatches, paid for by the
    fusing; 0.883, 0.881, 0.882.
  - *No tail merging* (`-C llvm-args=-enable-tail-merge=false`), so that every instruction
    ends in a dispatch jump of its own: more mispredicted dispatches, not fewer, and more
    instruction-cache stalls; 0.873 and 0.901 against 0.870 and 0.867.

  The interpreter's time follows its mispredicted dispatches, about 60 cycles of it for each
  in yevm and 65 in evm2, and none of the four removed any to speak of.
- **More fused sequences.** The next 24 by the same greedy choice would remove 5% of the
  dispatches left, 0.2% each, with 24 more handlers in an instruction cache the loop already
  overflows, and the opcode byte has no values left for them.
- **Threaded dispatch through LLVM's tail duplication.** With
  `-C llvm-args=-tail-dup-pred-size=1024 -C llvm-args=-tail-dup-succ-size=1024` LLVM copies the
  dispatch jump into every instruction's handler, which gives each its own predictor entry. It
  does so only once the `match` is fully enumerated (9b6c098), and it was slower: profile ratio
  1.055, 1.036 and 1.037 against 1.020, 1.020 and 1.017 without the flags, on the same sources.
  The flags are not in the build.
- **Fusing a table in several streams.** The pass over the code that finds sequences depends
  on where each instruction starts, so it is one long dependency chain. Splitting the code at
  known instruction starts and scanning the parts in turn was no faster (0.92 against 0.90 ns
  per byte) and was reverted.
- **A fixed small capacity for the journal's maps.** The first version of 42ce7bb cut every
  map back to 32 buckets at each clear. A cache that is cleared once per block and holds the
  block's accounts then regrew its maps every block, 0.6% slower in a benchmark that uses it
  that way. A map is now cut back only when what it held filled less than an eighth of it.
- **Prefetching the jump table (9b4304c), in part.** The slot's read got cheaper by half, the
  table's own read did not: the executor learns the table's address too shortly before the
  frame needs it. Kept for the half.
- **Copies, moves and lookups:** removing double copies, moving instead of cloning, one
  delegation lookup per CALL and a constant-length CALLDATALOAD were each worth less than the
  noise. They were kept since they do strictly less work.
- **Hash functions:** foldhash already folds two 64-bit words per multiply, so hashing a
  32-byte key takes two multiplies. A lookup costs its cache misses, not its hash, and an
  unseeded weaker hash would let contracts choose colliding storage keys. Fewer lookups is
  what helps.

---

## Where the remaining time goes

### On `maxperf`

At 8c5f3f7, over the first runs of 26541800..26541999 after the 800 blocks before them (the
warm-up stands for a node that has been running), on one core:

| Area | evm2 | yevm | yevm − evm2 |
|------|-----:|-----:|-----:|
| Interpreter core | 35837 | 25765 | −10072 |
| Precompiles | 10601 | 10182 | −419 |
| State (caches, maps) | 5514 | 7789 | +2275 |
| Keccak | 2335 | 2322 | −13 |
| memcpy / memcmp | 1723 | 1615 | −108 |
| Tx / block | 1464 | 1539 | +75 |
| Allocation | 1274 | 1308 | +34 |
| Calls / frames | 3056 | 1290 | −1766 |
| Fusing | 11 | 415 | +404 |
| Other | 193 | 9 | −184 |
| **Total** | 62008 | 52234 | −9774 (0.842×; 0.770× of `evm2-nc`'s 67795) |

The same build from a cold start, over the first runs of 26541000..26541199, comes to 50,483
samples against 55,907 (0.903×): its interpreter 26,444 against 34,399, its state 7,279
against 5,021, and 1,351 samples of fusing.

- **Interpreter:** 28% under evm2's in the running node, 23% at the cold start.
- **Signature recovery** is 8,670 samples in both engines, a sixth of yevm's time now.
- **State (+4%)** and **fusing** are where yevm is behind, as before.
- **Tx / block:** the earlier tables counted the harness's own comparison of post-states,
  which is not timed, as "Tx / block" for yevm and as "Other" for evm2. It is left out here,
  and the two are level.

What the processor counts in the same cold-start runs (pipeline slots: there are six a cycle,
and each either retires an operation or is lost):

| Slots | evm2 | yevm | evm2's interpreter | yevm's interpreter |
|-------|-----:|-----:|-----:|-----:|
| Retired | 31% | 26% | 28% | 18% |
| Lost to mispredictions | 27% | 24% | 37% | 36% |
| Left empty by the front end | 27% | 32% | 26% | 36% |
| Not taken by the back end | 16% | 18% | 9% | 10% |
| All, in billions | 65.5 | 58.8 | 41.0 | 31.5 |

- **Dispatch:** yevm's interpreter makes 186 million indirect jumps over the 200 blocks and
  mispredicts 47% of them (88 million); evm2's makes 292 million and mispredicts 37% (107
  million). The fused instructions took out the jumps that were predicted. All told, each
  engine's interpreter spends 60 to 65 cycles per mispredicted dispatch: its time is those,
  and little else. Code that a block runs for the first time in a while has no history in
  the predictor, and neither engine can do anything about that short of dispatching less.
- **Front end:** most of what the front end leaves empty is the refill after a misprediction.
  The rest is yevm's own: 90% of the instructions its interpreter retires are in 20 KiB of
  code (23 KiB before 8c5f3f7), where evm2's are in 5.5 KiB, the instruction cache holds
  32 KiB for everything, and a third of its micro-operations come through the legacy decoder
  (a sixth of evm2's). Every fused sequence is a handler more.
- **Back end:** yevm's interpreter lost 45% more slots here before f9f9934, to the loads
  blocked on store forwarding.

Before that, at 6686a22, over the first runs of 26541000..26541199 (a cold start, so the worst
200 blocks for yevm), on one core:

| Area | evm2 | yevm | yevm − evm2 |
|------|-----:|-----:|-----:|
| Interpreter core | 33421 | 28529 | −4892 |
| Precompiles | 8303 | 7968 | −335 |
| State (caches, maps) | 4863 | 7099 | +2236 |
| Keccak | 2064 | 1939 | −125 |
| Tx / block | 1050 | 1725 | +675 |
| Calls / frames | 1737 | 1199 | −538 |
| memcpy / memcmp | 1525 | 1445 | −80 |
| Fusing | 22 | 1338 | +1316 |
| Allocation | 1046 | 1099 | +53 |
| Other | 391 | 10 | −381 |
| **Total** | 54422 | 52351 | −2071 (0.962×; 0.899× of `evm2-nc`'s 58216) |

Sampled per engine in two more such runs: yevm retires 0.81–0.82 of evm2's instructions and
takes 0.95 of its cycles, with 1.13–1.14 times its last-level cache misses (and 0.92 of its
branch mispredictions, in a run before the bytecode was kept). Its instructions are fewer by
more than its time is: what it loses, it loses to memory, not to work.

- **Interpreter:** 15% under evm2's, from the fused instructions.
- **Calls and frames:** under evm2's since 43022ff (1.8 times evm2's before). evm2's figure
  includes what the wrapper that caches its precompile results costs every call: `evm2-nc`,
  whose wrapper caches nothing, has 1,407 samples here.
- **Precompiles:** signature recovery is 6,300 samples in both, three quarters of the row and
  12% of the total. evm2 spends 390 samples in SHA-256, where yevm's whole precompile
  dispatch (which its SHA-256 is compiled into) takes 220, and yevm's KZG check takes 30% less
  time than c-kzg's; both are small on these blocks.
- **State (+4%):** the journal over the adapter's overlay, as before. The row also holds the
  lookup of a frame's jump table (about 470 samples), one of the places where yevm misses the
  cache outside the interpreter.
- **Fusing (+2.5%):** the cold start; see the next table.
- **Tx / block (+1.2%):** the commit's conversions, and the intrinsic gas computed twice.

The same build over the first runs of the range's last 200 blocks, 26541800..26541999, after
the 800 before them (here the warm-up stands for a node that has been running):

| Area | evm2 | yevm | yevm − evm2 |
|------|-----:|-----:|-----:|
| Interpreter core | 35423 | 28895 | −6528 |
| Precompiles | 10486 | 10191 | −295 |
| State (caches, maps) | 5546 | 7929 | +2383 |
| Keccak | 2289 | 2419 | +130 |
| Tx / block | 1398 | 1901 | +503 |
| Calls / frames | 2923 | 1304 | −1619 |
| memcpy / memcmp | 1836 | 1650 | −186 |
| Fusing | 7 | 422 | +415 |
| Allocation | 1390 | 1392 | +2 |
| Other | 440 | 12 | −428 |
| **Total** | 61738 | 56115 | −5623 (0.909×; 0.821× of `evm2-nc`'s 68357) |

Fusing is down to 0.8% of yevm's samples, and the interpreter is 18% under evm2's. evm2's
calls and frames are 1,100 samples above `evm2-nc`'s here: the price of the precompile cache's
wrapper, which a node pays.

Before that, at 5555f3a, over 20 blocks of 26536000..26536099, six passes each after a warm-up
of 200 blocks (fastest runs, as the figures were then):

| Area | evm2 | yevm | yevm − evm2 |
|------|-----:|-----:|-----:|
| Interpreter core | 18052 | 16276 | −1776 |
| Precompiles | 6658 | 6698 | +40 |
| State (caches, maps) | 3005 | 3659 | +654 |
| Calls / frames | 759 | 1265 | +506 |
| Tx / block | 673 | 1100 | +427 |
| Keccak | 1199 | 1174 | −25 |
| memcpy / memcmp | 826 | 882 | +56 |
| Allocation | 662 | 767 | +105 |
| Fusing | 4 | 353 | +349 |
| Other | 216 | 6 | −210 |
| **Total** | 32054 | 32180 | +126 (1.004×; 0.986× of `evm2-nc`'s 32635) |

- **Interpreter:** ahead by about 10%, from fused instructions.
- **State (+2%):** a storage read still goes through two layers, yevm's journal and then the
  adapter's overlay of reth's state, where evm2's journal is the overlay. A first read of a
  slot costs yevm about twice evm2's.
- **Calls and frames (+1.6%):** a frame is 888 bytes, of which one copy of 800 is left; it
  takes six atomic reference counts (the header, the code and the jump table, up and down);
  and its jump table is found through memory that is not in the cache.
- **Tx / block (+1.3%):** the commit converts yevm's accounts and slots to reth's, and the
  intrinsic gas is computed twice (by the adapter, for evm2's errors, and by yevm).
- **Fusing:** an artifact of profiling the same blocks six times, see "How it is measured".

The earlier profile, at 448b4c9, over 20 blocks of 26523500..26523599, six passes each. evm2's
precompile figure leaves out the one-time load of the KZG trusted setup (about 4,400 samples),
which says nothing about steady-state speed.

| Area | evm2 | yevm | yevm − evm2 |
|------|-----:|-----:|-----:|
| Interpreter core | 13628 | 13819 | +191 |
| Precompiles | ~3630 | 3613 | ~0 |
| State (caches, maps) | 2132 | 2775 | +643 |
| Calls / frames | 566 | 954 | +388 |
| memcpy / memcmp | 669 | 902 | +233 |
| Keccak | 912 | 930 | +18 |
| Tx / block setup | 475 | 560 | +85 |
| Allocation | 515 | 562 | +47 |
| Other | 72 | 83 | +11 |
| **Total** | ~22600 | 24198 | ~+1600 (1.07×) |

- **State (~2.5%):** per-transaction reloads through reth's cache, and more account lookups per
  CALL than evm2 (warmth, delegation, code, size and balance are each a lookup).
- **Calls and frames (~1.7%):** a 712-byte call frame moves out of the async `prepare` and into
  the callstack, and each frame looks up its jump table by code hash.
- **memcpy (~1%):** mostly calldata and memory copies the EVM requires, plus the frame moves.
- **Interpreter (~0.8%):** the loop keeps gas, the stack pointer and the stack base in
  registers, and dispatch is a single indirect jump. evm2's table dispatch (stable Rust, no
  tail calls) is not fundamentally different.

No area has a hotspot left: the gap is spread over dozens of places worth 0.1–0.5% each, below
what the benchmark resolves.

### Account lookups per operation

Counted at e22cbc6 with temporary counters on every `State` method and adapter map, over one
pass of the 20 profiled blocks (4,838 transactions, 40,098 call frames: 16,807 CALL, 15,283
STATICCALL, 7,965 DELEGATECALL). Each call below is one probe of the journal's account map or
of a warmth set.

| Call | Count | Per frame |
|------|------:|----------:|
| `has_acc` | 85,872 | 2.1 |
| `warm_acc` (warmth set) | 58,353 | 1.5 |
| `is_cold_acc` (warmth set) | 47,916 | 1.2 |
| `auth` (delegation) | 43,620 | 1.1 |
| `frame_code` | 40,833 | 1.0 |
| `balance`, `code_size`, `set_value`, `inc_nonce`, `acc` | 73,893 | — |
| Adapter's `originals` map (insert on load, remove at commit) | 47,340 | — |
| **Total** | **~398,000** | |

evm2 does the same work in roughly 90,000, read from its code rather than counted: one
`load_account` per call answers warmth, balance, code with its jump table, hash and emptiness,
and the loaded code goes straight into the new frame; original values live in the account entry.
Storage is even, two lookups per SLOAD or SSTORE in both.

The 310,000 extra lookups at 25–45 ns each come to 8–14 ms of about 370 ms per pass, 2–4% of
yevm's time; 1.5–3% allowing for the estimate on evm2's side. Most of them (about 6.9 per frame
against evm2's 1–2) are on the call path: `has_acc`, `is_cold_acc`, `auth` and `warm_acc` in the
instruction and executor, then `frame_code` in `prepare`.

830b9f8 removed most of the call path's lookups; the gain was about 0.4%, not 1.5–3%, because
these lookups hit the cache (see "What did not").

### By the instruction that took the sample

A profile with precise sampling (`cycles:pp`), grouped by the function executing rather than
by the frames above it, at f841373:

| Leaf | evm2 | yevm | yevm − evm2 |
|------|-----:|-----:|-----:|
| Interpreter and call frames | 13527 | 13989 | +462 |
| State and maps | 1891 | 2501 | +610 |
| Tx / block | 227 | 545 | +318 |
| Allocation and memcpy | 908 | 997 | +89 |
| Precompiles | 3235 | 3118 | −117 |

- Map probes and inserts cost the same in both engines; yevm's extra state time is reloading
  accounts and slots per transaction and the lookups per frame that evm2 avoids by carrying
  them with its bytecode.
- Per frame, yevm looks up the jump table by code hash (a cache miss, about 180 samples),
  clones the code's `Bytes` and the header's `Arc` (about 140), and matches the result of
  `Evm::run` (about 110).
- Allocation and memcpy are near parity, so sharing memory across frames would gain at most
  about 0.4%.

### On `amsterdam`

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

Each step below would close part of the remaining gap. None was taken on the main line, because
each would cost readability, portability or the no-`unsafe` rule, which matter more for yevm
than the last 20%. `maxperf` took the first one; what it has left to try follows the list.

- **Raw-pointer stack, unchecked operand access.**
  - Gain: about 0.05×. It was built and measured (6bee1b4, 1.16×) and then removed.
  - Cost: needs `unsafe` in the hottest loop of the code people read to learn the EVM.
  - On `maxperf`: taken (1a8daa1, ff4027c, ea134dd).
- **Threaded or tail-call dispatch.** Each handler would jump straight to the next handler
  instead of returning to a central `match`.
  - Gain: part of the ~6% interpreter gap, which is mostly dispatch and bound checks.
  - Cost: stable Rust doesn't guarantee tail calls (`become` is unstable), so it needs
    `unsafe`, macros or a very different code shape. The `match` in `dispatch` reads like the
    opcode table it implements.
  - On `maxperf`: tried as tail duplication by LLVM flags, and slower (see "What did not").
    Fused instructions cut the number of dispatches instead (9b6c098).
- **Per-block gas charging.** Charge the static gas of a whole straight-line run of opcodes at
  once, as some interpreters do.
  - Gain: fewer gas checks.
  - Cost: precomputed metadata per code hash, a separate path for out-of-gas inside a run, and
    gas accounting that no longer sits next to each opcode.
  - On `maxperf`: a fused sequence checks the gas of its instructions once (9b6c098), which is
    this for the commonest runs; a sequence that cannot pay is left to the generic path.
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

### On `maxperf`: what to try next

The branch rests at 0.86× on x86-64 and 0.875× on Arm. yevm is ahead by what its interpreter
gains (23–28% fewer samples than evm2's) over what its state loses. This is the list to pick
it up from: what is left, the cheapest to settle first, each with the evidence for it and the
first step that would show whether it pays.

How a change is judged:

- **Time,** as first runs in rounds that alternate with the parent's binary (see "First
  runs"). The bench machine tells 0.01 apart in three rounds. The Arm machine of "A second
  machine" tells 0.002 apart, at 90 seconds a round of 1,000 blocks, so a change worth half a
  percent is seen there first.
- **Counts,** where the time cannot tell (see "What the processor counts"): instructions
  repeat within 0.3%, the other counters within 1–2%.
- **Correctness** before either: the unit tests (the fused instructions are run against the
  generic path, on random programs too), the EEST state and blockchain suites, and every block
  of the range matching evm2's receipts and post-state. New interpreter code is worth one more
  check, bugs injected into it one at a time: for 8c5f3f7 the tests caught 23 of 24, and the
  last was in code nothing reached, which was removed.

The list:

- **Stack words written whole on Arm.**
  - Why: on x86-64 it was worth 3% (f9f9934) and it is compiled only there. The round it
    belongs to is worth 0.02 on Arm against 0.05.
  - First step: read what the compiler emits on aarch64 for a handler that stores a result,
    and for the loads of DUP, SWAP, AND and MSTORE. A register there holds 16 bytes, so a
    word is two stores at best; what must not happen is a 16-byte load over two 8-byte
    stores. If it does, write every word as two 16-byte stores, as `store_word` writes one of
    32 bytes on x86-64, and see whether the limb reads of `limbs!` are still wanted there.
  - Gain: not known. 3% if Arm cores block such loads as x86-64 ones do.
  - Cost: a second body for `store_word`.
- **The four changes that were neither faster nor slower** (in "What did not": stack bounds
  as addresses, a conditional jump without a branch, fusing twice as soon, no tail merging).
  - Why: each stayed inside the bench machine's 0.01, and the Arm machine tells 0.002 apart.
  - First step: rebuild each (they are small, and described there) and run three rounds on
    Arm.
  - Gain: half a percent each at most. What holds on Arm still has to show in the counts on
    x86-64.
- **The loads still blocked.** yevm's interpreter is left with 5.8 million per 200 blocks;
  evm2's has 2.7 million.
  - First step: sample `ld_blocks.store_forward` by handler again and read the handlers at
    the top.
  - Gain: 0.4% at most, by what the first 22 million were worth.
- **Less code in the loop.**
  - Why: yevm's interpreter leaves 36% of its pipeline slots empty at the front end, evm2's
    26%. 90% of its instructions are in 20 KiB of code against 5.5 KiB, and a third of its
    micro-operations come through the legacy decoder against a sixth.
  - First step: disassemble the handlers and see what repeats in them (each one's exits for
    out of gas and stack errors, the slow half of memory expansion). Move what repeats out of
    line, once, and count `idq.mite_uops` and `icache_data.stalls` in the interpreter. Handlers
    that share their tails by design, rather than where the compiler finds them equal, come
    after that.
  - Gain: the ten points are 5% of all of yevm's slots, and most empty slots are the refill
    after a misprediction, so less than that.
  - Cost: handlers written for size as well as for speed.
- **Fewer dispatches, by translating code further.**
  - Why: the interpreter's time is its mispredicted dispatches (see "Where the remaining time
    goes"): 88 million per 200 blocks, 47% of its indirect jumps, about 60 cycles each, on
    code the predictor has not seen lately. Changes that leave their number alone no longer
    show, and fused sequences are at the end of what they give: the next 24 remove 5% of the
    dispatches left, and the opcode byte has no values left for them.
  - What: code translated further than byte for byte, once per code hash. Operands are
    resolved, and the stack moves (PUSH, DUP, SWAP, POP) are folded into the instructions
    that use the words, so that only the instructions that compute are dispatched.
  - First step: before building any of it, count what share of the dispatches left after
    fusing are stack moves, over the same 200 blocks. That share is the ceiling.
  - Cost: the largest on this list. Time to translate at a cold start (fusing is already 2.7%
    of the first 200 blocks), memory per contract, and a second form of the code to keep
    equal to the first.
- **One state layer.**
  - Why: about 4% of yevm's time over evm2's. yevm's journal sits on the adapter's overlay of
    reth's state: an account or slot is looked up in both, and converted between them, once
    per transaction that touches it.
  - What: the designs tried so far kept both layers and none paid (see "What did not"). What
    is left is the adapter implementing yevm's state on the overlay's own maps, without the
    journal's.
  - Gain: the 4% at most. "Account lookups per operation" has the counts to size it by.
- **Fusing at a cold start.** 2.7% of yevm's time over the first 200 blocks after a start,
  0.8% after 800; a node pays it once. Fusing only the code that ran, block by block, would
  need a jump table that changes under the frames that share it, and a way to keep an
  undefined opcode of the contract from being taken for a fused one in the part not yet
  fused.
- **Calls with value, creations and calls to precompiles** still go through the generic step.
  First step: count how many of a range's calls they are.
- **Intrinsic gas once.** About 0.2%; the adapter would have to hand yevm its count of zero
  calldata bytes, or take yevm's.
- **The whole binary's layout.** Both engines lose about 6% of their cycles to instruction
  TLB misses, and 5–7% to instruction-cache misses, half of them outside their loops: hot
  functions lie scattered over a binary of hundreds of megabytes. Profile-guided layout, or
  huge pages for the code, would help both, and a node either way; it moves the ratio only if
  it helps one more, which was not measured. First step: a profile-guided build from a run of
  the range, with both engines measured.
- **`target-cpu=native` for Arm Linux.** The cargo configuration sets it for x86-64 Linux and
  for macOS on Arm; the Arm figures here had it passed by hand. What a build without it loses
  there was not measured.
- **Signature recovery** is an eighth to a sixth of yevm's time, and as many samples in evm2:
  the same library (libsecp256k1's recovery, for the ECRECOVER precompile). Neither gains on
  the other there, so it does not move the ratio, and nothing else is as large: a faster
  recovery would be the largest single step left for a node on either engine.

Not to be tried again without a new reason: what is under "What did not", and above all more
fused sequences, threaded dispatch by tail duplication, and a journal kept across a block's
transactions.

The earlier list:

- ~~A journal kept across a block's transactions.~~ Tried twice, no gain (see "What did not").
- **Call frames that do not move.** Frames are built in place (f841373), and a CALL loads its
  target once (830b9f8); together worth about 2%.
- ~~An account entry that carries warmth and original values.~~ Counted, then measured on the
  call path: hot lookups are too cheap for it to pay (see "What did not").
- **Jump tables kept with the code.**
  - Gain: about 0.5%, the per-frame lookup by code hash.
  - Cost: `Code` would carry its analysis, as evm2's bytecode does, and every code path that
    builds or replaces code would have to keep the two together.
