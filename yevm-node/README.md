# yevm-node — yevm and silt together

`yevm-reth` is yevm as a reth executor and has no silt in its tree.
[silt](https://github.com/sergey-melnychuk/silt) extends a reth node with a state-diff feed,
binary lookups and proofs, and has no yevm in its tree. Both go through reth's public API. This
crate is where they meet, and the only one in the workspace that depends on silt.

| Bin | What |
|---|---|
| `yevm-node` | yevm-reth's `node` (reth with yevm as its executor) with silt installed: the feed, lookups and proofs, `silt_multiproof`, read touches, publishing at execution, and optionally pending read touches and the in-node simulation baseline |
| `sim-bench` | simulation latency on silt's cache against reth's database opened read-only, on the same transactions and state |
| `silt-sim` | the silt side alone, at the head; pairs with the node's simulation baseline |
| `silt-replay` | every transaction of each new block run with yevm on silt's cache and checked against the node's receipts |

Each bin's module docs give its flags. The library holds what they share: `SiltChain` (a silt
cache as yevm's `Chain`), `sim` (the timed workload), `pending` (the pool worker) and
`SiltYevmExecutorBuilder` (yevm's EVM configuration inside silt's read-recording wrapper).

```
cargo build -p yevm-node --profile maxperf --bin yevm-node
cargo build -p yevm-node --profile eest --bin sim-bench
```

## Moving the silt pin

`silt-node`, `silt-cache` and `silt-wire` are pinned to one silt rev in `Cargo.toml`. silt-node
must build against the reth rev this workspace pins, and silt sets its own reth pin, so the two
move together: bump reth in silt first, then set the new reth rev in `yevm-reth/Cargo.toml` and
here (and re-sync the workspace `[patch]` sections, see yevm-reth's README), and the new silt rev
here.
