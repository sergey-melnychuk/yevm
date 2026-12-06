//! A silt store held at a block behind the feed (the `sim-bench` example's side A).
//!
//! A consumer that follows the head applies every frame as it comes. One that compares
//! against state a datadir can read holds its store back at that state's block, minutes
//! behind: diffs past the block wait. A reorg notice must not wait with them. It says that
//! diffs already sent are off the chain, and the feed sends it after them, so a store that
//! stops reading once it has reached its block can stop on a dropped one: the notice is the
//! next frame, unread. [`Held`] takes frames in the order the feed sent them and acts on a
//! notice at once, on the diffs still waiting as well as on the store.

use std::collections::VecDeque;
use std::sync::Arc;

use silt_cache::DEFAULT_EVICT_AFTER_BLOCKS;
use silt_cache::client::{Continuity, continuity};
use silt_cache::store::Store;
use silt_wire::{BlockDiff, Word};

/// A frame of silt's feed that changes what the store holds.
#[derive(Debug)]
pub enum Fed {
    Diff(Box<BlockDiff>),
    /// The blocks above `(number, hash)` are off the chain; the new side follows as diffs.
    Reorg(u64, Word),
    /// The feed can't serve from where the subscriber asked.
    Gap,
}

/// Something that cost the store what it held, for the caller to report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// The diff ending at this block did not continue the store's chain.
    Break(u64),
    /// A reorg to this block that the store's journal could not undo.
    Reorg(u64),
    Gap,
}

impl std::fmt::Display for Dropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Break(number) => write!(f, "break at {number}: store dropped to cold"),
            Self::Reorg(number) => {
                write!(
                    f,
                    "reorg to {number}: can't roll back; store dropped to cold"
                )
            }
            Self::Gap => write!(f, "gap: store dropped to cold"),
        }
    }
}

/// A store and the diffs waiting for it.
pub struct Held {
    store: Arc<Store>,
    waiting: VecDeque<BlockDiff>,
}

impl Held {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            waiting: VecDeque::new(),
        }
    }

    /// Diffs taken and not yet applied.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Takes the feed's next frame. A diff waits for [`Self::advance`]; a reorg notice drops
    /// the diffs above its fork, the waiting ones and, by rolling the store back, the applied.
    pub fn take(&mut self, frame: Fed) -> Option<Dropped> {
        match frame {
            Fed::Diff(diff) => {
                self.waiting.push_back(*diff);
                None
            }
            Fed::Reorg(number, hash) => {
                self.waiting.retain(|diff| diff.number <= number);
                match self.store.tip() {
                    // Held below the fork: nothing applied is off the chain.
                    Some((tip, _)) if tip < number => None,
                    None => None,
                    Some(_) if self.store.rollback(number, hash) => None,
                    Some(_) => {
                        self.store.clear();
                        Some(Dropped::Reorg(number))
                    }
                }
            }
            Fed::Gap => {
                self.store.clear();
                Some(Dropped::Gap)
            }
        }
    }

    /// Applies the waiting diffs up to block `to`; later ones keep waiting.
    pub fn advance(&mut self, to: u64) -> Vec<Dropped> {
        let mut dropped = Vec::new();
        while self.waiting.front().is_some_and(|diff| diff.number <= to) {
            let diff = self.waiting.pop_front().expect("front");
            match continuity(&self.store, &diff) {
                Continuity::Stale => {}
                Continuity::Break => {
                    dropped.push(Dropped::Break(diff.number));
                    self.store.clear();
                    self.store.apply(&diff);
                }
                Continuity::Extends | Continuity::Overlaps => self.store.apply(&diff),
            }
            if diff.number.is_multiple_of(8) {
                self.store.evict(diff.number, DEFAULT_EVICT_AFTER_BLOCKS);
            }
        }
        dropped
    }
}

#[cfg(test)]
mod tests {
    use silt_wire::HeadLite;

    use super::*;

    const SLOT: (silt_wire::Addr, Word) = ([7; 20], [1; 32]);

    /// Block `number` with hash `[hash; 32]` on `[parent; 32]`, writing `hash` to one slot.
    fn diff(number: u64, hash: u8, parent: u8) -> Fed {
        Fed::Diff(Box::new(BlockDiff {
            span_start: number,
            number,
            hash: [hash; 32],
            parent_hash: [parent; 32],
            heads: vec![HeadLite {
                number,
                hash: [hash; 32],
                parent_hash: [parent; 32],
                timestamp: number * 12,
                basefee: [0; 32],
                gas_limit: 30_000_000,
                coinbase: [0; 20],
                prevrandao: [0; 32],
            }],
            accounts: vec![],
            storage: vec![(SLOT.0, SLOT.1, [hash; 32])],
            code: vec![],
            receipts: vec![],
            read_accounts: vec![],
            read_storage: vec![],
        }))
    }

    /// Blocks 1..=3, then block 4 as `0xbb`, replaced by `0xcc`, then block 5.
    fn feed() -> Vec<Fed> {
        vec![
            diff(1, 1, 0),
            diff(2, 2, 1),
            diff(3, 3, 2),
            diff(4, 0xbb, 3),
            Fed::Reorg(3, [3; 32]),
            diff(4, 0xcc, 3),
            diff(5, 5, 0xcc),
        ]
    }

    fn slot(held: &Held) -> Option<Word> {
        held.store.slot(&SLOT.0, &SLOT.1, 0)
    }

    /// The case that stopped a run: the store is held at the height of a block that was
    /// replaced, and everything the feed sent is there to take before it advances.
    #[test]
    fn held_at_the_height_of_a_replaced_block_it_has_the_block_that_stayed() {
        let mut held = Held::new(Arc::new(Store::new(16)));
        for frame in feed() {
            assert_eq!(held.take(frame), None);
        }
        assert_eq!(held.advance(4), vec![]);
        assert_eq!(held.store.tip(), Some((4, [0xcc; 32])));
        assert_eq!(slot(&held), Some([0xcc; 32]));
        assert_eq!(held.waiting(), 1);
        assert_eq!(held.advance(5), vec![]);
        assert_eq!(held.store.tip(), Some((5, [5; 32])));
    }

    /// The notice comes after the store has applied the block it drops: rolled back.
    #[test]
    fn a_notice_for_a_block_already_applied_rolls_the_store_back() {
        let mut held = Held::new(Arc::new(Store::new(16)));
        let mut feed = feed().into_iter();
        for frame in feed.by_ref().take(4) {
            held.take(frame);
        }
        held.advance(4);
        assert_eq!(held.store.tip(), Some((4, [0xbb; 32])));
        assert_eq!(slot(&held), Some([0xbb; 32]));

        for frame in feed {
            assert_eq!(held.take(frame), None);
        }
        assert_eq!(held.store.tip(), Some((3, [3; 32])));
        assert_eq!(slot(&held), Some([3; 32]));
        assert_eq!(held.advance(4), vec![]);
        assert_eq!(held.store.tip(), Some((4, [0xcc; 32])));
        assert_eq!(slot(&held), Some([0xcc; 32]));
    }

    /// The store is held below the fork: only waiting diffs go, nothing is dropped to cold.
    #[test]
    fn a_notice_above_the_store_only_drops_waiting_diffs() {
        let mut held = Held::new(Arc::new(Store::new(16)));
        let mut feed = feed().into_iter();
        for frame in feed.by_ref().take(4) {
            held.take(frame);
        }
        held.advance(2);
        assert_eq!(held.waiting(), 2);
        assert_eq!(held.take(feed.next().expect("the notice")), None);
        assert_eq!(held.waiting(), 1);
        assert_eq!(held.store.tip(), Some((2, [2; 32])));
        for frame in feed {
            held.take(frame);
        }
        assert_eq!(held.advance(5), vec![]);
        assert_eq!(held.store.tip(), Some((5, [5; 32])));
        assert_eq!(slot(&held), Some([5; 32]));
    }

    /// A reorg deeper than the journal: the store is dropped, and says so.
    #[test]
    fn a_reorg_the_journal_cannot_undo_drops_the_store() {
        let mut held = Held::new(Arc::new(Store::with_reorg_depth(16, 1)));
        for frame in [diff(1, 1, 0), diff(2, 2, 1), diff(3, 3, 2)] {
            held.take(frame);
        }
        held.advance(3);
        assert_eq!(held.take(Fed::Reorg(1, [1; 32])), Some(Dropped::Reorg(1)));
        assert_eq!(held.store.tip(), None);
        // The new side seeds it again.
        held.take(diff(2, 0x22, 1));
        assert_eq!(held.advance(2), vec![]);
        assert_eq!(held.store.tip(), Some((2, [0x22; 32])));
    }
}
