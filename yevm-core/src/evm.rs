use std::{
    cell::RefCell,
    hint::cold_path,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use crate::call::Head;
use crate::trace::{Event, Step};
use serde::{Deserialize, Serialize};
use yevm_base::math::{U256, lift};

use crate::{
    Acc, Call, Int, Result,
    misc::prefetch,
    ops,
    state::{Code, State},
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum HaltReason {
    OutOfGas,
    OutOfMemory,
    BadCopyRange,
    BadJump(usize),
    BadOpcode(u8),
    NonStatic,
    StackUnderflow,
    StackOverflow,
    GasBelowStipend,
    /// The transaction's sender cannot pay its value (only when the host skips the balance
    /// check, as `eth_call` does); the transaction fails without executing.
    OutOfFunds,
    /// A top-level create targets an address that already has a nonce or code.
    CreateCollision,
    /// A create returned code larger than the EIP-170 limit.
    CodeSizeLimit,
    /// A create returned code starting with `0xEF` (EIP-3541).
    InvalidCodePrefix,
    /// A precompile called by the transaction failed.
    PrecompileFailure,
}

#[derive(Debug)]
pub enum Fetch {
    Code(Acc),
    Nonce(Acc),
    Balance(Acc),
    Account(Acc),
    BlockHash(u64),
    StateCell(Acc, Int),
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub enum CallMode {
    Call(usize, usize),
    Static(usize, usize),
    Delegate(usize, usize),
    CallCode(usize, usize),
    Create(Acc),
    Create2(Acc),
}

impl CallMode {
    pub fn target(&self) -> Option<(usize, usize)> {
        match self {
            Self::Call(offset, size) => Some((*offset, *size)),
            Self::Static(offset, size) => Some((*offset, *size)),
            Self::Delegate(offset, size) => Some((*offset, *size)),
            Self::CallCode(offset, size) => Some((*offset, *size)),
            _ => None,
        }
    }

    pub fn created(&self) -> Option<Acc> {
        match self {
            Self::Create(acc) => Some(*acc),
            Self::Create2(acc) => Some(*acc),
            _ => None,
        }
    }
}

/// Result of [`Evm::fast_run`].
enum Fast {
    /// An instruction halted the frame.
    Halt(HaltReason),
    /// The step limit was reached.
    Limit,
    /// The next instruction must go through [`Evm::step`].
    Generic,
    /// Like [`Fast::Generic`], at a STOP or SELFDESTRUCT: a separate variant only so that these
    /// two get their own arms, the opcode `match` then spans every byte, and its jump table needs
    /// no range check.
    Edge,
}

/// The fused instructions: sequences of instructions that [`Evm::fast_run`] executes as one, with
/// one dispatch and one check of gas and stack for the whole sequence. Each entry is the opcode
/// that stands for the sequence (undefined in the EVM), the instructions whose gas is known up
/// front (up to and including the first memory access), and those after them.
///
/// Invokes `$callback` with the table, after any `$arg`s in brackets.
macro_rules! fused_table {
    ($callback:ident $(, $arg:tt)*) => {
        $callback! {
            [$($arg),*]
            // Jumps to a destination in the code.
            (0xA5, [PUSH2, JUMP], []),
            (0xA6, [PUSH2, JUMPI], []),
            (0xA7, [ISZERO, PUSH2, JUMPI], []),
            (0xA8, [EQ, PUSH2, JUMPI], []),
            (0xA9, [LT, PUSH2, JUMPI], []),
            (0xAA, [GT, PUSH2, JUMPI], []),
            (0xAB, [SLT, PUSH2, JUMPI], []),
            (0xAC, [LT, ISZERO, PUSH2, JUMPI], []),
            (0xAD, [GT, ISZERO, PUSH2, JUMPI], []),
            (0xAE, [SLT, ISZERO, PUSH2, JUMPI], []),
            (0xAF, [DUP1, PUSH4, EQ, PUSH2, JUMPI], []),
            (0xB0, [DUP1, PUSH4, GT, PUSH2, JUMPI], []),
            (0xB1, [DUP1, ISZERO, PUSH2, JUMPI], []),
            (0xB2, [DUP2, EQ, PUSH2, JUMPI], []),
            (0xB3, [DUP2, LT, PUSH2, JUMPI], []),
            (0xB4, [DUP2, LT, ISZERO, PUSH2, JUMPI], []),
            (0xB5, [PUSH2, PUSH2, JUMP], []),
            (0xB6, [PUSH2, DUP2, PUSH2, JUMP], []),
            (0xB7, [SWAP2, SWAP1, PUSH2, JUMP], []),
            // Jumps to a destination on the stack: returns from internal functions.
            (0xB8, [SWAP1, JUMP], []),
            (0xB9, [POP, JUMP], []),
            (0xBA, [POP, POP, JUMP], []),
            (0xBB, [POP, POP, POP, JUMP], []),
            (0xBC, [SWAP1, POP, JUMP], []),
            (0xBD, [SWAP2, POP, POP, JUMP], []),
            (0xBE, [SWAP2, SWAP1, POP, JUMP], []),
            (0xBF, [SWAP3, SWAP2, POP, POP, JUMP], []),
            (0xC0, [SWAP4, SWAP3, POP, POP, POP, JUMP], []),
            // Stack moves.
            (0xC1, [POP, POP], []),
            (0xC2, [POP, POP, POP], []),
            (0xC3, [POP, POP, POP, POP], []),
            (0xC4, [POP, PUSH1], []),
            (0xC5, [SWAP1, POP], []),
            (0xC6, [SWAP2, POP], []),
            (0xC7, [SWAP3, POP], []),
            (0xC8, [SWAP2, POP, POP], []),
            (0xC9, [SWAP1, DUP2], []),
            (0xCA, [SWAP1, PUSH2], []),
            (0xCB, [SWAP2, SWAP1], []),
            (0xCC, [SWAP4, SWAP3], []),
            (0xCD, [DUP1, DUP3], []),
            (0xCE, [DUP3, DUP3], []),
            (0xCF, [PUSH1, PUSH1], []),
            (0xD0, [PUSH1, DUP1], []),
            (0xD1, [PUSH1, DUP2], []),
            (0xD2, [PUSH1, DUP3], []),
            (0xD3, [PUSH1, SWAP1], []),
            (0xD4, [PUSH1, SWAP1, DUP2], []),
            (0xD5, [PUSH2, PUSH2], []),
            (0xD6, [PUSH2, DUP2], []),
            (0xD7, [PUSH2, DUP3], []),
            (0xD8, [PUSH2, SWAP1], []),
            // Arithmetic on a constant or a copied word.
            (0xD9, [PUSH1, ADD], []),
            (0xDA, [PUSH1, AND], []),
            (0xDB, [PUSH1, SHL], []),
            (0xDC, [PUSH1, SHR], []),
            (0xDD, [PUSH1, DUP2, ADD], []),
            (0xDE, [PUSH1, DUP3, ADD], []),
            (0xDF, [PUSH1, PUSH1, PUSH1, SHL, SUB], []),
            (0xE0, [PUSH1, PUSH1, PUSH1, SHL, SUB, AND], []),
            (0xE1, [PUSH4, AND], []),
            (0xE2, [PUSH20, AND], []),
            (0xE3, [DUP2, ADD], []),
            (0xE4, [DUP3, ADD], []),
            (0xE5, [DUP4, ADD], []),
            (0xE9, [DUP5, ADD], []),
            (0xEA, [DUP6, ADD], []),
            (0xEB, [DUP2, LT], []),
            (0xEC, [DUP2, AND], []),
            (0xED, [SWAP2, ADD], []),
            (0xEE, [ISZERO, ISZERO], []),
            // Memory: the instructions after the access charge their own gas.
            (0xEF, [PUSH1, MLOAD], []),
            (0x21, [PUSH2, MLOAD], []),
            (0x22, [PUSH1, MSTORE], []),
            (0x23, [PUSH1, MSTORE], [PUSH1]),
            (0x24, [DUP2, MSTORE], []),
            (0x25, [DUP2, MSTORE], [PUSH1, ADD]),
            (0x26, [MSTORE], [PUSH1]),
            (0x27, [MSTORE], [PUSH1, ADD]),
            (0x28, [PUSH1, SWAP1, DUP2, MSTORE], [PUSH1]),
            (0x29, [PUSH1, MSTORE], [PUSH1, SWAP1]),
            (0x2A, [SWAP1, DUP2, MSTORE], [PUSH1, ADD]),
            (0x2B, [SWAP1, DUP2, MSTORE], [PUSH1, ADD, PUSH1]),
            (0x2C, [PUSH20, AND, DUP2, MSTORE], [PUSH1, ADD]),
            (0x2D, [PUSH1, MLOAD], [DUP1]),
            // More jumps, stack moves and arithmetic.
            (0x2E, [SUB, PUSH2, JUMPI], []),
            (0x2F, [SUB, SLT, ISZERO, PUSH2, JUMPI], []),
            (0x4C, [DUP2, AND, DUP2, EQ, PUSH2, JUMPI], []),
            (0x4D, [ISZERO, ISZERO, ISZERO, PUSH2, JUMPI], []),
            (0x4E, [PUSH2, DUP4], []),
            (0x4F, [PUSH2, PUSH1], []),
            (0xF6, [SWAP1, SWAP2], []),
            (0xF7, [SUB, SWAP1], []),
            (0xF8, [DUP7, ADD], []),
            (0xF9, [PUSH1, NOT], []),
            (0xFB, [PUSH1, MUL], []),
            (0xFC, [DUP1, CALLDATALOAD], []),
            (0x1F, [PUSH1, CALLDATALOAD], []),
            // Arithmetic modulo a constant, as hash functions written out round by round have
            // it: thousands of instructions without a jump.
            (0x0C, [ADDMOD, DUP4, SWAP1, DUP2], []),
            (0x0D, [DUP1, DUP3, DUP1, MULMOD, DUP1, MULMOD], []),
            (0x0E, [MULMOD, DUP4, SWAP2], []),
            (0x0F, [ADDMOD, SWAP1, DUP3, DUP3], []),
        }
    };
}

/// Fused instructions, see [`fused_table`].
///
/// [`fuse`] writes a fused opcode over the first opcode of each sequence in the copy of the code
/// the fast path reads, and leaves the other bytes as they are. Execution that enters the
/// sequence at a later instruction (a jump to a `JUMPDEST` inside it, or the generic path having
/// run its first instruction) finds the plain instructions there, or a shorter sequence.
mod fused {
    /// The opcodes of the instructions that can be fused.
    pub(super) mod ops {
        pub const ADD: u8 = 0x01;
        pub const MUL: u8 = 0x02;
        pub const SUB: u8 = 0x03;
        pub const ADDMOD: u8 = 0x08;
        pub const MULMOD: u8 = 0x09;
        pub const LT: u8 = 0x10;
        pub const GT: u8 = 0x11;
        pub const SLT: u8 = 0x12;
        pub const EQ: u8 = 0x14;
        pub const ISZERO: u8 = 0x15;
        pub const AND: u8 = 0x16;
        pub const NOT: u8 = 0x19;
        pub const SHL: u8 = 0x1B;
        pub const SHR: u8 = 0x1C;
        pub const CALLDATALOAD: u8 = 0x35;
        pub const POP: u8 = 0x50;
        pub const MLOAD: u8 = 0x51;
        pub const MSTORE: u8 = 0x52;
        pub const JUMP: u8 = 0x56;
        pub const JUMPI: u8 = 0x57;
        pub const PUSH1: u8 = 0x60;
        pub const PUSH2: u8 = 0x61;
        pub const PUSH4: u8 = 0x63;
        pub const PUSH20: u8 = 0x73;
        pub const PUSH32: u8 = 0x7F;
        pub const DUP1: u8 = 0x80;
        pub const DUP2: u8 = 0x81;
        pub const DUP3: u8 = 0x82;
        pub const DUP4: u8 = 0x83;
        pub const DUP5: u8 = 0x84;
        pub const DUP6: u8 = 0x85;
        pub const DUP7: u8 = 0x86;
        pub const DUP16: u8 = 0x8F;
        pub const SWAP1: u8 = 0x90;
        pub const SWAP2: u8 = 0x91;
        pub const SWAP3: u8 = 0x92;
        pub const SWAP4: u8 = 0x93;
        pub const SWAP16: u8 = 0x9F;
    }
    use ops::*;

    const INVALID: u8 = 0xFE;

    /// What a fused instruction needs before it runs, see [`req`].
    pub(super) struct Req {
        /// The static gas of the instructions whose gas is charged up front.
        pub gas: i64,
        /// The words the stack must hold.
        pub operands: usize,
        /// The number of instructions, and of those charged up front.
        pub count: u64,
        pub counted: u64,
        /// The words the stack is higher by afterwards.
        pub net: isize,
        /// The most words the stack may hold above the operands: the stack limit less the
        /// operands and the words the stack grows by at its deepest point.
        pub span: usize,
    }

    /// The bytes an instruction takes: its opcode and PUSH data.
    const fn size(op: u8) -> usize {
        if op >= PUSH1 && op <= PUSH32 {
            (op - PUSH1) as usize + 2
        } else {
            1
        }
    }

    /// The static gas of an instruction that can be fused.
    pub(super) const fn static_gas(op: u8) -> i64 {
        effect(op).2
    }

    /// The words an instruction needs on the stack, the change of the stack's height, and the
    /// static gas, as [`Evm::fast_run`] has them for the plain instruction.
    const fn effect(op: u8) -> (isize, isize, i64) {
        match op {
            PUSH1..=PUSH32 => (0, 1, 3),
            DUP1..=DUP16 => ((op - DUP1) as isize + 1, 1, 3),
            SWAP1..=SWAP16 => ((op - SWAP1) as isize + 2, 0, 3),
            POP => (1, -1, 2),
            ADD | SUB | LT | GT | SLT | EQ | AND | SHL | SHR => (2, -1, 3),
            MUL => (2, -1, 5),
            ADDMOD | MULMOD => (3, -2, 8),
            ISZERO | NOT | MLOAD | CALLDATALOAD => (1, 0, 3),
            MSTORE => (2, -2, 3),
            JUMP => (1, -1, 8),
            JUMPI => (2, -2, 10),
            _ => panic!("instruction cannot be fused"),
        }
    }

    /// The requirements of the sequence `first` then `rest`: `first` holds the instructions
    /// whose gas is charged up front, so only its last may access memory (and add a cost known
    /// only then); a jump ends the sequence.
    pub(super) const fn req(first: &[u8], rest: &[u8]) -> Req {
        let (mut gas, mut operands, mut room, mut height) = (0, 0, 0, 0isize);
        let total = first.len() + rest.len();
        let mut i = 0;
        while i < total {
            let op = if i < first.len() {
                first[i]
            } else {
                rest[i - first.len()]
            };
            assert!(
                !matches!(op, MLOAD | MSTORE) || i + 1 >= first.len(),
                "gas is known up front only up to the first memory access"
            );
            assert!(
                !matches!(op, JUMP | JUMPI) || i + 1 == total,
                "a jump ends the sequence"
            );
            let (needs, change, cost) = effect(op);
            if i < first.len() {
                gas += cost;
            }
            if needs - height > operands {
                operands = needs - height;
            }
            // Instructions that add a word check the stack limit before they push.
            if change == 1 && height + 1 > room {
                room = height + 1;
            }
            height += change;
            i += 1;
        }
        assert!(!first.is_empty() && total >= 2);
        Req {
            gas,
            operands: operands as usize,
            count: total as u64,
            counted: first.len() as u64,
            net: height,
            span: super::Evm::STACK_SIZE_LIMIT - (room + operands) as usize,
        }
    }

    macro_rules! patterns {
        ([] $(($code:literal, [$($first:ident),*], [$($rest:ident),*])),* $(,)?) => {
            /// Each fused opcode with the opcodes of its sequence.
            pub(super) const PATTERNS: &[(u8, &[u8])] = &[
                $(($code, &[$($first,)* $($rest,)*])),*
            ];
        };
    }
    fused_table!(patterns);

    const NONE: u8 = u8::MAX;

    /// The indices in [`PATTERNS`] ordered by first opcode, then second, then longest first, so
    /// that the sequences sharing their first two opcodes are together and the longest match
    /// is found first.
    const ORDER: [u8; PATTERNS.len()] = {
        const fn before(a: &[u8], b: &[u8]) -> bool {
            if a[0] != b[0] {
                a[0] < b[0]
            } else if a[1] != b[1] {
                a[1] < b[1]
            } else {
                a.len() > b.len()
            }
        }
        assert!(PATTERNS.len() < NONE as usize);
        let mut order = [0u8; PATTERNS.len()];
        let mut i = 0;
        while i < order.len() {
            order[i] = i as u8;
            i += 1;
        }
        // Insertion sort.
        let mut i = 1;
        while i < order.len() {
            let mut j = i;
            while j > 0
                && before(
                    PATTERNS[order[j] as usize].1,
                    PATTERNS[order[j - 1] as usize].1,
                )
            {
                let swap = order[j];
                order[j] = order[j - 1];
                order[j - 1] = swap;
                j -= 1;
            }
            i += 1;
        }
        order
    };

    /// More than the number of opcodes that start a sequence.
    const ROWS: usize = 32;

    /// For an opcode that starts a sequence, its row in [`SECOND`]; `NONE` for the others, which
    /// [`fuse`] then passes with one lookup.
    const FIRST: [u8; 256] = INDEX.0;

    /// For a first opcode's row and a second opcode, where in [`ORDER`] the sequences starting
    /// with the two are, and how many.
    const SECOND: [[(u8, u8); 256]; ROWS] = INDEX.1;

    const INDEX: ([u8; 256], [[(u8, u8); 256]; ROWS]) = {
        let mut first = [NONE; 256];
        let mut second = [[(0u8, 0u8); 256]; ROWS];
        let mut rows = 0;
        let mut at = 0;
        while at < ORDER.len() {
            let pattern = PATTERNS[ORDER[at] as usize].1;
            if first[pattern[0] as usize] == NONE {
                assert!(rows < ROWS, "too many opcodes start a sequence");
                first[pattern[0] as usize] = rows as u8;
                rows += 1;
            }
            let entry = &mut second[first[pattern[0] as usize] as usize][pattern[1] as usize];
            if entry.1 == 0 {
                entry.0 = at as u8;
            }
            entry.1 += 1;
            at += 1;
        }
        (first, second)
    };

    /// Whether each byte is a fused opcode.
    const FUSED: [bool; 256] = {
        let mut fused = [false; 256];
        let mut index = 0;
        while index < PATTERNS.len() {
            let (code, pattern) = PATTERNS[index];
            assert!(!fused[code as usize], "a fused opcode is used twice");
            fused[code as usize] = true;
            // `Evm::fast_run` reads a fused instruction's bytes without bound checks, which the
            // padding after the code covers.
            let (mut length, mut i) = (0, 0);
            while i < pattern.len() {
                length += size(pattern[i]);
                i += 1;
            }
            assert!(length <= super::JumpTable::PADDING);
            index += 1;
        }
        fused
    };

    /// [`size`] of each opcode, for [`fuse`]: a lookup instead of a branch in its loop.
    const SIZE: [u8; 256] = {
        let mut sizes = [0u8; 256];
        let mut op = 0;
        while op < 256 {
            sizes[op] = size(op as u8) as u8;
            op += 1;
        }
        sizes
    };

    /// Whether fused code may have `op` in place of another opcode: a fused opcode, or the
    /// `INVALID` written over an undefined one.
    pub(super) fn replaces(op: u8) -> bool {
        FUSED[usize::from(op)] || op == INVALID
    }

    /// Whether `code` holds the instructions of `pattern` at `pc`.
    fn matches(code: &[u8], mut pc: usize, pattern: &[u8]) -> bool {
        for &op in pattern {
            if code.get(pc) != Some(&op) {
                return false;
            }
            pc += size(op);
        }
        true
    }

    /// Fuses the instruction sequences of `code`, whose first `len` bytes are the contract's
    /// code and the rest zero padding (STOP, which no sequence holds, so a match lies within
    /// the code). An undefined opcode of the code that is a fused opcode becomes `INVALID`,
    /// which the fast path leaves to the generic path like the original.
    pub(super) fn fuse(code: &mut [u8], len: usize) {
        let mut pc = 0;
        while pc < len {
            let op = code[pc];
            let next = pc + usize::from(SIZE[usize::from(op)]);
            if FUSED[usize::from(op)] {
                code[pc] = INVALID;
            }
            let row = FIRST[usize::from(op)];
            if row != NONE {
                // Past the end of the padding only for a caller that passed less of it.
                let second = code.get(next).copied().unwrap_or(0);
                let (start, count) = SECOND[usize::from(row)][usize::from(second)];
                for &index in &ORDER[usize::from(start)..usize::from(start) + usize::from(count)] {
                    let (fused, pattern) = PATTERNS[usize::from(index)];
                    if matches(code, next, &pattern[1..]) {
                        code[pc] = fused;
                        break;
                    }
                }
            }
            pc = next;
        }
    }
}

pub enum StepResult {
    End,
    Ok,
    /// The instruction calls or creates: the call itself is left in the frame (see
    /// [`Evm::take_call`]), so that this result stays small enough to be returned without a
    /// copy routine at every return from [`Evm::run`].
    Call(CallMode),
    /// A call made by [`Evm::run`] itself, without [`Evm::step`]: [`Evm::entering`] says which,
    /// and the callee's code is there as for [`StepResult::Call`].
    Enter,
    Return(Vec<u8>),
    Revert(Vec<u8>),
    /// A RETURN or STOP, or with `revert` a REVERT, made by [`Evm::run`] itself: the data is
    /// the `size` bytes at `offset` of the frame's memory, left there for whoever takes it.
    Exit {
        offset: usize,
        size: usize,
        revert: bool,
    },
    Halt(HaltReason),
    Fetch(Fetch),
}

/// A call that [`Evm::run`] made itself, for the executor to enter: the instruction is done
/// (its operands popped, its gas charged, memory expanded), and the frame is still to be set up.
#[derive(Clone, Copy)]
pub struct Entering {
    /// The instruction: CALL, STATICCALL or DELEGATECALL.
    pub op: u8,
    /// The account called.
    pub to: Acc,
    /// The gas the call's frame gets.
    pub gas: u64,
    /// Where the call's data is in the caller's memory, as offset and size.
    pub args: (usize, usize),
    /// Where in the caller's memory the return data goes.
    pub ret: (usize, usize),
}

impl From<HaltReason> for StepResult {
    fn from(reason: HaltReason) -> Self {
        StepResult::Halt(reason)
    }
}

/// A frame's gas. `limit - spent` is the execution gas left.
///
/// From Amsterdam (EIP-8037) a frame also holds a state gas reservoir. State charges draw on
/// it first and spill the rest into execution gas; a child frame takes the caller's whole
/// reservoir, and a failed frame returns to the reservoir it started with. Before Amsterdam
/// the state fields stay zero.
#[derive(Clone, Copy, Debug, Default)]
pub struct Gas {
    pub limit: i64,
    pub spent: i64,
    pub refund: i64,
    pub finalized: i64,
    /// State gas left in the reservoir.
    pub state: i64,
    /// The reservoir the frame started with (or had at its last commit); a failed frame
    /// returns to it.
    pub state_base: i64,
    /// State gas charged from execution gas because the reservoir ran out.
    pub spilled: i64,
    /// Spills made permanent by [`Self::state_commit`] (the top frame's delegations).
    pub committed: i64,
    /// Amsterdam, once the transaction settled: the gas it used before refunds (execution and
    /// state), the refund applied, the state gas it used, and its calldata floor, for block gas
    /// accounting (EIP-7778, EIP-8037).
    pub used: i64,
    pub refunded: i64,
    pub state_used: i64,
    pub floor: i64,
}

impl Gas {
    pub fn new(gas: u64) -> Self {
        Self {
            limit: gas as i64,
            ..Self::default()
        }
    }

    /// Gives the frame a state gas reservoir of `state`.
    pub fn with_state(mut self, state: i64) -> Self {
        self.state = state;
        self.state_base = state;
        self
    }

    /// Charges state gas now: from the reservoir, then from execution gas.
    pub fn state_charge(&mut self, gas: i64) -> EvmResult<()> {
        if self.state >= gas {
            self.state -= gas;
        } else if self.state + self.remaining() >= gas {
            let spill = gas - self.state;
            self.state = 0;
            self.spent += spill;
            self.spilled += spill;
        } else {
            return Err(EvmYield::Halt(HaltReason::OutOfGas));
        }
        Ok(())
    }

    /// Credits state gas back: first undoing spills, then into the reservoir.
    pub fn state_credit(&mut self, gas: i64) {
        let unspill = gas.min(self.spilled);
        self.spent -= unspill;
        self.spilled -= unspill;
        self.state += gas - unspill;
    }

    /// Undoes the frame's state charges after a revert or a halt: spills go back to execution
    /// gas, the reservoir to its base, and refunds are dropped.
    pub fn state_restore(&mut self) {
        self.spent -= self.spilled;
        self.spilled = 0;
        self.state = self.state_base;
        self.refund = 0;
    }

    /// Makes the state charges so far permanent: a later failure restores to this point.
    pub fn state_commit(&mut self) {
        self.committed += self.spilled;
        self.state_base = self.state;
        self.spilled = 0;
    }

    /// Pays spills back from the reservoir, after a child frame succeeded.
    pub fn state_repay(&mut self) {
        let repay = self.state.min(self.spilled);
        self.spent -= repay;
        self.state -= repay;
        self.spilled -= repay;
    }

    /// State gas the frame used out of a reservoir that started at `reservoir`.
    pub fn state_used(&self, reservoir: i64) -> i64 {
        reservoir - self.state + self.spilled + self.committed
    }

    pub fn remaining(&self) -> i64 {
        self.limit - self.spent //+ self.refund
    }

    pub fn refund(&mut self, gas: i64) -> EvmResult<()> {
        if self.refund + gas >= 0 {
            self.refund += gas;
            Ok(())
        } else {
            Err(EvmYield::Halt(HaltReason::OutOfGas))
        }
    }

    pub fn charge(&mut self, gas: i64) -> EvmResult<i64> {
        let rem = self.remaining();
        if rem >= gas {
            self.spent += gas;
            Ok(rem - gas)
        } else {
            self.spent += rem;
            Err(EvmYield::Halt(HaltReason::OutOfGas))
        }
    }

    /// Consumes the frame's execution gas after an exceptional halt; state charges are undone
    /// (the reservoir returns to its base).
    pub fn drain(&mut self) {
        self.spent = self.limit;
        self.refund = 0;
        self.state = self.state_base;
        self.spilled = 0;
    }
}

#[derive(Clone, Copy)]
pub struct Context {
    pub origin: Acc,
    pub is_static: bool,
    pub depth: usize,
    pub this: Acc,
}

#[derive(Debug)]
pub enum EvmYield {
    Halt(HaltReason),
    Fetch(Fetch),
    Return(Vec<u8>),
    Revert(Vec<u8>),
    Call(Call, CallMode),
}

pub type EvmResult<T> = std::result::Result<T, EvmYield>;

/// Stacks and memories of finished frames, reused by new frames on the same thread: a frame then
/// allocates neither, and its stack, pooled at the full stack limit, never grows.
mod spare {
    use super::{Evm, RefCell, U256};

    /// The most stacks (32 KiB each) and memories kept per thread.
    const FRAMES: usize = 64;
    /// Larger memories are freed rather than kept.
    pub(super) const MEMORY: usize = 1 << 16;

    #[derive(Default)]
    struct Spare {
        stacks: Vec<Vec<U256>>,
        memories: Vec<Vec<u8>>,
    }

    thread_local! {
        static SPARE: RefCell<Spare> = RefCell::default();
    }

    pub(super) fn stack() -> Vec<U256> {
        SPARE
            .try_with(|spare| spare.borrow_mut().stacks.pop())
            .ok()
            .flatten()
            .unwrap_or_else(|| Vec::with_capacity(Evm::STACK_SIZE_LIMIT))
    }

    pub(super) fn memory() -> Vec<u8> {
        SPARE
            .try_with(|spare| spare.borrow_mut().memories.pop())
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Keeps `stack` and `memory` for later frames, emptied.
    pub(super) fn keep(mut stack: Vec<U256>, mut memory: Vec<u8>) {
        let _ = SPARE.try_with(|spare| {
            let mut spare = spare.borrow_mut();
            if stack.capacity() >= Evm::STACK_SIZE_LIMIT && spare.stacks.len() < FRAMES {
                stack.clear();
                spare.stacks.push(stack);
            }
            if (1..=MEMORY).contains(&memory.capacity()) && spare.memories.len() < FRAMES {
                memory.clear();
                spare.memories.push(memory);
            }
        });
    }
}

impl Drop for Evm {
    fn drop(&mut self) {
        spare::keep(
            std::mem::take(&mut self.stack),
            std::mem::take(&mut self.memory),
        );
    }
}

pub struct Evm {
    pub pc: usize,
    pub gas: Gas,
    /// The stack as native words; instructions read and push [`Int`]s through [`Self::peek`]
    /// and [`Self::push`], see [`word`] and [`int`].
    pub stack: Vec<U256>,
    pub memory: Vec<u8>,
    /// The frame's code, shared with the account and other frames running the same code.
    pub code: Code,
    /// The `JUMPDEST`s of `code`, analysed on the first jump unless set by the executor.
    jumpdests: Option<Arc<JumpTable>>,
    /// The block header, shared by every frame of the transaction.
    pub head: Arc<Head>,
    pub ret: Vec<u8>,

    pub chain_id: Int,
    pub gas_price: Int,
    pub blob_hashes: Vec<Int>,
    pub(crate) pending_stack_pops: usize,
    /// Values pushed by the instruction being executed; no instruction pushes more than one.
    pub(crate) pending_stack_push: [U256; 1],
    pub(crate) pending_stack_push_len: usize,
    pub(crate) pending_gas_charge: i64,
    pub(crate) pending_gas_refund: i64,
    /// State gas the instruction draws from the reservoir, spills into execution gas (also in
    /// `pending_gas_charge`), and credits back.
    pub(crate) pending_state: i64,
    pub(crate) pending_spill: i64,
    pub(crate) pending_state_credit: i64,
    /// Whether the call or create the instruction yields charged a new account's state gas,
    /// which is credited back if the child fails (EIP-8037).
    pub new_account_charged: bool,
    /// The code (and its hash) the frame of the call the instruction yields will run, loaded
    /// by the instruction with the account it calls, so the executor need not look it up again.
    pub(crate) callee_code: Option<(Code, Int)>,
    /// The call of the instruction that yielded [`StepResult::Call`], until the executor
    /// takes it.
    call: Option<Call>,
    /// The call behind the last [`StepResult::Enter`].
    pub entering: Entering,
    /// Accounts and slots the instruction read (EIP-7928), recorded in the state once it
    /// completes or halts.
    pub(crate) pending_access: Vec<Acc>,
    pub(crate) pending_access_keys: Vec<(Acc, Int)>,
    pub(crate) pending_acc_warmup: [Acc; 2],
    pub(crate) pending_acc_count: usize,

    /// The step being traced; boxed since it exists only when tracing and frames are moved.
    pub(crate) step: Option<Box<Step>>,
}

impl Evm {
    pub const STACK_SIZE_LIMIT: usize = 1024;
    // Max memory size in bytes: (2^32 - 1) = 4Gb.
    // Sanity check: (16 * 2^20) = 16Mb in practice.
    pub const MEMORY_SIZE_LIMIT: usize = (1_usize << 24);

    pub fn new(
        head: impl Into<Arc<Head>>,
        code: impl Into<Code>,
        gas: u64,
        chain_id: Int,
        gas_price: Int,
        blob_hashes: Vec<Int>,
    ) -> Self {
        let code: Code = code.into();
        Self {
            pc: 0,
            gas: Gas::new(gas),
            // Frames without code need no stack or memory; others reuse those of finished frames.
            stack: if code.is_empty() {
                Vec::new()
            } else {
                spare::stack()
            },
            memory: if code.is_empty() {
                Vec::new()
            } else {
                spare::memory()
            },
            jumpdests: None,
            code,
            head: head.into(),
            ret: Vec::new(),
            chain_id,
            gas_price,
            blob_hashes,
            pending_stack_pops: 0,
            pending_stack_push: [U256::ZERO; 1],
            pending_stack_push_len: 0,
            pending_gas_charge: 0,
            pending_gas_refund: 0,
            pending_state: 0,
            pending_spill: 0,
            pending_state_credit: 0,
            new_account_charged: false,
            callee_code: None,
            call: None,
            entering: Entering {
                op: 0,
                to: Acc::ZERO,
                gas: 0,
                args: (0, 0),
                ret: (0, 0),
            },
            pending_access: Vec::new(),
            pending_access_keys: Vec::new(),
            pending_acc_warmup: [Acc::ZERO; 2],
            pending_acc_count: 0,
            step: None,
        }
    }

    /// Sets the interpreter of a frame that ended up for another frame, like [`Self::new`],
    /// in place: it keeps its stack, memory and buffers, emptied, and the header if `head` is
    /// the one it has. With `code` it runs that code, and its jump table is to be set; without,
    /// the code it ran before, whose jump table it keeps.
    pub fn renew(
        &mut self,
        head: &Arc<Head>,
        code: Option<Code>,
        gas: u64,
        chain_id: Int,
        gas_price: Int,
        blob_hashes: &[Int],
    ) {
        self.pc = 0;
        self.gas = Gas::new(gas);
        self.stack.clear();
        // A frame that grew its memory far keeps it no longer than a pooled one would; the
        // same for the return data it held.
        empty(&mut self.memory);
        empty(&mut self.ret);
        if let Some(code) = code {
            self.code = code;
            self.jumpdests = None;
        }
        if !Arc::ptr_eq(&self.head, head) {
            self.head = head.clone();
        }
        self.chain_id = chain_id;
        self.gas_price = gas_price;
        self.blob_hashes.clear();
        self.blob_hashes.extend_from_slice(blob_hashes);
        self.call = None;
        self.step = None;
        self.reset();
    }

    /// Takes the call of the instruction that yielded [`StepResult::Call`].
    pub fn take_call(&mut self) -> Option<Call> {
        self.call.take()
    }

    /// Whether the frame's jump table is set and in its final form: fused, so that nothing
    /// about it changes any more (see [`JumpTable::due`]).
    pub fn has_final_jump_table(&self) -> bool {
        self.jumpdests
            .as_ref()
            .is_some_and(|table| table.is_fused())
    }

    /// Returns whether `acc` is cold: neither warm in `state` nor warmed by the instruction being
    /// executed (whose warm-ups reach `state` only once it completes).
    pub fn is_cold_acc(&self, state: &(impl State + ?Sized), acc: &Acc) -> bool {
        state.is_cold_acc(acc) && !self.pending_acc_warmup[..self.pending_acc_count].contains(acc)
    }

    /// Uses `jumpdests`, the analysis of this frame's code, instead of analysing it again.
    pub fn set_jump_table(&mut self, jumpdests: Arc<JumpTable>) {
        self.jumpdests = Some(jumpdests);
    }

    /// Returns whether a jump to `pc` lands on a `JUMPDEST` instruction.
    pub fn is_jumpdest(&mut self, pc: usize) -> bool {
        let code = &self.code;
        self.jumpdests
            .get_or_insert_with(|| Arc::new(JumpTable::new(code)))
            .contains(pc)
    }

    pub fn peek_usize<const N: usize>(&mut self) -> EvmResult<[usize; N]> {
        let mut ret = [0usize; N];
        let pop = self.peek::<N>()?;
        for (i, item) in ret.iter_mut().enumerate() {
            *item = pop[i].as_usize();
        }
        Ok(ret)
    }

    pub fn peek<const N: usize>(&mut self) -> EvmResult<[Int; N]> {
        let mut ret = [Int::ZERO; N];
        if self.stack.len() < N {
            return Err(EvmYield::Halt(HaltReason::StackUnderflow));
        }
        for (slot, value) in ret.iter_mut().zip(self.stack.iter().rev()) {
            *slot = int(*value);
        }
        self.pending_stack_pops = N;
        Ok(ret)
    }

    #[inline]
    pub fn apply(&mut self, state: &mut impl State) {
        // `peek` checked that the stack holds the popped values.
        let len = self.stack.len().saturating_sub(self.pending_stack_pops);
        self.stack.truncate(len);
        self.pending_stack_pops = 0;

        self.stack
            .extend_from_slice(&self.pending_stack_push[..self.pending_stack_push_len]);
        self.pending_stack_push_len = 0;

        self.gas.spent += self.pending_gas_charge;
        self.pending_gas_charge = 0;

        self.gas.refund += self.pending_gas_refund;
        self.pending_gas_refund = 0;

        self.gas.state -= self.pending_state;
        self.gas.spilled += self.pending_spill;
        self.pending_state = 0;
        self.pending_spill = 0;
        if self.pending_state_credit != 0 {
            self.gas.state_credit(self.pending_state_credit);
            self.pending_state_credit = 0;
        }

        for i in 0..self.pending_acc_count {
            state.warm_acc(&self.pending_acc_warmup[i]);
        }
        self.pending_acc_count = 0;

        for acc in self.pending_access.drain(..) {
            state.access(&acc);
        }
        for (acc, key) in self.pending_access_keys.drain(..) {
            state.access_key(&acc, &key);
        }
    }

    pub fn reset(&mut self) {
        self.pending_stack_pops = 0;
        self.pending_stack_push_len = 0;
        self.pending_gas_charge = 0;
        self.pending_gas_refund = 0;
        self.pending_state = 0;
        self.pending_spill = 0;
        self.pending_state_credit = 0;
        self.new_account_charged = false;
        self.callee_code = None;
        self.pending_access.clear();
        self.pending_access_keys.clear();
        self.pending_acc_count = 0;
    }

    /// Records that the instruction read `acc` (EIP-7928, Amsterdam).
    pub fn access(&mut self, acc: &Acc) {
        if self.head.spec.is(crate::Spec::Amsterdam) {
            self.pending_access.push(*acc);
        }
    }

    /// Records that the instruction read slot `key` of `acc` (EIP-7928, Amsterdam).
    pub fn access_key(&mut self, acc: &Acc, key: &Int) {
        if self.head.spec.is(crate::Spec::Amsterdam) {
            self.pending_access_keys.push((*acc, *key));
        }
    }

    /// The gas expanding memory to cover `regions` would cost, without expanding it.
    pub fn mem_expand_cost(&self, regions: &[(usize, usize)]) -> i64 {
        let len = self.memory.len();
        let end = regions
            .iter()
            .filter(|(_, size)| *size > 0)
            .map(|(offset, size)| offset.saturating_add(*size).div_ceil(32) * 32)
            .max()
            .unwrap_or(0);
        if end <= len {
            return 0;
        }
        let (old, new) = ((len / 32) as i64, (end / 32) as i64);
        (new * new / 512 + 3 * new) - (old * old / 512 + 3 * old)
    }

    /// The fork rules of the block.
    pub fn spec(&self) -> crate::Spec {
        self.head.spec
    }

    /// Charges state gas (EIP-8037): from the reservoir, then from execution gas.
    pub fn state_charge(&mut self, gas: i64) -> EvmResult<()> {
        let reservoir = self.gas.state - self.pending_state;
        if gas <= reservoir {
            self.pending_state += gas;
            return Ok(());
        }
        let spill = gas - reservoir;
        if spill > self.gas_remaining() {
            return Err(EvmYield::Halt(HaltReason::OutOfGas));
        }
        self.pending_state += reservoir;
        self.pending_gas_charge += spill;
        self.pending_spill += spill;
        Ok(())
    }

    /// Credits state gas back once the instruction completes (EIP-8037).
    pub fn state_credit(&mut self, gas: i64) {
        self.pending_state_credit += gas;
    }

    #[inline]
    pub fn push(&mut self, int: Int) -> EvmResult<()> {
        let effective = self
            .stack
            .len()
            .saturating_sub(self.pending_stack_pops)
            .saturating_add(self.pending_stack_push_len);
        if effective >= Self::STACK_SIZE_LIMIT {
            return Err(EvmYield::Halt(HaltReason::StackOverflow));
        }
        // Indexing enforces that an instruction pushes at most one value.
        self.pending_stack_push[self.pending_stack_push_len] = word(int);
        self.pending_stack_push_len += 1;
        Ok(())
    }

    pub fn warm_acc(&mut self, acc: &Acc) {
        self.pending_acc_warmup[self.pending_acc_count] = *acc;
        self.pending_acc_count += 1;
    }

    pub fn gas_remaining(&self) -> i64 {
        self.gas.remaining() - self.pending_gas_charge
    }

    pub fn gas_charge(&mut self, gas: i64) -> EvmResult<()> {
        if gas > self.gas_remaining() {
            self.pending_gas_charge += self.gas.remaining();
            return Err(EvmYield::Halt(HaltReason::OutOfGas));
        }
        self.pending_gas_charge += gas;
        Ok(())
    }

    pub fn gas_refund(&mut self, gas: i64) -> EvmResult<()> {
        self.pending_gas_refund += gas;
        Ok(())
    }

    pub fn mem_expand(&mut self, offset: usize, size: usize) -> EvmResult<()> {
        if size == 0 {
            return Ok(());
        }
        mem_check(offset, size)?;
        let len = self.memory.len();
        let end = (offset + size).div_ceil(32) * 32;
        if end > len {
            let old_words = (len / 32) as i64;
            let new_words = (end / 32) as i64;
            let cost = (new_words * new_words / 512 + 3 * new_words)
                - (old_words * old_words / 512 + 3 * old_words);
            self.gas_charge(cost)?;
            grow_zeroed(&mut self.memory, end);
        }
        Ok(())
    }

    /// Expand memory to cover all given regions and charge gas once for the combined expansion.
    /// Per EVM spec, CALL/DELEGATECALL/etc. charge for expansion to max(args, ret) in one step.
    pub fn mem_expand_max(&mut self, regions: &[(usize, usize)]) -> EvmResult<()> {
        let mut max_end = self.memory.len();
        for (offset, size) in regions {
            if *size > 0 {
                mem_check(*offset, *size)?;
                let end = (offset + size).div_ceil(32) * 32;
                max_end = max_end.max(end);
            }
        }
        let len = self.memory.len();
        if max_end > len {
            let old_words = (len / 32) as i64;
            let new_words = (max_end / 32) as i64;
            let cost = (new_words * new_words / 512 + 3 * new_words)
                - (old_words * old_words / 512 + 3 * old_words);
            self.gas_charge(cost)?;
            grow_zeroed(&mut self.memory, max_end);
        }
        Ok(())
    }

    pub fn mem_put(&mut self, offset: usize, size: usize, source: &[u8]) -> EvmResult<()> {
        self.mem_expand(offset, size)?;
        if size > 0 && !source.is_empty() {
            let len = source.len().min(size);
            self.memory[offset..offset + len].copy_from_slice(&source[..len]);
        }
        Ok(())
    }

    /// Reads memory without expanding it (bytes past its end read as zero), for instructions
    /// that may still need to fetch state before they charge for the expansion.
    pub fn mem_peek(&self, offset: usize, size: usize) -> Vec<u8> {
        let lo = offset.min(self.memory.len());
        let hi = offset.saturating_add(size).min(self.memory.len());
        let mut ret = vec![0u8; size];
        ret[..hi - lo].copy_from_slice(&self.memory[lo..hi]);
        ret
    }

    pub fn mem_get(&mut self, offset: usize, size: usize) -> EvmResult<Vec<u8>> {
        // An empty range may start anywhere, past the memory too.
        if size == 0 {
            return Ok(Vec::new());
        }
        self.mem_expand(offset, size)?;
        // The expansion covers `offset..offset + size`.
        Ok(self.memory[offset..offset + size].to_vec())
    }

    pub fn data(&self, pc: usize) -> Vec<u8> {
        let op = self.code[pc];
        let len = match op {
            0x60..0x80 => op as usize - 0x60 + 1, // PUSH{1..32}
            _ => 0,
        };
        let lo = (pc + 1).min(self.code.len());
        let hi = (pc + 1 + len).min(self.code.len());
        let mut ret = vec![0; len];
        let len = hi - lo;
        ret[0..len].copy_from_slice(&self.code[lo..hi]);
        ret
    }

    /// The opcode at `pc`, or `None` past the end of the code. Taken from the jump table's copy
    /// of the code where that has it: the fast path has been reading the copy, so it is in the
    /// processor's cache when the code itself often is not, and the instruction that ends a
    /// run of the fast path (a call, a return) is read here every time.
    fn opcode(&self) -> Option<u8> {
        self.jumpdests
            .as_ref()
            .and_then(|table| table.original(&self.code, self.pc))
            .or_else(|| self.code.get(self.pc).copied())
    }

    /// Executes instructions until one needs the executor (a call, a return, a revert, a halt or
    /// a fetch) or `limit` instructions ran, and returns its result (`StepResult::Ok` when the
    /// limit was reached) with the number of instructions executed.
    pub fn run(
        &mut self,
        ctx: &Context,
        call: &Call,
        state: &mut impl State,
        limit: u64,
    ) -> Result<(StepResult, u64)> {
        // The executor charges some costs (a transaction's intrinsic gas) through the pending
        // effects; settle them, since the fast path reads the gas and stack directly.
        self.apply(state);
        // Step and trace events need the generic path for every instruction. (A loop of its
        // own: a flag checked in the loop below would be checked before every instruction.)
        if state.records_trace() {
            return self.run_traced(ctx, call, state, limit);
        }
        let mut steps = 0;
        loop {
            let fast = if limit == u64::MAX {
                self.fast_run::<false, _>(ctx, call, state, limit, &mut steps)
            } else {
                self.fast_run::<true, _>(ctx, call, state, limit, &mut steps)
            };
            match fast {
                Fast::Halt(reason) => return Ok((StepResult::Halt(reason), steps)),
                Fast::Limit => return Ok((StepResult::Ok, steps)),
                Fast::Generic | Fast::Edge => {}
            }
            if steps >= limit {
                return Ok((StepResult::Ok, steps));
            }
            steps += 1;
            if let Some(result) = self.direct(state) {
                return Ok((result, steps));
            }
            match self.step(ctx, call, state)? {
                StepResult::Ok => {}
                result => return Ok((result, steps)),
            }
        }
    }

    /// Executes the instruction at `pc` if it is one of those that end most runs of the fast
    /// path, a call or a return, and is as plain as most of them are: then it needs nothing of
    /// what [`Self::step`] is built for (an instruction that is retried after a fetch, traced,
    /// or halts), and `step` costs several times the instruction. Returns `None`, having
    /// changed nothing, for every other instruction and every other case, which are `step`'s:
    /// the two must agree only where this one answers.
    #[inline]
    fn direct<S: State>(&mut self, state: &mut S) -> Option<StepResult> {
        const STOP: u8 = 0x00;
        const RETURN: u8 = 0xF3;
        const REVERT: u8 = 0xFD;
        match self.opcode()? {
            op @ (Self::CALL | Self::DELEGATECALL | Self::STATICCALL) => {
                self.direct_call(op, state)
            }
            STOP => Some(StepResult::Exit {
                offset: 0,
                size: 0,
                revert: false,
            }),
            op @ (RETURN | REVERT) => {
                let len = self.stack.len();
                if len < 2 {
                    return None;
                }
                let (offset, size) = memory_range(self.stack[len - 1], self.stack[len - 2])?;
                let cost = self.mem_expand_cost(&[(offset, size)]);
                if self.gas.remaining() < cost {
                    return None;
                }
                self.gas.spent += cost;
                let end = (offset + size).div_ceil(32) * 32;
                if end > self.memory.len() {
                    grow_zeroed(&mut self.memory, end);
                }
                self.stack.truncate(len - 2);
                Some(StepResult::Exit {
                    offset,
                    size,
                    revert: op == REVERT,
                })
            }
            _ => None,
        }
    }

    const CALL: u8 = 0xF1;
    const DELEGATECALL: u8 = 0xF4;
    const STATICCALL: u8 = 0xFA;

    /// CALL, STATICCALL and DELEGATECALL as [`ops::calls`] has them, for a call that sends no
    /// value to an account that is loaded, has code and is not a precompile, before Amsterdam,
    /// with the gas to pay for it. Everything is checked before anything changes.
    #[inline(never)]
    fn direct_call<S: State>(&mut self, op: u8, state: &mut S) -> Option<StepResult> {
        let spec = self.head.spec;
        // Amsterdam's state gas and its list of what was read are the generic path's.
        if spec.state_gas() {
            return None;
        }
        // CALL has a value between the address and the ranges.
        let operands = if op == Self::CALL { 7 } else { 6 };
        let len = self.stack.len();
        if len < operands {
            return None;
        }
        // The `n`th operand, the first being the top of the stack.
        let at = |n: usize| self.stack[len - 1 - n];
        let (gas, to) = (at(0), at(1));
        // A call that sends value moves balances, may pay for a new account and adds a stipend.
        if op == Self::CALL && !at(2).is_zero() {
            return None;
        }
        let args = memory_range(at(operands - 4), at(operands - 3))?;
        let ret = memory_range(at(operands - 2), at(operands - 1))?;
        let to: Acc = int(to).to();
        if crate::misc::is_precompile(&to) {
            return None;
        }
        // The account called and, if its code delegates (EIP-7702), the account whose code runs,
        // each charged as an access and warmed if cold; an account that delegates to itself is
        // warm by then.
        let target = state.call_target(&to)?;
        let cold_account = spec.cold_account();
        let mut cost = if target.cold { cold_account } else { 100 };
        let (code, delegate) = match target.code.0.delegation() {
            None => (target.code, None),
            Some(delegate) => {
                let inner = state.call_target(&delegate)?;
                let cold = inner.cold && delegate != to;
                cost += if cold { cold_account } else { 100 };
                (inner.code, cold.then_some(delegate))
            }
        };
        // A frame without code runs nothing; the generic path has that case.
        if code.0.is_empty() {
            return None;
        }
        cost += self.mem_expand_cost(&[args, ret]);
        let remaining = self.gas.remaining();
        if remaining < cost {
            return None;
        }

        // From here on nothing fails.
        if target.cold {
            state.warm_acc(&to);
        }
        if let Some(delegate) = delegate {
            state.warm_acc(&delegate);
        }
        let end = [args, ret]
            .iter()
            .filter(|(_, size)| *size > 0)
            .map(|(offset, size)| (offset + size).div_ceil(32) * 32)
            .max()
            .unwrap_or(0);
        if end > self.memory.len() {
            grow_zeroed(&mut self.memory, end);
        }
        // EIP-150: at most 63/64 of what is left goes to the call.
        let available = (remaining - cost) as u64;
        let gas = u64::try_from(gas)
            .unwrap_or(u64::MAX)
            .min(available - available / 64);
        self.gas.spent += cost + gas as i64;
        self.stack.truncate(len - operands);
        self.callee_code = Some(code);
        self.entering = Entering {
            op,
            to,
            gas,
            args,
            ret,
        };
        Some(StepResult::Enter)
    }

    /// [`Self::run`] on the generic path only, for a state that records a trace.
    #[inline(never)]
    fn run_traced(
        &mut self,
        ctx: &Context,
        call: &Call,
        state: &mut impl State,
        limit: u64,
    ) -> Result<(StepResult, u64)> {
        let mut steps = 0;
        loop {
            if steps >= limit {
                return Ok((StepResult::Ok, steps));
            }
            steps += 1;
            match self.step(ctx, call, state)? {
                StepResult::Ok => {}
                result => return Ok((result, steps)),
            }
        }
    }

    /// Executes the instructions starting at `pc` directly on the stack, for as long as they are
    /// not calls, creations, returns or halts. Instructions that read state (storage, transient
    /// storage, balances, code sizes and hashes, logs) run here when the state holds what they
    /// read; otherwise, and for their out-of-gas and static-call failures, they go to
    /// [`Self::step`], whose deferred effects let an instruction be retried after a fetch. Runs
    /// only without a recorded trace, so it emits no events. Mirrors the instructions in [`ops`]
    /// exactly. With `COUNT`, counts executed instructions in `steps`, up to `limit`; without
    /// it (no step limit) counts nothing.
    ///
    /// Two things make it execute fewer instructions than the code holds, with the same result:
    /// a jump executes the `JUMPDEST` it lands on, and with a fused jump table (code that has
    /// run enough, see [`JumpTable::due`]) the sequences in [`fused_table`] run as one
    /// instruction each.
    ///
    /// The loop keeps three values in registers: a pointer to the instruction, a pointer past
    /// the top of the stack (whose capacity is the stack limit, so that a push checks one
    /// bound), and the gas left. They are written back on exit. Nothing in the loop may borrow
    /// them (a closure that does, passed to a function that is not inlined, puts the value in
    /// memory for every instruction), and what the loop calls sits in arms marked cold, so that
    /// the compiler saves and restores them there and not in the instructions that run most.
    ///
    /// Returns [`Fast::Generic`] at the first instruction it does not execute, with `pc` at it.
    #[inline(always)]
    fn fast_run<const COUNT: bool, S: State>(
        &mut self,
        ctx: &Context,
        call: &Call,
        state: &mut S,
        limit: u64,
        steps: &mut u64,
    ) -> Fast {
        // Disjoint field borrows: the loop below never calls methods on `self`.
        let code: &[u8] = &self.code;
        let mut remaining = self.gas.limit - self.gas.spent;
        let stack = &mut self.stack;
        // Room for the whole stack up front (pooled stacks already have it), so a push checks
        // only the stack limit and the stack never moves.
        if stack.capacity() < Self::STACK_SIZE_LIMIT {
            stack.reserve_exact(Self::STACK_SIZE_LIMIT - stack.len());
        }
        // The stack as its first word and the word after its top: the loop keeps `top` in a
        // register and reaches the words it works on at fixed distances from it.
        let base = stack.as_mut_ptr();
        // SAFETY: the stack's length is within its capacity.
        let mut top = unsafe { base.add(stack.len()) };
        let memory = &mut self.memory;
        // The jump table, analysed here unless the executor set it (code nearly always jumps).
        let table: &JumpTable = self
            .jumpdests
            .get_or_insert_with(|| Arc::new(JumpTable::new(code)));
        let jumpdests: &[u8] = &table.bits;
        // The code with zero bytes after it, and its sequences fused if the table is. The table
        // is the analysis of this code (shared only by frames running code with the same hash),
        // so `padded` is as long as `code` and its padding, and differs from it only in fused
        // opcodes.
        let padded: &[u8] = &table.padded;
        debug_assert!(padded.len() == code.len() + JumpTable::PADDING);
        // Whether the fused opcodes in `padded` are fused instructions; in code that is not
        // fused, such a byte is an undefined instruction of the contract.
        let is_fused = table.fused;
        // The jumps taken, which decide when code that is not fused will be.
        let mut landed = 0u32;
        // In the loop the instruction pointer `ip` stays at most 32 past the end of the code (a
        // PUSH32 at its last byte, or a fused instruction that starts at the last byte and is as
        // long), so that it, and the PUSH data after it, point within `padded`. A frame never
        // enters past the end (the generic path stops there), but this keeps it a local
        // invariant.
        if self.pc > code.len() || padded.len() != code.len() + JumpTable::PADDING {
            return Fast::Generic;
        }
        let start = padded.as_ptr();
        // SAFETY: `self.pc <= code.len() < padded.len()`, checked above.
        let mut ip = unsafe { start.add(self.pc) };
        let refund = &mut self.gas.refund;
        let head: &Head = &self.head;
        let spec = head.spec;
        let amsterdam = spec.is(crate::Spec::Amsterdam);
        let ret: &[u8] = &self.ret;
        let chain_id = self.chain_id;
        let gas_price = self.gas_price;
        let blob_hashes: &[Int] = &self.blob_hashes;
        let code_len = code.len();

        macro_rules! charge {
            ($gas:expr) => {{
                let gas: i64 = $gas;
                if remaining < gas {
                    cold_path();
                    break Fast::Halt(HaltReason::OutOfGas);
                }
                remaining -= gas;
            }};
        }
        macro_rules! operands {
            ($n:expr) => {{
                if depth!() < $n {
                    cold_path();
                    break Fast::Halt(HaltReason::StackUnderflow);
                }
            }};
        }
        // The number of words on the stack.
        macro_rules! depth {
            () => {
                // SAFETY: `top` points into the stack's allocation (or one past it), at or
                // after `base`.
                unsafe { top.offset_from(base) as usize }
            };
        }
        // The `n`th word from the top of the stack (1 is the top), and writing it. With 0, the
        // word above the top: one just popped, or the place of the next push.
        macro_rules! at {
            ($n:expr) => {
                // SAFETY: callers read words the stack holds (`operands!` or `fused!` checked
                // the depth), or one they just popped; all are initialized.
                unsafe { *top.sub($n) }
            };
        }
        macro_rules! put {
            ($n:expr, $value:expr) => {{
                let value: U256 = $value;
                // SAFETY: callers write words the stack holds, or the one above the top once
                // they checked that the stack is below its limit, within the capacity reserved
                // above.
                unsafe { store_word(top.sub($n), value) }
            }};
        }
        // Removes `n` words the stack holds, or adds the one written above the top.
        macro_rules! drop {
            ($n:expr) => {
                // SAFETY: callers checked that the stack holds `n` words.
                top = unsafe { top.sub($n) }
            };
        }
        macro_rules! pushed {
            () => {
                // SAFETY: callers wrote the word at `top`, below the stack limit.
                top = unsafe { top.add(1) }
            };
        }
        // The limbs of the `n`th word from the top, for tests of a whole word (is it zero, are
        // two equal). Where words are not written whole (see `store_word`), each limb is
        // loaded on its own: such a test otherwise loads the word as one 256-bit value, and a
        // load like that cannot be served by narrower stores still in the store buffer (a
        // constant just pushed, a sum, a flag): it waits for them to reach the cache, at
        // every conditional jump.
        macro_rules! limbs {
            ($n:expr) => {{
                if WHOLE_WORDS {
                    at!($n).into_limbs()
                } else {
                    // SAFETY: as for `at!`; a word is four 64-bit limbs, least significant
                    // first (`Uint` is `repr(transparent)` over them), and volatile reads are
                    // not merged.
                    unsafe {
                        let limb = top.sub($n).cast::<u64>();
                        [
                            limb.read_volatile(),
                            limb.add(1).read_volatile(),
                            limb.add(2).read_volatile(),
                            limb.add(3).read_volatile(),
                        ]
                    }
                }
            }};
        }
        // Whether the `n`th word from the top is zero.
        macro_rules! zero {
            ($n:expr) => {{
                let [a, b, c, d] = limbs!($n);
                (a | b | c | d) == 0
            }};
        }
        // Whether two words, counted from the top, are equal.
        macro_rules! equal {
            ($x:expr, $y:expr) => {{
                let ([a, b, c, d], [e, f, g, h]) = (limbs!($x), limbs!($y));
                ((a ^ e) | (b ^ f) | (c ^ g) | (d ^ h)) == 0
            }};
        }
        // Replaces the top two words with `f(top, second)`.
        macro_rules! binary {
            ($gas:expr, |$a:ident, $b:ident| $result:expr) => {{
                charge!($gas);
                operands!(2);
                let $a = at!(1);
                let $b = at!(2);
                put!(2, $result);
                drop!(1);
                skip!(1);
            }};
        }
        // Replaces the top word with `f(top)`.
        macro_rules! unary {
            ($gas:expr, |$x:ident| $result:expr) => {{
                charge!($gas);
                operands!(1);
                let $x = at!(1);
                put!(1, $result);
                skip!(1);
            }};
        }
        macro_rules! push {
            ($value:expr) => {{
                let value: U256 = $value;
                if depth!() >= Self::STACK_SIZE_LIMIT {
                    cold_path();
                    break Fast::Halt(HaltReason::StackOverflow);
                }
                put!(0, value);
                pushed!();
            }};
        }
        // Expands memory to cover `size` bytes at `offset` (checked by `memory_range`),
        // charging like `Evm::mem_expand`. Memory is whole words long, so a range that ends
        // within it needs no word more: only one that does not has its end rounded up.
        macro_rules! expand {
            ($offset:expr, $size:expr) => {{
                let end = $offset + $size;
                let len = memory.len();
                debug_assert!(len % 32 == 0);
                if end > len {
                    cold_path();
                    let end = end.div_ceil(32) * 32;
                    let (old, new) = ((len / 32) as i64, (end / 32) as i64);
                    charge!((new * new / 512 + 3 * new) - (old * old / 512 + 3 * old));
                    grow_zeroed(memory, end);
                }
            }};
        }
        // Checks that `dst` is a `JUMPDEST`, or halts with the destination `BadJump` reports.
        macro_rules! jumpdest {
            ($dst:expr) => {{
                let dst: usize = $dst;
                if !jumpdests
                    .get(dst / 8)
                    .is_some_and(|bits| bits & (1 << (dst % 8)) != 0)
                {
                    cold_path();
                    break Fast::Halt(HaltReason::BadJump(dst));
                }
                dst
            }};
        }
        // Continues at `pc`, and passing `n` bytes of code; the position in the code.
        macro_rules! jump {
            ($pc:expr) => {
                // SAFETY: callers pass a `JUMPDEST`'s position or the one after it, at most
                // `code.len()`.
                ip = unsafe { start.add($pc) }
            };
        }
        macro_rules! skip {
            ($n:expr) => {
                // SAFETY: an instruction (plain or fused) starts within the code and is at most
                // 33 bytes long, so `ip` stays within `padded`, see above.
                ip = unsafe { ip.add($n) }
            };
        }
        macro_rules! pc {
            () => {
                // SAFETY: `ip` points into `padded`, which starts at `start`.
                unsafe { ip.offset_from(start) as usize }
            };
        }
        // Resolves a jump destination taken from the stack.
        macro_rules! jump_target {
            ($dst:expr) => {
                jumpdest!(usize::try_from($dst).unwrap_or(usize::MAX))
            };
        }
        // Jumps to the `JUMPDEST` at `dst` and executes it as well (1 gas, one step), gas and
        // step budget allowing; otherwise the loop executes it, and halts or stops there.
        macro_rules! land {
            ($dst:expr) => {{
                let dst: usize = $dst;
                landed += 1;
                if remaining >= 1 && !(COUNT && *steps >= limit) {
                    remaining -= 1;
                    if COUNT {
                        *steps += 1;
                    }
                    jump!(dst + 1);
                } else {
                    cold_path();
                    jump!(dst);
                }
            }};
        }
        macro_rules! memory_range {
            ($offset:expr, $size:expr) => {{
                match memory_offset($offset, $size) {
                    Some(offset) => offset,
                    None => {
                        cold_path();
                        break Fast::Halt(HaltReason::OutOfMemory);
                    }
                }
            }};
        }
        // PUSHn: the next `n` code bytes, zero-padded past the end of the code.
        macro_rules! push_n {
            ($n:literal) => {{
                charge!(3);
                const N: usize = $n;
                // SAFETY: the PUSH is within the code (the bytes after the code are zero),
                // so its data ends at most 32 bytes past the code, within `padded`; past the end
                // of the code it reads zeros, as the zero-padded immediate is defined.
                let data = unsafe { &*ip.add(1).cast::<[u8; N]>() };
                push!(push_value::<N>(data));
                skip!(N + 1);
            }};
        }
        macro_rules! dup_n {
            ($n:literal) => {{
                charge!(3);
                operands!($n);
                push!(at!($n));
                skip!(1);
            }};
        }
        macro_rules! swap_n {
            ($n:literal) => {{
                charge!(3);
                operands!($n + 1);
                // Limb by limb: copied out whole, one of the words is kept in a temporary on the
                // frame until it is written back.
                let [a, b, c, d] = at!(1).into_limbs();
                let [e, f, g, h] = at!(1 + $n).into_limbs();
                put!(1, U256::from_limbs([e, f, g, h]));
                put!(1 + $n, U256::from_limbs([a, b, c, d]));
                skip!(1);
            }};
        }
        // Leaves the instruction at `pc` to the generic path (uncounted here).
        macro_rules! generic {
            () => {{
                cold_path();
                if COUNT {
                    *steps -= 1;
                }
                break Fast::Generic;
            }};
        }
        // Like `generic!`, as `Fast::Edge`.
        macro_rules! edge {
            () => {{
                cold_path();
                if COUNT {
                    *steps -= 1;
                }
                break Fast::Edge;
            }};
        }
        // Pushes a value of the call or block environment, for 2 gas.
        macro_rules! env {
            ($value:expr) => {{
                charge!(2);
                push!($value);
                skip!(1);
            }};
        }
        // The size of a memory range, or an out-of-memory halt.
        macro_rules! copy_size {
            ($size:expr) => {{
                match usize::try_from($size) {
                    Ok(size) if size <= Self::MEMORY_SIZE_LIMIT => size,
                    _ => {
                        cold_path();
                        break Fast::Halt(HaltReason::OutOfMemory);
                    }
                }
            }};
        }
        let flag = |b: bool| U256::from_limbs([b as u64, 0, 0, 0]);
        // Signed order is unsigned order with the sign bit flipped.
        let signed = |x: U256| {
            let [a, b, c, d] = x.into_limbs();
            U256::from_limbs([a, b, c, d ^ (1 << 63)])
        };

        // The fused instructions (see `fused_table`). `fused!` checks that the code is fused, and
        // what the whole sequence needs; when a check fails, the instruction at `pc` runs alone
        // on the generic path, so a failure is found where the plain instructions would find it
        // (and an undefined opcode of code that is not fused halts as one). Then `run!` runs
        // the instructions of the sequence, without their checks.
        macro_rules! fused {
            ($req:expr) => {{
                let req: &fused::Req = &$req;
                if !is_fused {
                    generic!();
                }
                if remaining < req.gas {
                    generic!();
                }
                // The stack holds the operands and has room for what is added, as one
                // comparison: a depth below the operands wraps around to above the bound.
                if depth!().wrapping_sub(req.operands) > req.span {
                    generic!();
                }
                if COUNT && *steps + (req.count - 1) > limit {
                    generic!();
                }
                remaining -= req.gas;
                if COUNT {
                    *steps += req.counted - 1;
                }
            }};
        }
        // The `$n` bytes `$at` after `ip`: PUSH data of the instruction there, or of a later
        // one in the same fused instruction.
        macro_rules! immediate {
            ($at:expr, $n:literal) => {{
                // SAFETY: only a fused instruction reads past a PUSH's own data (which
                // `push_n!` shows is in `padded`). It runs in fused code only (`fused!` checks
                // that), where it starts at an opcode `fuse` wrote, so within the code; and it is
                // at most `JumpTable::PADDING` bytes long (`fused::FUSED` asserts it), so all of
                // it is in `padded`.
                unsafe { ip.add($at).cast::<[u8; $n]>().read_unaligned() }
            }};
        }
        // A fused instruction works on a list of the words at the top of the stack, kept while
        // its instructions expand, top first. A word of the list is one of:
        // - `(o n)`, the `n`th word from the top as the stack holds it, read only where an
        //   instruction needs its value;
        // - `(c name)`, a constant of the code that fits 64 bits (a PUSH of up to 8 bytes);
        // - `(f name)`, the result of a comparison, a `bool`;
        // - an identifier, any other value computed since.
        // PUSH adds a word to the list, DUP, SWAP and POP only reorder it, and the others
        // replace words by a result. `settle!` then writes the words that are not where the
        // stack already has them, each once: no word is written to be read back or
        // overwritten by the next instruction of the sequence, and a comparison that a jump
        // consumes, or a destination pushed for it, never becomes a 256-bit word at all.
        //
        // The value of a word of the list.
        macro_rules! word {
            ((o $n:literal)) => {
                at!($n)
            };
            ((c $value:ident)) => {
                U256::from_limbs([$value, 0, 0, 0])
            };
            ((f $value:ident)) => {
                flag($value)
            };
            ($value:ident) => {
                $value
            };
        }
        // Whether a word of the list is zero, and whether two are equal: for words the stack
        // holds, by their limbs (see `limbs!`).
        macro_rules! zero_word {
            ((o $n:literal)) => {
                zero!($n)
            };
            ((f $value:ident)) => {
                !$value
            };
            ($value:ident) => {
                $value.is_zero()
            };
        }
        macro_rules! equal_words {
            ((o $x:literal), (o $y:literal)) => {
                equal!($x, $y)
            };
            ((o $n:literal), (c $value:ident)) => {{
                let [low, a, b, c] = limbs!($n);
                low == $value && (a | b | c) == 0
            }};
            ((c $value:ident), (o $n:literal)) => {
                equal_words!((o $n), (c $value))
            };
            ($x:tt, $y:tt) => {
                word!($x) == word!($y)
            };
        }
        // The destination of a jump from a word of the list, checked to be a `JUMPDEST`.
        macro_rules! destination {
            ((c $value:ident)) => {
                jumpdest!($value as usize)
            };
            ($word:tt) => {
                jump_target!(word!($word))
            };
        }
        // Writes the words of the list (top first) that the stack does not hold in their
        // place, and moves the top by the sequence's change of height. The list is reversed
        // and walked from the eighth word up next to the places: every word that moves is read
        // before any is written.
        macro_rules! settle {
            ([$($words:tt)*]) => {
                settle!(@reverse [$($words)*] [])
            };
            (@reverse [$word:tt $($words:tt)*] [$($reversed:tt)*]) => {
                settle!(@reverse [$($words)*] [$word $($reversed)*])
            };
            (@reverse [] [$($reversed:tt)*]) => {
                settle!(@place [$($reversed)*]
                    [(o 8) (o 7) (o 6) (o 5) (o 4) (o 3) (o 2) (o 1) (n 0) (n 1) (n 2) (n 3)] [])
            };
            (@place [(o 8) $($words:tt)*] [(o 8) $($places:tt)*] [$($writes:tt)*]) => {
                settle!(@place [$($words)*] [$($places)*] [$($writes)*])
            };
            (@place [(o 7) $($words:tt)*] [(o 7) $($places:tt)*] [$($writes:tt)*]) => {
                settle!(@place [$($words)*] [$($places)*] [$($writes)*])
            };
            (@place [(o 6) $($words:tt)*] [(o 6) $($places:tt)*] [$($writes:tt)*]) => {
                settle!(@place [$($words)*] [$($places)*] [$($writes)*])
            };
            (@place [(o 5) $($words:tt)*] [(o 5) $($places:tt)*] [$($writes:tt)*]) => {
                settle!(@place [$($words)*] [$($places)*] [$($writes)*])
            };
            (@place [(o 4) $($words:tt)*] [(o 4) $($places:tt)*] [$($writes:tt)*]) => {
                settle!(@place [$($words)*] [$($places)*] [$($writes)*])
            };
            (@place [(o 3) $($words:tt)*] [(o 3) $($places:tt)*] [$($writes:tt)*]) => {
                settle!(@place [$($words)*] [$($places)*] [$($writes)*])
            };
            (@place [(o 2) $($words:tt)*] [(o 2) $($places:tt)*] [$($writes:tt)*]) => {
                settle!(@place [$($words)*] [$($places)*] [$($writes)*])
            };
            (@place [(o 1) $($words:tt)*] [(o 1) $($places:tt)*] [$($writes:tt)*]) => {
                settle!(@place [$($words)*] [$($places)*] [$($writes)*])
            };
            (@place [$word:tt $($words:tt)*] [$place:tt $($places:tt)*] [$($writes:tt)*]) => {{
                let value: U256 = word!($word);
                settle!(@place [$($words)*] [$($places)*] [$($writes)* ($place value)])
            }};
            (@place [] [$($places:tt)*] [$(($place:tt $value:ident))*]) => {{
                $(settle!(@write $place $value);)*
                // SAFETY: `fused!` checked that the stack holds the words the sequence takes
                // and has room for those it adds, so the new top is within the stack.
                top = unsafe { top.offset(REQ.net) };
            }};
            (@write (o $n:literal) $value:ident) => {
                // SAFETY: a word the stack holds (`fused!` checked the depth).
                unsafe { store_word(top.sub($n), $value) }
            };
            (@write (n $n:literal) $value:ident) => {
                // SAFETY: within the room `fused!` checked, in the capacity reserved above.
                unsafe { store_word(top.add($n), $value) }
            };
        }
        // Runs the instructions of a fused instruction on the list of words. After `|` come
        // the instructions that follow a memory access: each is counted and charged on its
        // own, like the plain instruction. A jump ends the sequence.
        macro_rules! run {
            ([$($s:tt)*] []) => {
                settle!([$($s)*])
            };
            ([$($s:tt)*] [| $($op:ident)*]) => {
                run!([$($s)*] [$((charged $op))*])
            };
            ([$($s:tt)*] [(charged $op:ident) $($ops:tt)*]) => {{
                // Counted like an instruction of its own, also when its gas runs out.
                if COUNT {
                    *steps += 1;
                }
                charge!(fused::static_gas(fused::ops::$op));
                run!([$($s)*] [$op $($ops)*])
            }};
            ([$($s:tt)*] [PUSH1 $($ops:tt)*]) => { run!(@small 1 u8, [$($s)*] [$($ops)*]) };
            ([$($s:tt)*] [PUSH2 $($ops:tt)*]) => { run!(@small 2 u16, [$($s)*] [$($ops)*]) };
            ([$($s:tt)*] [PUSH4 $($ops:tt)*]) => { run!(@small 4 u32, [$($s)*] [$($ops)*]) };
            (@small $n:literal $int:ty, [$($s:tt)*] [$($ops:tt)*]) => {{
                let value = u64::from(<$int>::from_be_bytes(immediate!(1, $n)));
                skip!($n + 1);
                run!([(c value) $($s)*] [$($ops)*])
            }};
            ([$($s:tt)*] [PUSH20 $($ops:tt)*]) => {{
                let value = push_value::<20>(&immediate!(1, 20));
                skip!(21);
                run!([value $($s)*] [$($ops)*])
            }};
            ([$a:tt $($s:tt)*] [DUP1 $($ops:tt)*]) => {{
                skip!(1);
                run!([$a $a $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $($s:tt)*] [DUP2 $($ops:tt)*]) => {{
                skip!(1);
                run!([$b $a $b $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $($s:tt)*] [DUP3 $($ops:tt)*]) => {{
                skip!(1);
                run!([$c $a $b $c $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $d:tt $($s:tt)*] [DUP4 $($ops:tt)*]) => {{
                skip!(1);
                run!([$d $a $b $c $d $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $d:tt $e:tt $($s:tt)*] [DUP5 $($ops:tt)*]) => {{
                skip!(1);
                run!([$e $a $b $c $d $e $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $d:tt $e:tt $f:tt $($s:tt)*] [DUP6 $($ops:tt)*]) => {{
                skip!(1);
                run!([$f $a $b $c $d $e $f $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $d:tt $e:tt $f:tt $g:tt $($s:tt)*] [DUP7 $($ops:tt)*]) => {{
                skip!(1);
                run!([$g $a $b $c $d $e $f $g $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $($s:tt)*] [SWAP1 $($ops:tt)*]) => {{
                skip!(1);
                run!([$b $a $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $($s:tt)*] [SWAP2 $($ops:tt)*]) => {{
                skip!(1);
                run!([$c $b $a $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $d:tt $($s:tt)*] [SWAP3 $($ops:tt)*]) => {{
                skip!(1);
                run!([$d $b $c $a $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $d:tt $e:tt $($s:tt)*] [SWAP4 $($ops:tt)*]) => {{
                skip!(1);
                run!([$e $b $c $d $a $($s)*] [$($ops)*])
            }};
            ([$a:tt $($s:tt)*] [POP $($ops:tt)*]) => {{
                skip!(1);
                run!([$($s)*] [$($ops)*])
            }};
            ([$($s:tt)*] [ADD $($ops:tt)*]) => {
                run!(@binary |a, b| a.wrapping_add(b), [$($s)*] [$($ops)*])
            };
            ([$($s:tt)*] [MUL $($ops:tt)*]) => {
                run!(@binary |a, b| a.wrapping_mul(b), [$($s)*] [$($ops)*])
            };
            ([$($s:tt)*] [SUB $($ops:tt)*]) => {
                run!(@binary |a, b| difference(a, b), [$($s)*] [$($ops)*])
            };
            ([$($s:tt)*] [AND $($ops:tt)*]) => {
                run!(@binary |a, b| a & b, [$($s)*] [$($ops)*])
            };
            ([$($s:tt)*] [LT $($ops:tt)*]) => {
                run!(@compare |a, b| less(a, b), [$($s)*] [$($ops)*])
            };
            ([$($s:tt)*] [GT $($ops:tt)*]) => {
                run!(@compare |a, b| less(b, a), [$($s)*] [$($ops)*])
            };
            ([$($s:tt)*] [SLT $($ops:tt)*]) => {
                run!(@compare |a, b| less(signed(a), signed(b)), [$($s)*] [$($ops)*])
            };
            (@compare |$x:ident, $y:ident| $result:expr, [$a:tt $b:tt $($s:tt)*] [$($ops:tt)*]) => {{
                let ($x, $y) = (word!($a), word!($b));
                let value: bool = $result;
                skip!(1);
                run!([(f value) $($s)*] [$($ops)*])
            }};
            ([$($s:tt)*] [SHL $($ops:tt)*]) => {
                run!(@binary |shift, value| value << shift, [$($s)*] [$($ops)*])
            };
            ([$($s:tt)*] [SHR $($ops:tt)*]) => {
                run!(@binary |shift, value| value >> shift, [$($s)*] [$($ops)*])
            };
            (@binary |$x:ident, $y:ident| $result:expr, [$a:tt $b:tt $($s:tt)*] [$($ops:tt)*]) => {{
                let ($x, $y) = (word!($a), word!($b));
                let value: U256 = $result;
                skip!(1);
                run!([value $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $($s:tt)*] [EQ $($ops:tt)*]) => {{
                let value: bool = equal_words!($a, $b);
                skip!(1);
                run!([(f value) $($s)*] [$($ops)*])
            }};
            ([$a:tt $($s:tt)*] [ISZERO $($ops:tt)*]) => {{
                let value: bool = zero_word!($a);
                skip!(1);
                run!([(f value) $($s)*] [$($ops)*])
            }};
            ([$a:tt $($s:tt)*] [NOT $($ops:tt)*]) => {{
                let value = !word!($a);
                skip!(1);
                run!([value $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $($s:tt)*] [ADDMOD $($ops:tt)*]) => {{
                let value = word!($a).add_mod(word!($b), word!($c));
                skip!(1);
                run!([value $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $c:tt $($s:tt)*] [MULMOD $($ops:tt)*]) => {{
                let value = ops::mulmod::mul_mod(word!($a), word!($b), word!($c));
                skip!(1);
                run!([value $($s)*] [$($ops)*])
            }};
            ([$a:tt $($s:tt)*] [CALLDATALOAD $($ops:tt)*]) => {{
                let value = calldata_word(&call.data.0, word!($a));
                skip!(1);
                run!([value $($s)*] [$($ops)*])
            }};
            ([$a:tt $($s:tt)*] [MLOAD $($ops:tt)*]) => {{
                let offset = memory_range!(word!($a), 32);
                expand!(offset, 32);
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&memory[offset..offset + 32]);
                let value = U256::from_be_bytes(bytes);
                skip!(1);
                run!([value $($s)*] [$($ops)*])
            }};
            ([$a:tt $b:tt $($s:tt)*] [MSTORE $($ops:tt)*]) => {{
                let offset = memory_range!(word!($a), 32);
                expand!(offset, 32);
                memory[offset..offset + 32].copy_from_slice(&word!($b).to_be_bytes::<32>());
                skip!(1);
                run!([$($s)*] [$($ops)*])
            }};
            // The jumps: the words they take are read, the rest settled, then the jump made.
            // A destination pushed in the same sequence is a constant of the code, and a
            // condition computed in it decides the jump directly.
            ([(c $dst:ident) $($s:tt)*] [JUMP |]) => {{
                settle!([$($s)*]);
                land!(destination!((c $dst)));
            }};
            ([$dst:tt $($s:tt)*] [JUMP |]) => {{
                let dst: U256 = word!($dst);
                settle!([$($s)*]);
                land!(destination!(dst));
            }};
            ([(c $dst:ident) $cond:tt $($s:tt)*] [JUMPI |]) => {{
                let taken = !zero_word!($cond);
                settle!([$($s)*]);
                if taken {
                    land!(destination!((c $dst)));
                } else {
                    skip!(1);
                }
            }};
        }
        // Defines `fused_op!`, which expands to the body of the fused instruction whose opcode
        // it is given: the checks, then the instructions of its sequence.
        macro_rules! define_fused_op {
            ([] $(($code:tt, [$($first:ident),*], [$($rest:ident),*])),* $(,)?) => {
                macro_rules! fused_op {
                    $(
                        ($code) => {{
                            const REQ: fused::Req = fused::req(
                                &[$(fused::ops::$first),*],
                                &[$(fused::ops::$rest),*],
                            );
                            fused!(REQ);
                            run!(
                                [(o 1) (o 2) (o 3) (o 4) (o 5) (o 6) (o 7) (o 8)]
                                [$($first)* | $($rest)*]
                            );
                        }};
                    )*
                }
            };
        }
        fused_table!(define_fused_op);

        let result = loop {
            if COUNT && *steps >= limit {
                break Fast::Limit;
            }
            // SAFETY: `ip` is at most `code.len() + 32` bytes into `padded`, see above: past the
            // end of the code the loop reads only zero (STOP) bytes, which leave it.
            let op = unsafe { *ip };
            if COUNT {
                *steps += 1;
            }
            match op {
                0x00 | 0xFF => edge!(),
                0x01 => binary!(3, |a, b| a.wrapping_add(b)),
                0x02 => binary!(5, |a, b| a.wrapping_mul(b)),
                0x03 => binary!(3, |a, b| difference(a, b)),
                0x04 => {
                    cold_path();
                    binary!(5, |a, b| if b.is_zero() { U256::ZERO } else { a / b });
                }
                0x06 => {
                    cold_path();
                    binary!(5, |a, b| if b.is_zero() { U256::ZERO } else { a % b });
                }
                0x0B => binary!(5, |b, x| {
                    if b >= U256::from(32u32) {
                        x
                    } else {
                        let b = b.saturating_to::<usize>();
                        let mask = if b == 31 {
                            U256::MAX
                        } else {
                            (U256::ONE << (b * 8 + 8)) - U256::ONE
                        };
                        if x.bit(b * 8 + 7) {
                            x | !mask
                        } else {
                            x & mask
                        }
                    }
                }),
                0x10 => binary!(3, |a, b| flag(less(a, b))),
                0x11 => binary!(3, |a, b| flag(less(b, a))),
                0x12 => binary!(3, |a, b| flag(less(signed(a), signed(b)))),
                0x13 => binary!(3, |a, b| flag(less(signed(b), signed(a)))),
                // EQ
                0x14 => {
                    charge!(3);
                    operands!(2);
                    put!(2, flag(equal!(1, 2)));
                    drop!(1);
                    skip!(1);
                }
                // ISZERO
                0x15 => {
                    charge!(3);
                    operands!(1);
                    put!(1, flag(zero!(1)));
                    skip!(1);
                }
                0x16 => binary!(3, |a, b| a & b),
                0x17 => binary!(3, |a, b| a | b),
                0x18 => binary!(3, |a, b| a ^ b),
                0x19 => unary!(3, |x| !x),
                0x1A => binary!(3, |index, value| match usize::try_from(index) {
                    Ok(index) if index < 32 => U256::from(value.byte(31 - index)),
                    _ => U256::ZERO,
                }),
                0x1B => binary!(3, |shift, value| value << shift),
                0x1C => binary!(3, |shift, value| value >> shift),
                0x1D => binary!(3, |shift, value| value
                    .arithmetic_shr(shift.saturating_to::<usize>())),
                // KECCAK256
                0x20 => {
                    cold_path();
                    charge!(30);
                    operands!(2);
                    let (offset, size) = (at!(1), at!(2));
                    let Some(size) = usize::try_from(size)
                        .ok()
                        .filter(|&size| size <= Self::MEMORY_SIZE_LIMIT)
                    else {
                        break Fast::Halt(HaltReason::OutOfMemory);
                    };
                    let offset = if size == 0 {
                        0
                    } else {
                        memory_range!(offset, size)
                    };
                    charge!(6 * size.div_ceil(32) as i64);
                    // alloy's keccak, which caches hashes of short inputs (mapping slots) in
                    // builds with its `keccak-cache-global` feature, such as reth's.
                    let hash = if size == 0 {
                        alloy_primitives::KECCAK256_EMPTY
                    } else {
                        expand!(offset, size);
                        alloy_primitives::keccak256(&memory[offset..offset + size])
                    };
                    put!(2, U256::from_be_bytes(hash.0));
                    drop!(1);
                    skip!(1);
                }
                // ADDRESS
                0x30 => {
                    charge!(2);
                    push!(word(ctx.this.to()));
                    skip!(1);
                }
                // CALLER
                0x33 => {
                    charge!(2);
                    push!(word(call.by.to()));
                    skip!(1);
                }
                // CALLVALUE
                0x34 => {
                    charge!(2);
                    push!(word(call.eth));
                    skip!(1);
                }
                // CALLDATALOAD, zero-padded past the end of the calldata
                0x35 => unary!(3, |offset| calldata_word(&call.data.0, offset)),
                // CALLDATASIZE
                0x36 => {
                    charge!(2);
                    push!(U256::from(call.data.0.len()));
                    skip!(1);
                }
                // POP
                0x50 => {
                    charge!(2);
                    operands!(1);
                    drop!(1);
                    skip!(1);
                }
                // MLOAD
                0x51 => {
                    charge!(3);
                    operands!(1);
                    let offset = memory_range!(at!(1), 32);
                    expand!(offset, 32);
                    let mut bytes = [0u8; 32];
                    bytes.copy_from_slice(&memory[offset..offset + 32]);
                    put!(1, U256::from_be_bytes(bytes));
                    skip!(1);
                }
                // MSTORE
                0x52 => {
                    charge!(3);
                    operands!(2);
                    let offset = memory_range!(at!(1), 32);
                    expand!(offset, 32);
                    memory[offset..offset + 32].copy_from_slice(&at!(2).to_be_bytes::<32>());
                    drop!(2);
                    skip!(1);
                }
                // MSTORE8
                0x53 => {
                    charge!(3);
                    operands!(2);
                    let offset = memory_range!(at!(1), 1);
                    expand!(offset, 1);
                    memory[offset] = at!(2).byte(0);
                    drop!(2);
                    skip!(1);
                }
                // JUMP
                0x56 => {
                    charge!(8);
                    operands!(1);
                    let dst = jump_target!(at!(1));
                    drop!(1);
                    land!(dst);
                }
                // JUMPI
                0x57 => {
                    charge!(10);
                    operands!(2);
                    if zero!(2) {
                        skip!(1);
                    } else {
                        land!(jump_target!(at!(1)));
                    }
                    drop!(2);
                }
                // PC
                0x58 => {
                    charge!(2);
                    push!(U256::from(pc!()));
                    skip!(1);
                }
                // MSIZE
                0x59 => {
                    charge!(2);
                    push!(U256::from(memory.len()));
                    skip!(1);
                }
                // GAS
                0x5A => {
                    charge!(2);
                    push!(U256::from(remaining.max(0) as u64));
                    skip!(1);
                }
                // JUMPDEST
                0x5B => {
                    charge!(1);
                    skip!(1);
                }
                // PUSH0
                0x5F => {
                    charge!(2);
                    push!(U256::ZERO);
                    skip!(1);
                }
                // PUSH1..PUSH32, DUP1..DUP16 and SWAP1..SWAP16 get an arm per opcode, so that
                // they share the match's jump table and their sizes are constants.
                0x60 => push_n!(1),
                0x61 => push_n!(2),
                0x62 => push_n!(3),
                0x63 => push_n!(4),
                0x64 => push_n!(5),
                0x65 => push_n!(6),
                0x66 => push_n!(7),
                0x67 => push_n!(8),
                0x68 => push_n!(9),
                0x69 => push_n!(10),
                0x6A => push_n!(11),
                0x6B => push_n!(12),
                0x6C => push_n!(13),
                0x6D => push_n!(14),
                0x6E => push_n!(15),
                0x6F => push_n!(16),
                0x70 => push_n!(17),
                0x71 => push_n!(18),
                0x72 => push_n!(19),
                0x73 => push_n!(20),
                0x74 => push_n!(21),
                0x75 => push_n!(22),
                0x76 => push_n!(23),
                0x77 => push_n!(24),
                0x78 => push_n!(25),
                0x79 => push_n!(26),
                0x7A => push_n!(27),
                0x7B => push_n!(28),
                0x7C => push_n!(29),
                0x7D => push_n!(30),
                0x7E => push_n!(31),
                0x7F => push_n!(32),
                0x80 => dup_n!(1),
                0x81 => dup_n!(2),
                0x82 => dup_n!(3),
                0x83 => dup_n!(4),
                0x84 => dup_n!(5),
                0x85 => dup_n!(6),
                0x86 => dup_n!(7),
                0x87 => dup_n!(8),
                0x88 => dup_n!(9),
                0x89 => dup_n!(10),
                0x8A => dup_n!(11),
                0x8B => dup_n!(12),
                0x8C => dup_n!(13),
                0x8D => dup_n!(14),
                0x8E => dup_n!(15),
                0x8F => dup_n!(16),
                0x90 => swap_n!(1),
                0x91 => swap_n!(2),
                0x92 => swap_n!(3),
                0x93 => swap_n!(4),
                0x94 => swap_n!(5),
                0x95 => swap_n!(6),
                0x96 => swap_n!(7),
                0x97 => swap_n!(8),
                0x98 => swap_n!(9),
                0x99 => swap_n!(10),
                0x9A => swap_n!(11),
                0x9B => swap_n!(12),
                0x9C => swap_n!(13),
                0x9D => swap_n!(14),
                0x9E => swap_n!(15),
                0x9F => swap_n!(16),
                0x05 => {
                    cold_path();
                    binary!(5, |a, b| sdiv(a, b));
                }
                0x07 => {
                    cold_path();
                    binary!(5, |a, b| smod(a, b));
                }
                // ADDMOD, MULMOD
                0x08 | 0x09 => {
                    cold_path();
                    charge!(8);
                    operands!(3);
                    let (a, b, m) = (at!(1), at!(2), at!(3));
                    put!(
                        3,
                        if op == 0x08 {
                            a.add_mod(b, m)
                        } else {
                            ops::mulmod::mul_mod(a, b, m)
                        }
                    );
                    drop!(2);
                    skip!(1);
                }
                // EXP: 10 gas and 50 per byte of the exponent (EIP-160)
                0x0A => {
                    cold_path();
                    operands!(2);
                    let (a, b) = (at!(1), at!(2));
                    let bytes = (256 - b.leading_zeros()).div_ceil(8) as i64;
                    charge!(10 + 50 * bytes);
                    put!(2, a.pow(b));
                    drop!(1);
                    skip!(1);
                }
                // ORIGIN, GASPRICE, CODESIZE, RETURNDATASIZE and the block's fields
                0x32 => env!(word(ctx.origin.to())),
                0x38 => env!(U256::from(code_len)),
                0x3A => env!(word(gas_price)),
                0x3D => env!(U256::from(ret.len())),
                0x41 => env!(word(head.coinbase.to())),
                0x42 => env!(word(head.timestamp)),
                0x43 => env!(word(head.number.to())),
                0x44 => env!(word(head.prevrandao)),
                0x45 => env!(word(head.gas_limit)),
                0x46 => env!(word(chain_id)),
                0x48 => env!(word(head.base_fee)),
                // BLOBHASH
                0x49 => unary!(3, |index| usize::try_from(index)
                    .ok()
                    .and_then(|i| blob_hashes.get(i))
                    .map(|hash| word(*hash))
                    .unwrap_or_default()),
                // CALLDATACOPY, CODECOPY: zero-padded past the end of the source
                0x37 | 0x39 => {
                    cold_path();
                    charge!(3);
                    operands!(3);
                    let (dest, offset, size) = (at!(1), at!(2), at!(3));
                    let size = copy_size!(size);
                    let dest = if size == 0 {
                        0
                    } else {
                        memory_range!(dest, size)
                    };
                    if size > 0 {
                        expand!(dest, size);
                    }
                    charge!(3 * size.div_ceil(32) as i64);
                    let source = if op == 0x37 { &call.data.0[..] } else { code };
                    copy_padded(memory, dest, source, offset, size);
                    drop!(3);
                    skip!(1);
                }
                // RETURNDATACOPY: halts on a range past the end of the return data
                0x3E => {
                    cold_path();
                    charge!(3);
                    operands!(3);
                    let (dest, offset, size) = (at!(1), at!(2), at!(3));
                    let size = copy_size!(size);
                    let dest = if size == 0 {
                        0
                    } else {
                        memory_range!(offset, size);
                        memory_range!(dest, size)
                    };
                    let offset = match usize::try_from(offset) {
                        Ok(offset)
                            if offset.checked_add(size).is_some_and(|end| end <= ret.len()) =>
                        {
                            offset
                        }
                        _ => break Fast::Halt(HaltReason::BadCopyRange),
                    };
                    charge!(3 * size.div_ceil(32) as i64);
                    if size > 0 {
                        expand!(dest, size);
                        memory[dest..dest + size].copy_from_slice(&ret[offset..offset + size]);
                    }
                    drop!(3);
                    skip!(1);
                }
                // MCOPY
                0x5E => {
                    cold_path();
                    charge!(3);
                    operands!(3);
                    let (dest, offset, size) = (at!(1), at!(2), at!(3));
                    let size = copy_size!(size);
                    charge!(3 * size.div_ceil(32) as i64);
                    if size > 0 {
                        let dest = memory_range!(dest, size);
                        let offset = memory_range!(offset, size);
                        expand!(offset, size);
                        expand!(dest, size);
                        memory.copy_within(offset..offset + size, dest);
                    }
                    drop!(3);
                    skip!(1);
                }
                // SLOAD of a slot the state holds (or loads without yielding)
                0x54 => {
                    cold_path();
                    operands!(1);
                    // Out-of-gas halts stay with the generic path, which charges before reading.
                    if remaining < 2100 {
                        generic!();
                    }
                    let key = int(at!(1));
                    let Some((val, cold)) = state.get_warm(&ctx.this, &key) else {
                        generic!();
                    };
                    remaining -= if cold { 2100 } else { 100 };
                    if amsterdam {
                        state.access_key(&ctx.this, &key);
                    }
                    put!(1, word(val));
                    skip!(1);
                }
                // SSTORE before Amsterdam's state gas, outside static calls and above the stipend
                0x55 => {
                    cold_path();
                    if amsterdam || ctx.is_static || remaining <= 2300 {
                        generic!();
                    }
                    operands!(2);
                    let (key, val) = (int(at!(1)), int(at!(2)));
                    // Writes only if the gas is there; otherwise the generic path halts. (The
                    // closure gets a copy of the gas left: a closure that borrowed `remaining`
                    // would keep it in memory for the whole loop wherever this is a call.)
                    let (mut gas, mut gas_refund) = (0, 0);
                    let available = remaining;
                    let stored = state.store_warm_if(&ctx.this, &key, val, |cur, org, cold| {
                        let (cost, refunded) = crate::ops::store::sstore_gas(val, cur, org);
                        gas = cost + if cold { 2100 } else { 0 };
                        gas_refund = refunded;
                        available >= gas
                    });
                    if stored != Some(true) {
                        generic!();
                    }
                    remaining -= gas;
                    *refund += gas_refund;
                    drop!(2);
                    skip!(1);
                }
                // TLOAD
                0x5C => {
                    cold_path();
                    charge!(100);
                    operands!(1);
                    let val = state.tget(&ctx.this, &int(at!(1)));
                    put!(1, word(val.unwrap_or_default()));
                    skip!(1);
                }
                // TSTORE outside static calls
                0x5D => {
                    cold_path();
                    if ctx.is_static {
                        generic!();
                    }
                    charge!(100);
                    operands!(2);
                    state.tput(ctx.this, int(at!(1)), int(at!(2)));
                    drop!(2);
                    skip!(1);
                }
                // BALANCE, EXTCODESIZE, EXTCODEHASH of an account the state holds
                0x31 | 0x3B | 0x3F => {
                    cold_path();
                    operands!(1);
                    let acc: Acc = int(at!(1)).to();
                    let value = match op {
                        0x31 => state.balance(&acc).map(word),
                        0x3B => state.code_size(&acc).map(U256::from),
                        _ => state.acc(&acc).map(|account| word(code_hash(&account))),
                    };
                    let Some(value) = value else {
                        generic!();
                    };
                    let cold = state.is_cold_acc(&acc);
                    // EIP-8038 (Amsterdam): reading the code costs another warm access.
                    let warm = if op == 0x3B && spec.state_gas() {
                        200
                    } else {
                        100
                    };
                    let gas = warm + if cold { spec.cold_account_extra() } else { 0 };
                    if remaining < gas {
                        generic!();
                    }
                    remaining -= gas;
                    if cold {
                        state.warm_acc(&acc);
                    }
                    if amsterdam {
                        state.access(&acc);
                    }
                    put!(1, value);
                    skip!(1);
                }
                // SELFBALANCE
                0x47 => {
                    cold_path();
                    let Some(balance) = state.balance(&ctx.this) else {
                        generic!();
                    };
                    charge!(5);
                    if amsterdam {
                        state.access(&ctx.this);
                    }
                    push!(word(balance));
                    skip!(1);
                }
                // LOG0..LOG4 outside static calls. (Listed one by one, like every other opcode:
                // a range, or a catch-all arm, is tested before the match's jump table, on every
                // instruction, and keeps the compiler from giving each arm a jump of its own.)
                #[allow(clippy::manual_range_patterns)]
                0xA0 | 0xA1 | 0xA2 | 0xA3 | 0xA4 => {
                    cold_path();
                    if ctx.is_static {
                        generic!();
                    }
                    let n = (op - 0xA0) as usize;
                    operands!(2 + n);
                    let (offset, size) = (at!(1), at!(2));
                    let size = copy_size!(size);
                    let offset = if size == 0 {
                        0
                    } else {
                        memory_range!(offset, size)
                    };
                    charge!(375 + 375 * n as i64 + 8 * size as i64);
                    if size > 0 {
                        expand!(offset, size);
                    }
                    let data = memory[offset..offset + size].to_vec();
                    // Through a copy of the stack pointer, which the closure may borrow: see
                    // SSTORE.
                    let words = top;
                    // SAFETY: as for `at!`: `operands!` checked that the stack holds the topics.
                    let topics = (0..n).map(|i| int(unsafe { *words.sub(3 + i) })).collect();
                    state.log(&ctx.this, data.into(), topics);
                    drop!(2 + n);
                    skip!(1);
                }
                // The fused instructions: an arm per opcode of `fused_table`, so that they share
                // the match's jump table.
                0xA5 => fused_op!(0xA5),
                0xA6 => fused_op!(0xA6),
                0xA7 => fused_op!(0xA7),
                0xA8 => fused_op!(0xA8),
                0xA9 => fused_op!(0xA9),
                0xAA => fused_op!(0xAA),
                0xAB => fused_op!(0xAB),
                0xAC => fused_op!(0xAC),
                0xAD => fused_op!(0xAD),
                0xAE => fused_op!(0xAE),
                0xAF => fused_op!(0xAF),
                0xB0 => fused_op!(0xB0),
                0xB1 => fused_op!(0xB1),
                0xB2 => fused_op!(0xB2),
                0xB3 => fused_op!(0xB3),
                0xB4 => fused_op!(0xB4),
                0xB5 => fused_op!(0xB5),
                0xB6 => fused_op!(0xB6),
                0xB7 => fused_op!(0xB7),
                0xB8 => fused_op!(0xB8),
                0xB9 => fused_op!(0xB9),
                0xBA => fused_op!(0xBA),
                0xBB => fused_op!(0xBB),
                0xBC => fused_op!(0xBC),
                0xBD => fused_op!(0xBD),
                0xBE => fused_op!(0xBE),
                0xBF => fused_op!(0xBF),
                0xC0 => fused_op!(0xC0),
                0xC1 => fused_op!(0xC1),
                0xC2 => fused_op!(0xC2),
                0xC3 => fused_op!(0xC3),
                0xC4 => fused_op!(0xC4),
                0xC5 => fused_op!(0xC5),
                0xC6 => fused_op!(0xC6),
                0xC7 => fused_op!(0xC7),
                0xC8 => fused_op!(0xC8),
                0xC9 => fused_op!(0xC9),
                0xCA => fused_op!(0xCA),
                0xCB => fused_op!(0xCB),
                0xCC => fused_op!(0xCC),
                0xCD => fused_op!(0xCD),
                0xCE => fused_op!(0xCE),
                0xCF => fused_op!(0xCF),
                0xD0 => fused_op!(0xD0),
                0xD1 => fused_op!(0xD1),
                0xD2 => fused_op!(0xD2),
                0xD3 => fused_op!(0xD3),
                0xD4 => fused_op!(0xD4),
                0xD5 => fused_op!(0xD5),
                0xD6 => fused_op!(0xD6),
                0xD7 => fused_op!(0xD7),
                0xD8 => fused_op!(0xD8),
                0xD9 => fused_op!(0xD9),
                0xDA => fused_op!(0xDA),
                0xDB => fused_op!(0xDB),
                0xDC => fused_op!(0xDC),
                0xDD => fused_op!(0xDD),
                0xDE => fused_op!(0xDE),
                0xDF => fused_op!(0xDF),
                0xE0 => fused_op!(0xE0),
                0xE1 => fused_op!(0xE1),
                0xE2 => fused_op!(0xE2),
                0xE3 => fused_op!(0xE3),
                0xE4 => fused_op!(0xE4),
                0xE5 => fused_op!(0xE5),
                0xE9 => fused_op!(0xE9),
                0xEA => fused_op!(0xEA),
                0xEB => fused_op!(0xEB),
                0xEC => fused_op!(0xEC),
                0xED => fused_op!(0xED),
                0xEE => fused_op!(0xEE),
                0xEF => fused_op!(0xEF),
                0x21 => fused_op!(0x21),
                0x22 => fused_op!(0x22),
                0x23 => fused_op!(0x23),
                0x24 => fused_op!(0x24),
                0x25 => fused_op!(0x25),
                0x26 => fused_op!(0x26),
                0x27 => fused_op!(0x27),
                0x28 => fused_op!(0x28),
                0x29 => fused_op!(0x29),
                0x2A => fused_op!(0x2A),
                0x2B => fused_op!(0x2B),
                0x2C => fused_op!(0x2C),
                0x2D => fused_op!(0x2D),
                0x2E => fused_op!(0x2E),
                0x2F => fused_op!(0x2F),
                0x4C => fused_op!(0x4C),
                0x4D => fused_op!(0x4D),
                0x4E => fused_op!(0x4E),
                0x4F => fused_op!(0x4F),
                0xF6 => fused_op!(0xF6),
                0xF7 => fused_op!(0xF7),
                0xF8 => fused_op!(0xF8),
                0xF9 => fused_op!(0xF9),
                0xFB => fused_op!(0xFB),
                0xFC => fused_op!(0xFC),
                0x1F => fused_op!(0x1F),
                0x0C => fused_op!(0x0C),
                0x0D => fused_op!(0x0D),
                0x0E => fused_op!(0x0E),
                0x0F => fused_op!(0x0F),
                // Every other opcode (calls, creations, returns, halts and the undefined ones),
                // listed for the same reason.
                0x1E | 0x3C | 0x40 | 0x4A | 0x4B | 0xE6 | 0xE7 | 0xE8 | 0xF0 | 0xF1 | 0xF2
                | 0xF3 | 0xF4 | 0xF5 | 0xFA | 0xFD | 0xFE => {
                    generic!();
                }
            }
        };
        if !is_fused {
            table.landed(landed);
        }
        let depth = depth!();
        // SAFETY: the words below `top` are initialized, and it is within the capacity.
        unsafe { stack.set_len(depth) };
        self.pc = pc!();
        self.gas.spent = self.gas.limit - remaining;
        result
    }

    #[inline]
    pub fn step(
        &mut self,
        ctx: &Context,
        call: &Call,
        state: &mut impl State,
    ) -> Result<StepResult> {
        let Some(op) = self.opcode() else {
            return Ok(StepResult::End);
        };
        let name = ops::OPS[op as usize];

        if state.is_tracing() {
            let pc = self.pc;
            let name = if name.starts_with("INVALID/") {
                "INVALID".to_string()
            } else {
                name.to_string()
            };
            let data = self.data(pc);
            let data = if data.is_empty() {
                None
            } else {
                Some(data.into())
            };
            let gas = self.gas.remaining().max(0) as u64;
            self.step = Some(Box::new(Step {
                pc,
                op,
                name,
                data,
                gas,
                stack: self.stack.len(),
                memory: self.memory.len(),
                debug: vec![],
            }));
        }

        // let balance = state.balance(&ctx.this).unwrap_or_default();
        // if let Some(step) = self.step.as_mut() {
        //     step.debug
        //         .push(format!("balance[{:?}]={:?}", ctx.this, balance.as_u128()));
        // };

        match ops::dispatch(op, self, ctx, call, state) {
            Ok(()) => {
                self.apply(state);
                if !is_jump(op) {
                    self.pc += 1;
                }
                if let Some(mut step) = self.step.take() {
                    let cost = step.gas - self.gas.remaining().max(0) as u64;
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!("cost={cost}"));
                    if self.gas.refund != 0 {
                        step.debug.push(format!("gas_refund={}", self.gas.refund));
                    }
                    state.emit(Event::Step(*step));
                }
                Ok(StepResult::Ok)
            }
            Err(EvmYield::Fetch(fetch)) => {
                self.reset();
                Ok(StepResult::Fetch(fetch))
            }
            Err(EvmYield::Halt(reason)) => {
                self.apply(state);
                if let Some(mut step) = self.step.take() {
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!("HALT:{:?}", reason));
                    state.emit(Event::Step(*step));
                }
                Ok(StepResult::Halt(reason))
            }
            Err(EvmYield::Return(ret)) => {
                self.apply(state);
                if let Some(mut step) = self.step.take() {
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!("RETURN:size={}", ret.len()));
                    state.emit(Event::Step(*step));
                }
                Ok(StepResult::Return(ret))
            }
            Err(EvmYield::Revert(ret)) => {
                self.apply(state);
                if let Some(mut step) = self.step.take() {
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!("REVERT:size={}", ret.len()));
                    state.emit(Event::Step(*step));
                }
                Ok(StepResult::Revert(ret))
            }
            Err(EvmYield::Call(call, mode)) => {
                self.apply(state);
                if let Some(mut step) = self.step.take() {
                    step.gas = self.gas.remaining().max(0) as u64;
                    step.stack = self.stack.len();
                    step.memory = self.memory.len();
                    step.debug.push(format!(
                        "CALL:to={},gas={}",
                        call.to.unwrap_or_default(),
                        call.gas
                    ));
                    if !call.eth.is_zero() {
                        step.debug.push(format!("CALL:eth={}", call.eth));
                    }
                    step.debug.push(format!("CALL:mode={mode:?}"));
                    state.emit(Event::Step(*step));
                }
                self.call = Some(call);
                Ok(StepResult::Call(mode))
            }
        }
    }
}

/// The word of `data` at `offset` as CALLDATALOAD reads it: zero bytes where `data` ends.
#[inline(always)]
fn calldata_word(data: &[u8], offset: U256) -> U256 {
    let mut bytes = [0u8; 32];
    if let Ok(offset) = usize::try_from(offset)
        && offset < data.len()
    {
        // A whole word is one unaligned load. (A copy from a subslice is not: the compiler
        // merges it with the tail's copy into a memcpy call.)
        if offset + 32 <= data.len() {
            // SAFETY: `offset + 32 <= data.len()`, so the 32 bytes read are in `data`;
            // `[u8; 32]` has no alignment or validity requirement.
            bytes = unsafe {
                data.as_ptr()
                    .add(offset)
                    .cast::<[u8; 32]>()
                    .read_unaligned()
            };
        } else {
            let len = data.len() - offset;
            bytes[..len].copy_from_slice(&data[offset..]);
        }
    }
    U256::from_be_bytes(bytes)
}

/// A word as its high and low halves.
#[inline(always)]
fn halves(word: U256) -> (u128, u128) {
    let [a, b, c, d] = word.into_limbs();
    (
        u128::from(d) << 64 | u128::from(c),
        u128::from(b) << 64 | u128::from(a),
    )
}

/// Whether `a < b`: the borrow out of `a - b`. Written out here, like [`difference`], so that
/// it is always part of the fast path's loop: when the compiler leaves `ruint`'s own as a call,
/// the loop's gas, stack pointer and instruction pointer must survive that call in its hottest
/// instructions, and end up in memory.
#[inline(always)]
fn less(a: U256, b: U256) -> bool {
    let ((a_high, a_low), (b_high, b_low)) = (halves(a), halves(b));
    let (_, borrow) = a_low.overflowing_sub(b_low);
    let (high, first) = a_high.overflowing_sub(b_high);
    let (_, second) = high.overflowing_sub(u128::from(borrow));
    first | second
}

/// `a - b`, wrapping.
#[inline(always)]
fn difference(a: U256, b: U256) -> U256 {
    let ((a_high, a_low), (b_high, b_low)) = (halves(a), halves(b));
    let (low, borrow) = a_low.overflowing_sub(b_low);
    let high = a_high.wrapping_sub(b_high).wrapping_sub(u128::from(borrow));
    U256::from_limbs([
        low as u64,
        (low >> 64) as u64,
        high as u64,
        (high >> 64) as u64,
    ])
}

/// Signed division, rounding toward zero; zero for a zero divisor.
#[inline(always)]
fn sdiv(a: U256, b: U256) -> U256 {
    if b.is_zero() {
        return U256::ZERO;
    }
    let (sign_a, sign_b) = (a.bit(255), b.bit(255));
    let abs_a = if sign_a { a.wrapping_neg() } else { a };
    let abs_b = if sign_b { b.wrapping_neg() } else { b };
    let result = abs_a / abs_b;
    if sign_a != sign_b {
        result.wrapping_neg()
    } else {
        result
    }
}

/// Signed remainder, with the sign of the dividend; zero for a zero divisor.
#[inline(always)]
fn smod(a: U256, b: U256) -> U256 {
    if b.is_zero() {
        return U256::ZERO;
    }
    let sign_a = a.bit(255);
    let abs_a = if sign_a { a.wrapping_neg() } else { a };
    let abs_b = if b.bit(255) { b.wrapping_neg() } else { b };
    let result = abs_a % abs_b;
    if sign_a && !result.is_zero() {
        result.wrapping_neg()
    } else {
        result
    }
}

/// Grows `memory` with zeros up to `end`, past its length. Growth of up to [`GROW_INLINE`] bytes,
/// the common case of an instruction touching the next words, writes a constant length into
/// reserved capacity, which compiles to a few vector stores instead of a call to `memset`.
#[inline(always)]
fn grow_zeroed(memory: &mut Vec<u8>, end: usize) {
    let len = memory.len();
    debug_assert!(end > len);
    if end - len <= GROW_INLINE {
        memory.reserve(GROW_INLINE);
        // SAFETY: `reserve` leaves room for `GROW_INLINE` bytes past `len`, so the write stays in
        // the allocation, and it initializes every byte up to `end <= len + GROW_INLINE` before
        // `set_len` exposes them.
        unsafe {
            memory.as_mut_ptr().add(len).write_bytes(0, GROW_INLINE);
            memory.set_len(end);
        }
    } else {
        memory.resize(end, 0);
    }
}

/// See [`grow_zeroed`].
const GROW_INLINE: usize = 256;

/// Copies `size` bytes of `source` at `offset` to `memory` at `dest` (which covers them), with
/// zeros past the end of `source`.
#[inline(always)]
fn copy_padded(memory: &mut [u8], dest: usize, source: &[u8], offset: U256, size: usize) {
    let lo = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(source.len());
    let hi = lo.saturating_add(size).min(source.len());
    let copied = hi - lo;
    memory[dest..dest + copied].copy_from_slice(&source[lo..hi]);
    memory[dest + copied..dest + size].fill(0);
}

/// EXTCODEHASH of an account: zero for an empty account, the empty code's hash for an account
/// with a balance or a nonce but no code (EIP-1052, EIP-161).
#[inline]
pub(crate) fn code_hash(account: &crate::state::Account) -> Int {
    if account.code.0.is_empty() && account.nonce.is_zero() && account.value.is_zero() {
        Int::ZERO
    } else if account.code.1.is_zero() && account.code.0.is_empty() {
        Int::new(alloy_primitives::KECCAK256_EMPTY.0)
    } else {
        account.code.1
    }
}

/// Empties a buffer that a frame kept built reuses, keeping its allocation unless that is larger
/// than the memories kept for reuse are.
pub(crate) fn empty(buffer: &mut Vec<u8>) {
    if buffer.capacity() > spare::MEMORY {
        *buffer = Vec::new();
    } else {
        buffer.clear();
    }
}

/// The range of `size` bytes at `offset` as numbers, if [`mem_check_int`] passes it; an empty
/// range, which may start anywhere, as one that starts at zero.
#[inline]
fn memory_range(offset: U256, size: U256) -> Option<(usize, usize)> {
    if size.is_zero() {
        return Some((0, 0));
    }
    let size = usize::try_from(size)
        .ok()
        .filter(|&size| size <= Evm::MEMORY_SIZE_LIMIT)?;
    Some((memory_offset(offset, size)?, size))
}

/// Returns `offset` if `size` bytes at it fit in [`Evm::MEMORY_SIZE_LIMIT`], like
/// [`mem_check_int`] for a nonzero `size`.
#[inline(always)]
fn memory_offset(offset: U256, size: usize) -> Option<usize> {
    usize::try_from(offset)
        .ok()
        .filter(|&offset| offset <= Evm::MEMORY_SIZE_LIMIT - size)
}

/// Converts an [`Int`] to a stack word.
#[inline(always)]
pub fn word(int: Int) -> U256 {
    U256::from_be_bytes(int.to_bytes())
}

/// Converts a stack word to an [`Int`].
#[inline(always)]
pub fn int(word: U256) -> Int {
    Int::new(word.to_be_bytes())
}

/// Check memory range using 256-bit values (avoids truncation before check).
pub fn mem_check_int(offset: Int, size: Int) -> EvmResult<()> {
    // A zero-length range does not touch memory, so its offset is irrelevant.
    if size.is_zero() {
        return Ok(());
    }
    let limit = Int::from(Evm::MEMORY_SIZE_LIMIT);
    // Bounding both operands first keeps their 256-bit sum from wrapping.
    if size > limit || offset > limit {
        return Err(EvmYield::Halt(HaltReason::OutOfMemory));
    }
    let add = lift(|[a, b]| a + b);
    if add([offset, size]) > limit {
        return Err(EvmYield::Halt(HaltReason::OutOfMemory));
    }
    Ok(())
}

pub fn mem_check(offset: usize, size: usize) -> EvmResult<()> {
    let limit = Evm::MEMORY_SIZE_LIMIT;
    if size <= limit && offset <= limit.saturating_sub(size) {
        return Ok(());
    }
    Err(EvmYield::Halt(HaltReason::OutOfMemory))
}

/// The `JUMPDEST` instructions of a contract's code, which excludes `0x5B` bytes in PUSH data: one
/// bit per code byte, least significant bit first (bit `pc % 8` of byte `pc / 8` is set for a
/// `JUMPDEST` at `pc`), the layout evm2 (and reth's stored bytecode) uses.
#[derive(Debug)]
pub struct JumpTable {
    /// One bit per code byte, set at each `JUMPDEST` instruction.
    bits: Box<[u8]>,
    /// The code followed by [`JumpTable::PADDING`] zero (STOP) bytes, so that [`Evm::fast_run`]
    /// reads opcodes and PUSH data without bound checks. In a fused table, the first opcode of
    /// each sequence in [`fused_table`] is replaced by its fused opcode (see [`fused`]).
    padded: Box<[u8]>,
    /// Whether the sequences of `padded` are fused.
    fused: bool,
    /// The jumps frames took in the code with this table, see [`Self::due`].
    landed: AtomicU32,
}

impl JumpTable {
    /// Zero bytes after the code in `padded`: the most a PUSH32 at the last byte reads past it,
    /// plus the opcode at the position after that. No fused instruction is longer.
    const PADDING: usize = 33;

    /// The bytes of code that a jump taken in the code repays fusing: fusing takes time in
    /// proportion to the code's length, and then saves time in proportion to the instructions
    /// run (which jumps count well: one about every fifteen), so it pays only for code that
    /// keeps running. Measured, fusing a byte costs about what an eighth of a jump's worth of
    /// instructions saves once fused. Code is fused when it has run that much: had it been
    /// fused from the start, it would have just repaid the cost, and code that ran this much
    /// tends to run on.
    const REPAID: usize = 8;

    fn padded(code: &[u8]) -> Box<[u8]> {
        let mut padded = Vec::with_capacity(code.len() + Self::PADDING);
        padded.extend_from_slice(code);
        padded.resize(code.len() + Self::PADDING, 0);
        padded.into()
    }

    /// Analyses `code`, skipping the immediate data of PUSH1-PUSH32.
    pub fn new(code: &[u8]) -> Self {
        const JUMPDEST: u8 = 0x5B;
        const PUSH1: u8 = 0x60;
        const PUSH32: u8 = 0x7F;
        let mut bits = vec![0u8; code.len().div_ceil(8)];
        let mut pc = 0;
        while let Some(&op) = code.get(pc) {
            if op == JUMPDEST {
                bits[pc / 8] |= 1 << (pc % 8);
            }
            pc += 1;
            if (PUSH1..=PUSH32).contains(&op) {
                pc += usize::from(op - PUSH1) + 1;
            }
        }
        Self {
            bits: bits.into(),
            padded: Self::padded(code),
            fused: false,
            landed: AtomicU32::new(0),
        }
    }

    /// A table of `code` from a finished analysis of it in the same layout (evm2's SIMD one, or
    /// reth's stored table).
    pub fn from_bitmap(bitmap: &[u8], code: &[u8]) -> Self {
        Self {
            bits: bitmap.into(),
            padded: Self::padded(code),
            fused: false,
            landed: AtomicU32::new(0),
        }
    }

    /// This table with the instruction sequences of its code fused (see [`fused_table`]).
    pub fn fused(&self) -> Self {
        let mut padded = self.padded.to_vec();
        if !self.fused {
            let len = padded.len().saturating_sub(Self::PADDING);
            fused::fuse(&mut padded, len);
        }
        Self {
            bits: self.bits.clone(),
            padded: padded.into(),
            fused: true,
            landed: AtomicU32::new(0),
        }
    }

    /// Starts loading the start of the table's copy of the code, which a frame reads first.
    pub fn prefetch(&self) {
        let code = self.padded.as_ptr();
        prefetch(code);
        prefetch(code.wrapping_add(64));
    }

    /// Whether the instruction sequences of the code are fused.
    pub fn is_fused(&self) -> bool {
        self.fused
    }

    /// The opcode of `code` at `pc` as this table's copy of the code has it; `None` where the
    /// copy does not have the original opcode (past the end, or a fused opcode), or is not a
    /// copy of code this long.
    fn original(&self, code: &[u8], pc: usize) -> Option<u8> {
        if pc >= code.len() || self.padded.len() != code.len() + Self::PADDING {
            return None;
        }
        let op = self.padded[pc];
        (!self.fused || !fused::replaces(op)).then_some(op)
    }

    /// Records the `jumps` a frame took while it ran the code with this table.
    pub fn landed(&self, jumps: u32) {
        // Not one atomic step: a count lost between threads only delays the fusing.
        let landed = self.landed.load(Ordering::Relaxed).saturating_add(jumps);
        self.landed.store(landed, Ordering::Relaxed);
    }

    /// Whether the code has run enough to repay fusing it (see [`Self::REPAID`]), in a table
    /// that is not fused. Whoever keeps the table then replaces it with [`Self::fused`].
    pub fn due(&self) -> bool {
        let code = self.padded.len().saturating_sub(Self::PADDING);
        !self.fused && self.landed.load(Ordering::Relaxed) as usize >= code / Self::REPAID
    }

    /// Returns whether `pc` is a `JUMPDEST` instruction.
    pub fn contains(&self, pc: usize) -> bool {
        self.bits
            .get(pc / 8)
            .is_some_and(|bits| bits & (1 << (pc % 8)) != 0)
    }
}

/// The word a PUSHn pushes for its `N` (at most 32) immediate bytes, built limb by limb from
/// big-endian 8-byte loads rather than through a padded buffer.
#[inline(always)]
fn push_value<const N: usize>(data: &[u8; N]) -> U256 {
    let mut limbs = [0u64; 4];
    let mut i = 0;
    while i < N.div_ceil(8) {
        let end = N - 8 * i;
        limbs[i] = if end >= 8 {
            u64::from_be_bytes(data[end - 8..end].try_into().unwrap_or_default())
        } else {
            data[..end]
                .iter()
                .fold(0u64, |word, &byte| (word << 8) | u64::from(byte))
        };
        i += 1;
    }
    U256::from_limbs(limbs)
}

/// Whether [`store_word`] writes a word as one 32-byte store.
const WHOLE_WORDS: bool = cfg!(all(target_arch = "x86_64", target_feature = "avx"));

/// Writes a word of the stack as one 32-byte store where the target has such a store.
///
/// A load is served from the store buffer only by a single store that covers it. Sums and
/// constants come out of general registers, and written from there limb by limb, a word that is
/// then copied whole (DUP, SWAP, MSTORE, AND) has to wait until its four stores have reached the
/// cache. Written whole, a word serves whatever reads it next, whole or by limbs.
///
/// The compiler would write a word it put together from two halves as two 16-byte stores,
/// which serve a whole load no better. The empty assembly block hides where the vector came
/// from (it emits no instruction and touches no memory), and so the store stays one.
///
/// # Safety
///
/// `slot` is valid for a write of a word.
#[inline(always)]
unsafe fn store_word(slot: *mut U256, value: U256) {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx"))]
    {
        use core::arch::x86_64::{__m256i, _mm256_set_epi64x, _mm256_storeu_si256};
        let [a, b, c, d] = value.into_limbs();
        // SAFETY: the caller's; the store is unaligned, and a word is four limbs, least
        // significant first. The assembly block is empty.
        unsafe {
            let mut word = _mm256_set_epi64x(d as i64, c as i64, b as i64, a as i64);
            core::arch::asm!(
                "/* {0} */",
                inout(ymm_reg) word,
                options(pure, nomem, nostack, preserves_flags)
            );
            _mm256_storeu_si256(slot.cast::<__m256i>(), word);
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx")))]
    // SAFETY: the caller's.
    unsafe {
        slot.write(value)
    }
}

fn is_jump(op: u8) -> bool {
    op == 0x56 || op == 0x57
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_values_match_padded_big_endian() {
        fn check<const N: usize>() {
            let data: Vec<u8> = (1..=N as u8).map(|b| b.wrapping_mul(37)).collect();
            let mut bytes = [0u8; 32];
            bytes[32 - N..].copy_from_slice(&data);
            let data: [u8; N] = data.try_into().unwrap();
            assert_eq!(
                push_value::<N>(&data),
                U256::from_be_bytes(bytes),
                "PUSH{N}"
            );
        }
        check::<1>();
        check::<7>();
        check::<8>();
        check::<9>();
        check::<16>();
        check::<20>();
        check::<31>();
        check::<32>();
    }

    /// How a run ended, with what the executor or a later instruction can observe of it. After
    /// a halt the frame's gas is drained and its stack and memory dropped, so only the reason
    /// (and the instructions counted) remain.
    #[derive(Debug, PartialEq)]
    struct Outcome {
        result: String,
        steps: Option<u64>,
        frame: Option<(usize, i64, Vec<U256>, Vec<u8>)>,
    }

    /// How [`outcome`] runs code: with a trace recorded, so on the generic path; on the fast
    /// path; on the fast path with the code's sequences fused.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Path {
        Generic,
        Fast,
        Fused,
    }

    /// Runs `code` on `path`.
    fn outcome(code: &[u8], path: Path, gas: u64, limit: u64) -> Outcome {
        let mut state = crate::cache::Cache::new();
        state.set_journal_only(path != Path::Generic);
        assert_eq!(state.records_trace(), path == Path::Generic);
        let mut evm = Evm::new(
            Head::default(),
            code.to_vec(),
            gas,
            Int::ONE,
            Int::ONE,
            vec![],
        );
        if path == Path::Fused {
            evm.set_jump_table(Arc::new(JumpTable::new(code).fused()));
        }
        let (ctx, call) = (crate::ops::tests::ctx(), crate::ops::tests::call());
        let (result, steps) = evm.run(&ctx, &call, &mut state, limit).unwrap();
        let halted = matches!(result, StepResult::Halt(_));
        let result = match result {
            StepResult::End => "end".to_string(),
            StepResult::Ok => "limit".to_string(),
            StepResult::Return(ret) => format!("return {}", ret.len()),
            // A return the fast path's `run` makes itself.
            StepResult::Exit {
                size,
                revert: false,
                ..
            } => format!("return {size}"),
            StepResult::Halt(reason) => format!("halt {reason:?}"),
            _ => "other".to_string(),
        };
        Outcome {
            result,
            // Without a limit the fast path does not count.
            steps: (limit != u64::MAX).then_some(steps),
            frame: (!halted)
                .then(|| (evm.pc, evm.gas.spent, evm.stack.clone(), evm.memory.clone())),
        }
    }

    /// A small deterministic generator (xorshift), so failures reproduce.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn pick<T: Copy>(&mut self, items: &[T]) -> T {
            items[self.below(items.len())]
        }

        fn word(&mut self) -> U256 {
            U256::from_limbs([self.next(), self.next(), self.next(), self.next()])
        }
    }

    /// Appends `op` with PUSH data: jump destinations for PUSH2 from `targets`, otherwise
    /// values that make comparisons, shifts and memory offsets take their different paths.
    fn emit(code: &mut Vec<u8>, op: u8, targets: &[usize], rng: &mut Rng) {
        code.push(op);
        match op {
            0x60 => {
                let random = rng.next() as u8;
                code.push(rng.pick(&[0, 1, 0x20, 0x40, 0x80, 0xA0, 0xFF, random]));
            }
            0x61 => code.extend((rng.pick(targets) as u16).to_be_bytes()),
            0x63 => code.extend(rng.pick(&[0x1234_5678u32, 0, u32::MAX]).to_be_bytes()),
            0x62 | 0x64..=0x7F => {
                let random = rng.next() as u8;
                let fill = rng.pick(&[0xFF, random]);
                code.extend((0..op - 0x5F).map(|i| fill.wrapping_add(i)));
            }
            _ => {}
        }
    }

    /// Stack words for the same purpose: `dest` is a `JUMPDEST`, `dest + 1` is not.
    fn operand(dest: usize, rng: &mut Rng) -> U256 {
        match rng.below(12) {
            0 => U256::ZERO,
            1 => U256::ONE,
            2 => U256::from(0x20u32),
            3 => U256::from(0x1234_5678u32),
            4 | 5 => U256::from(dest),
            6 => U256::from(dest + 1),
            7 => U256::MAX,
            8 => U256::ONE << 255,
            9 => U256::from(0x4000u32),
            10 => U256::ONE << 40,
            _ => rng.word(),
        }
    }

    /// Checks that `code` ends the same way on every path: without a step limit for `gas`
    /// (every value, to run out at each instruction), and with the step limits in `limits`.
    fn compare(
        code: &[u8],
        gas: impl Iterator<Item = u64>,
        limits: impl Iterator<Item = u64> + Clone,
    ) {
        for gas in gas {
            for limit in [u64::MAX].into_iter().chain(limits.clone()) {
                let generic = outcome(code, Path::Generic, gas, limit);
                for path in [Path::Fast, Path::Fused] {
                    assert_eq!(
                        outcome(code, path, gas, limit),
                        generic,
                        "{path:?}, gas {gas}, limit {limit}, code {}",
                        hex::encode(code)
                    );
                }
            }
        }
    }

    #[test]
    fn words_are_stored_whole_as_written() {
        let mut rng = Rng(0xD1B5_4A32_D192_ED03);
        for _ in 0..1000 {
            let random = rng.word();
            let word = rng.pick(&[U256::ZERO, U256::ONE, U256::MAX, random]);
            let mut slots = [U256::MAX, U256::ZERO, U256::MAX];
            // SAFETY: the second slot is valid for a write.
            unsafe { store_word(slots.as_mut_ptr().add(1), word) };
            assert_eq!(slots, [U256::MAX, word, U256::MAX]);
        }
    }

    #[test]
    fn code_is_fused_once_it_ran_enough() {
        // JUMPDEST PUSH2 0 JUMP: a loop of 12 gas a turn, in 1000 bytes of code.
        let mut code = vec![0x5B, 0x61, 0x00, 0x00, 0x56];
        code.resize(1000, 0x00);
        let due = (code.len() / JumpTable::REPAID) as u64;
        let mut cache = crate::cache::Cache::new();
        cache.set_journal_only(true);
        let hash = Int::from(7u64);
        let (ctx, call) = (crate::ops::tests::ctx(), crate::ops::tests::call());
        // Each frame runs out of gas after `turns` jumps.
        let turns = due / 4 + 1;
        for frame in 0..8 {
            let table = cache.jump_table_with(&hash, || JumpTable::new(&code));
            assert_eq!(table.is_fused(), frame * turns >= due, "frame {frame}");
            assert_eq!(table.padded.starts_with(&code), !table.is_fused());
            let gas = 12 * turns + 5;
            let mut evm = Evm::new(
                Head::default(),
                code.clone(),
                gas,
                Int::ONE,
                Int::ONE,
                vec![],
            );
            evm.set_jump_table(table);
            let (result, _) = evm.run(&ctx, &call, &mut cache, u64::MAX).unwrap();
            assert!(matches!(result, StepResult::Halt(HaltReason::OutOfGas)));
        }
        // A table on its own (for code without a hash, such as init code) stays as it is.
        let table = JumpTable::new(&code);
        table.landed(u32::MAX);
        table.landed(1);
        assert!(table.due() && !table.is_fused() && !table.fused().due());
    }

    #[test]
    fn fused_opcodes_are_undefined() {
        for &(code, _) in fused::PATTERNS {
            assert!(
                crate::ops::OPS[usize::from(code)].starts_with("INVALID/"),
                "{code:#04x} is an instruction"
            );
        }
    }

    /// Every fused instruction against the generic path: with too few operands, with a stack
    /// at its limit, with every amount of gas up to enough, with every step limit, with jumps
    /// taken, not taken and invalid.
    #[test]
    fn fused_instructions_match_the_generic_path() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for &(fused, pattern) in fused::PATTERNS {
            let req = fused::req(&pattern[..1], &pattern[1..]).operands;
            // Stack heights around what the sequence needs, then heights around the limit.
            let heights = (0..=req + 2).map(|height| (0, height));
            let limit = Evm::STACK_SIZE_LIMIT;
            let full = (0..=3).map(|free| (limit - free - (req + 1), req + 1));
            for (fill, height) in heights.chain(full) {
                for _ in 0..if fill == 0 { 6 } else { 2 } {
                    // PUSH0s, operands, the sequence, then where it falls through to and where
                    // it jumps to, each leaving its mark on the stack.
                    let length: usize = pattern
                        .iter()
                        .map(|&op| {
                            1 + usize::from(op.saturating_sub(0x5F))
                                * usize::from((0x60..0x80).contains(&op))
                        })
                        .sum();
                    let start = fill + 33 * height;
                    let dest = start + length + 4;
                    let mut code = vec![0x5F; fill];
                    for _ in 0..height {
                        code.push(0x7F);
                        code.extend(operand(dest, &mut rng).to_be_bytes::<32>());
                    }
                    for &op in pattern {
                        emit(&mut code, op, &[dest, dest, dest + 1, 0xFFFF], &mut rng);
                    }
                    assert_eq!(code.len(), start + length);
                    // (A `JUMPDEST` first: it is in no sequence, so it ends this one.)
                    code.extend([0x5B, 0x60, 0xAA, 0x00, 0x5B, 0x60, 0xBB, 0x00]);
                    assert_eq!(code[dest], 0x5B);
                    let table = JumpTable::new(&code);
                    assert_eq!(table.padded[start], code[start]);
                    assert_eq!(table.fused().padded[start], fused, "not fused");

                    let before = 2 * fill as u64 + 3 * height as u64;
                    let steps = (fill + height) as u64;
                    let enough = outcome(&code, Path::Generic, 10_000_000, u64::MAX);
                    let total = enough.frame.map_or(before + 60, |frame| frame.1 as u64);
                    let gas = (before.saturating_sub(1)..=(total + 3).min(before + 120))
                        .chain(total.saturating_sub(1)..=total + 3);
                    let limits = steps.saturating_sub(1)..=steps + pattern.len() as u64 + 4;
                    if fill == 0 {
                        compare(&code, gas, limits);
                    } else {
                        // Long runs: fewer of them.
                        compare(&code, gas.step_by(3), limits.step_by(4));
                    }
                }
            }
        }
    }

    /// Random programs of the instructions that fuse (and a few that do not), so that sequences
    /// overlap, are entered in the middle by jumps, and run out of gas or stack anywhere.
    #[test]
    fn random_programs_match_the_generic_path() {
        const OPS: &[u8] = &[
            0x01, 0x03, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x1B, 0x1C, 0x50, 0x50, 0x51,
            0x52, 0x56, 0x57, 0x57, 0x5B, 0x5B, 0x5F, 0x60, 0x60, 0x60, 0x60, 0x61, 0x61, 0x61,
            0x63, 0x73, 0x7F, 0x80, 0x80, 0x81, 0x81, 0x82, 0x83, 0x84, 0x85, 0x90, 0x90, 0x91,
            0x92, 0x93, 0x02, 0x19, 0x58, 0xA5, 0xB0, 0x21, 0xEF, 0x08, 0x09, 0x09, 0x35, 0x86,
            0x0D, 0x2E, 0xFC,
        ];
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        for round in 0..3000 {
            // Destinations first, so that most PUSH2s can hold one: each is a `JUMPDEST` only if
            // the instructions happen to put one there.
            let size = 20 + rng.below(60);
            let targets: Vec<usize> = (0..6).map(|_| rng.below(size * 2)).collect();
            let mut code = Vec::new();
            for _ in 0..size {
                if targets.contains(&code.len()) {
                    code.push(0x5B);
                }
                emit(&mut code, rng.pick(OPS), &targets, &mut rng);
            }
            let gas = [0, 1, 7, 20 + rng.below(100), 300, 5_000].map(|gas| gas as u64);
            let limits = [0, 1, 2, 3, 5, 8, 13 + rng.below(40), 400].map(|limit| limit as u64);
            if round % 4 == 0 {
                compare(&code, (0..150).chain([5_000]), limits.into_iter());
            } else {
                compare(&code, gas.into_iter(), limits.into_iter());
            }
        }
    }

    /// Prints what fusing costs per byte of code: `cargo test --release -p yevm-core --lib
    /// fusing_speed -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn fusing_speed() {
        const OPS: &[u8] = &[
            0x01, 0x03, 0x10, 0x14, 0x15, 0x16, 0x1B, 0x50, 0x50, 0x51, 0x52, 0x56, 0x57, 0x5B,
            0x60, 0x60, 0x60, 0x61, 0x61, 0x63, 0x73, 0x7F, 0x80, 0x81, 0x82, 0x90, 0x91, 0x54,
            0x35, 0x20, 0xF1, 0x00,
        ];
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut code = Vec::new();
        while code.len() < 24_000 {
            emit(&mut code, rng.pick(OPS), &[0x100, 0x200], &mut rng);
        }
        let mut padded = code.clone();
        padded.resize(code.len() + JumpTable::PADDING, 0);
        let rounds = 2_000;
        let started = std::time::Instant::now();
        let mut fused = 0usize;
        for _ in 0..rounds {
            let mut copy = padded.clone();
            fused::fuse(&mut copy, code.len());
            fused += usize::from(copy[0]);
        }
        let with = started.elapsed();
        let started = std::time::Instant::now();
        for _ in 0..rounds {
            let copy = padded.clone();
            fused += usize::from(copy[0]);
        }
        let without = started.elapsed();
        let per_byte = (with - without).as_nanos() as f64 / (rounds * code.len()) as f64;
        println!("fuse: {per_byte:.2} ns per byte of code ({fused})");
    }

    #[test]
    fn pending_warm_ups_are_warm() {
        let acc = Acc::from(7u64);
        let mut evm = Evm::new(Head::default(), vec![], 1000, Int::ONE, Int::ONE, vec![]);
        let state = crate::ops::tests::state();
        assert!(evm.is_cold_acc(&state, &acc));
        evm.warm_acc(&acc);
        assert!(!evm.is_cold_acc(&state, &acc));
    }

    #[test]
    fn zero_length_ranges_accept_any_offset() {
        assert!(mem_check_int(Int::MAX, Int::ZERO).is_ok());
        assert!(matches!(
            mem_check_int(Int::MAX, Int::ONE),
            Err(EvmYield::Halt(HaltReason::OutOfMemory))
        ));
    }

    #[test]
    fn jumpdests_skip_push_data() {
        // JUMPDEST PUSH2 0x5B5B JUMPDEST PUSH1 (truncated)
        let table = JumpTable::new(&[0x5B, 0x61, 0x5B, 0x5B, 0x5B, 0x60]);
        let jumpdests: Vec<_> = (0..7).map(|pc| table.contains(pc)).collect();
        assert_eq!(jumpdests, [true, false, false, false, true, false, false]);
    }

    #[test]
    fn bitmap_tables_match_the_analysis() {
        // 70 bytes, so the bitmap ends in a partial byte.
        let mut code = vec![0x5B; 70];
        code[3] = 0x61; // PUSH2 hides 4 and 5
        code[66] = 0x7F; // PUSH32 runs past the end
        let analysed = JumpTable::new(&code);
        let mut bitmap = vec![0u8; code.len().div_ceil(8)];
        for pc in (0..code.len()).filter(|&pc| analysed.contains(pc)) {
            bitmap[pc / 8] |= 1 << (pc % 8);
        }
        let table = JumpTable::from_bitmap(&bitmap, &code);
        for pc in 0..80 {
            assert_eq!(table.contains(pc), analysed.contains(pc), "pc {pc}");
        }
        assert!(table.contains(65) && !table.contains(4) && !table.contains(67));
    }
}
