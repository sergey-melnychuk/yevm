//! MULMOD for a modulus used again and again.
//!
//! Contracts that do field arithmetic (proof verifiers, hashes over a prime field) multiply
//! modulo the same few primes thousands of times in a transaction. Dividing the 512-bit product
//! by the modulus each time is most of what a MULMOD costs; Barrett reduction replaces the
//! division with two multiplications by `mu = floor(2^512 / modulus)`, which depends only on the
//! modulus and is kept here for the moduli a thread has just used.

use std::cell::RefCell;

use yevm_base::math::U256;

/// A modulus of four limbs (the highest nonzero) with its `mu`, both least significant limb
/// first.
#[derive(Clone, Copy)]
struct Reducer {
    modulus: [u64; 4],
    mu: [u64; 5],
}

impl Reducer {
    const EMPTY: Self = Self {
        modulus: [0; 4],
        mu: [0; 5],
    };

    /// `None` when `mu` does not fit five limbs: for a modulus below `2^192`, or `2^192` itself.
    fn new(modulus: &[u64; 4]) -> Option<Self> {
        type Wide = alloy_primitives::Uint<576, 9>;
        if modulus[3] == 0 {
            return None;
        }
        let mut power = [0u64; 9];
        power[8] = 1;
        let mut divisor = [0u64; 9];
        divisor[..4].copy_from_slice(modulus);
        let quotient = Wide::from_limbs(power) / Wide::from_limbs(divisor);
        let quotient = quotient.as_limbs();
        if quotient[5..].iter().any(|&limb| limb != 0) {
            return None;
        }
        let mut mu = [0u64; 5];
        mu.copy_from_slice(&quotient[..5]);
        Some(Self {
            modulus: *modulus,
            mu,
        })
    }

    /// `a * b mod modulus` by Barrett reduction (Handbook of Applied Cryptography, 14.42, with
    /// base `2^64` and `k = 4`): the quotient estimate `q3` is at most 2 below the true
    /// quotient, so `x - q3 * modulus` is below `3 * modulus < 2^320`, and computing it in five
    /// limbs loses nothing.
    #[inline(always)]
    fn mul_mod(&self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let modulus = &self.modulus;
        // x = a * b
        let mut x = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0;
            for j in 0..4 {
                (x[i + j], carry) = mac(x[i + j], a[i], b[j], carry);
            }
            x[i + 4] = carry;
        }
        // q3 = floor(floor(x / 2^192) * mu / 2^320)
        let mut q2 = [0u64; 10];
        for i in 0..5 {
            let mut carry = 0;
            for j in 0..5 {
                (q2[i + j], carry) = mac(q2[i + j], x[i + 3], self.mu[j], carry);
            }
            q2[i + 5] = carry;
        }
        // r = (x - q3 * modulus) mod 2^320
        let mut product = [0u64; 5];
        for i in 0..5 {
            // The limbs of this row below 2^320; only the first row's carry is one of them.
            let limbs = (5 - i).min(4);
            let mut carry = 0;
            for j in 0..limbs {
                (product[i + j], carry) = mac(product[i + j], q2[i + 5], modulus[j], carry);
            }
            if i + limbs < 5 {
                product[i + limbs] = carry;
            }
        }
        let mut r = [0u64; 5];
        let mut borrow = false;
        for i in 0..5 {
            let (difference, first) = x[i].overflowing_sub(product[i]);
            let (difference, second) = difference.overflowing_sub(u64::from(borrow));
            r[i] = difference;
            borrow = first | second;
        }
        // r < 3 * modulus
        for _ in 0..2 {
            let mut reduced = [0u64; 4];
            let mut borrow = false;
            for i in 0..4 {
                let (difference, first) = r[i].overflowing_sub(modulus[i]);
                let (difference, second) = difference.overflowing_sub(u64::from(borrow));
                reduced[i] = difference;
                borrow = first | second;
            }
            if r[4] != 0 || !borrow {
                r[..4].copy_from_slice(&reduced);
                r[4] = r[4].wrapping_sub(u64::from(borrow));
            }
        }
        debug_assert!(r[4] == 0);
        [r[0], r[1], r[2], r[3]]
    }
}

/// `accumulator + a * b + carry` as its low and high limbs; the sum fits 128 bits.
#[inline(always)]
fn mac(accumulator: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = u128::from(accumulator) + u128::from(a) * u128::from(b) + u128::from(carry);
    (wide as u64, (wide >> 64) as u64)
}

/// The moduli last used on this thread. A modulus gets a [`Reducer`] the second time in a row
/// it is seen without one, so a modulus used once costs no `mu`, and moduli that take turns
/// (more of them than there are slots) do not keep replacing each other.
struct Reducers {
    ready: [Reducer; Reducers::SLOTS],
    next: usize,
    candidate: [u64; 4],
}

impl Reducers {
    const SLOTS: usize = 4;

    fn get(&mut self, modulus: &[u64; 4]) -> Option<&Reducer> {
        if let Some(slot) = self.ready.iter().position(|r| r.modulus == *modulus) {
            return Some(&self.ready[slot]);
        }
        if self.candidate != *modulus {
            self.candidate = *modulus;
            return None;
        }
        let slot = self.next;
        self.ready[slot] = Reducer::new(modulus)?;
        self.next = (slot + 1) % Self::SLOTS;
        Some(&self.ready[slot])
    }
}

thread_local! {
    static REDUCERS: RefCell<Reducers> = const {
        RefCell::new(Reducers {
            ready: [Reducer::EMPTY; Reducers::SLOTS],
            next: 0,
            candidate: [0; 4],
        })
    };
}

/// `a * b mod modulus`, zero for a zero modulus: the MULMOD instruction.
#[inline(never)]
pub fn mul_mod(a: U256, b: U256, modulus: U256) -> U256 {
    // A reducer takes a modulus of four limbs; smaller ones are rare in MULMOD.
    if modulus.as_limbs()[3] != 0 {
        let reduced = REDUCERS.try_with(|reducers| {
            let mut reducers = reducers.try_borrow_mut().ok()?;
            let reducer = reducers.get(modulus.as_limbs())?;
            Some(reducer.mul_mod(a.as_limbs(), b.as_limbs()))
        });
        if let Ok(Some(limbs)) = reduced {
            return U256::from_limbs(limbs);
        }
    }
    a.mul_mod(b, modulus)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// xorshift, so failures reproduce.
    fn next(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    fn random(seed: &mut u64) -> U256 {
        U256::from_limbs([next(seed), next(seed), next(seed), next(seed)])
    }

    fn moduli(seed: &mut u64) -> Vec<U256> {
        let bn254 = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";
        let secp256k1 = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
        let mut moduli = vec![
            U256::from_str_radix(bn254, 16).unwrap(),
            U256::from_str_radix(secp256k1, 16).unwrap(),
            U256::MAX,
            U256::MAX - U256::ONE,
            U256::ONE << 255,
            (U256::ONE << 255) + U256::ONE,
            (U256::ONE << 255) - U256::ONE,
            // The smallest moduli with a nonzero high limb; the first has no reducer.
            U256::ONE << 192,
            (U256::ONE << 192) + U256::ONE,
            (U256::ONE << 193) - U256::ONE,
            // Below four limbs, and zero.
            (U256::ONE << 192) - U256::ONE,
            U256::from(1_000_000_007u64),
            U256::ONE,
            U256::ZERO,
        ];
        for _ in 0..200 {
            // Random, with a high limb from one bit to all of them.
            let shift = (next(seed) % 64) as usize;
            moduli.push((random(seed) >> shift) | (U256::ONE << 192));
        }
        moduli
    }

    #[test]
    fn matches_division() {
        let mut seed = 0x9E37_79B9_7F4A_7C15;
        for modulus in moduli(&mut seed) {
            let operands = [
                U256::ZERO,
                U256::ONE,
                modulus.wrapping_sub(U256::ONE),
                modulus,
                modulus.wrapping_add(U256::ONE),
                U256::MAX,
                U256::MAX - U256::ONE,
                U256::ONE << 255,
                random(&mut seed),
                random(&mut seed),
                random(&mut seed) >> 100,
            ];
            // Several times, so that the modulus is first a candidate, then has a reducer.
            for _ in 0..3 {
                for a in operands {
                    for b in operands {
                        assert_eq!(
                            mul_mod(a, b, modulus),
                            a.mul_mod(b, modulus),
                            "{a} * {b} mod {modulus}"
                        );
                    }
                }
            }
            if let Some(reducer) = Reducer::new(modulus.as_limbs()) {
                for _ in 0..2000 {
                    let (a, b) = (random(&mut seed), random(&mut seed));
                    assert_eq!(
                        U256::from_limbs(reducer.mul_mod(a.as_limbs(), b.as_limbs())),
                        a.mul_mod(b, modulus),
                        "{a} * {b} mod {modulus}"
                    );
                }
            } else {
                assert!(modulus <= U256::ONE << 192);
            }
        }
    }

    #[test]
    fn moduli_taking_turns_fall_back() {
        let mut seed = 0x2545_F491_4F6C_DD1D;
        let moduli: Vec<U256> = (0..7)
            .map(|_| random(&mut seed) | (U256::ONE << 200))
            .collect();
        for round in 0..50 {
            for modulus in &moduli {
                let (a, b) = (random(&mut seed), random(&mut seed));
                assert_eq!(
                    mul_mod(a, b, *modulus),
                    a.mul_mod(b, *modulus),
                    "round {round}"
                );
            }
        }
    }
}
