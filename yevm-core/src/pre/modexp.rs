use alloy_primitives::{U256, uint};
use num_bigint::BigUint;
use num_traits::{One, Zero};

/// EIP-7823 (Osaka): upper bound of each of Bsize, Esize and Msize.
const MAX_LENGTH: u64 = 1024;

/// MODEXP (precompile 0x05) - EIP-198 / EIP-2565 / EIP-7883 / EIP-7823 (Osaka)
/// Input: Bsize (32) || Esize (32) || Msize (32) || B (Bsize) || E (Esize) || M (Msize)
/// Output: result zero-padded to Msize bytes
pub fn modexp(input: &[u8], gas_limit: i64) -> (bool, Vec<u8>, i64) {
    // Pad input to at least 96 bytes for the three length fields
    let mut buf = input.to_vec();
    if buf.len() < 96 {
        buf.resize(96, 0);
    }

    let b_size_u64 = read_u64(&buf[0..32]);
    let e_size_u64 = read_u64(&buf[32..64]);
    let m_size_u64 = read_u64(&buf[64..96]);

    // EIP-7823: an oversized input fails the call, which consumes all of its gas.
    if b_size_u64 > MAX_LENGTH || e_size_u64 > MAX_LENGTH || m_size_u64 > MAX_LENGTH {
        return (false, vec![], gas_limit);
    }

    // Gas calculation per EIP-7883 (Pectra update to EIP-2565)
    let gas = modexp_gas(b_size_u64, e_size_u64, m_size_u64, &buf);
    if gas > gas_limit {
        return (false, vec![], gas_limit);
    }

    if m_size_u64 == 0 {
        return (true, vec![], gas);
    }

    // After gas check passes, sizes are guaranteed reasonable — cast to usize
    let b_size = b_size_u64 as usize;
    let e_size = e_size_u64 as usize;
    let m_size = m_size_u64 as usize;

    // Extract B, E, M from input (zero-pad if input is short)
    let data = &buf[96..];
    let b_bytes = safe_slice(data, 0, b_size);
    let e_bytes = safe_slice(data, b_size, e_size);
    let m_bytes = safe_slice(data, b_size + e_size, m_size);

    if let Some(inverse) = fermat_inverse(&b_bytes, &e_bytes, &m_bytes) {
        return (true, inverse.to_vec(), gas);
    }

    let base = BigUint::from_bytes_be(&b_bytes);
    let exp = BigUint::from_bytes_be(&e_bytes);
    let modulus = BigUint::from_bytes_be(&m_bytes);

    let result = if modulus.is_zero() || modulus.is_one() {
        BigUint::zero()
    } else {
        base.modpow(&exp, &modulus)
    };

    let result_bytes = result.to_bytes_be();
    let mut out = vec![0u8; m_size];
    if result_bytes.len() <= m_size {
        out[m_size - result_bytes.len()..].copy_from_slice(&result_bytes);
    } else {
        out.copy_from_slice(&result_bytes[result_bytes.len() - m_size..]);
    }

    (true, out, gas)
}

/// Well-known prime moduli for [`fermat_inverse`]. Every one has a nonzero top byte, so it
/// takes exactly 32 bytes.
const PRIMES: [U256; 6] = uint!([
    // BN254 scalar field.
    0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001_U256,
    // BN254 base field.
    0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47_U256,
    // secp256k1 base field and group order.
    0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f_U256,
    0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141_U256,
    // secp256r1 base field and group order.
    0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff_U256,
    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551_U256,
]);

/// `base^(p - 2) mod p` for a prime `p` of [`PRIMES`], computed as the inverse of `base` mod
/// `p`: by Fermat's little theorem they are equal, and contracts invert field elements this way.
/// The extended Euclidean algorithm is far cheaper than the exponentiation. When `base` is a
/// multiple of `p` it has no inverse, and the power is 0 (`p - 2 > 0`). `None` for any other
/// input.
fn fermat_inverse(base: &[u8], exp: &[u8], modulus: &[u8]) -> Option<[u8; 32]> {
    if base.len() > 32 || exp.len() > 32 || modulus.len() != 32 {
        return None;
    }
    let p = U256::from_be_slice(modulus);
    if !PRIMES.contains(&p) || U256::from_be_slice(exp) != p - U256::from(2) {
        return None;
    }
    let inverse = U256::from_be_slice(base).inv_mod(p).unwrap_or_default();
    Some(inverse.to_be_bytes())
}

fn safe_slice(data: &[u8], offset: usize, size: usize) -> Vec<u8> {
    let mut result = vec![0u8; size];
    let lo = offset.min(data.len());
    let hi = (offset + size).min(data.len());
    let len = hi - lo;
    if len > 0 {
        result[..len].copy_from_slice(&data[lo..hi]);
    }
    result
}

fn read_u64(data: &[u8]) -> u64 {
    // Read big-endian 256-bit, but clamp to u64
    // Only the last 8 bytes matter if the value fits in u64
    let bytes: [u8; 32] = data[..32].try_into().unwrap();
    // Check if any of the high bytes are non-zero
    if bytes[..24].iter().any(|&b| b != 0) {
        return u64::MAX; // overflow
    }
    u64::from_be_bytes(bytes[24..32].try_into().unwrap())
}

/// EIP-7883 (Pectra) modexp gas calculation.
/// Changes from EIP-2565:
///   - min gas: 200 → 500
///   - gas divisor: 3 → 1
///   - for max_len > 32: complexity = 2 * words² (was words²)
///   - iteration multiplier for exp_length > 32: 8 → 16
fn modexp_gas(b_size: u64, e_size: u64, m_size: u64, input: &[u8]) -> i64 {
    let max_len = b_size.max(m_size);

    let multiplication_complexity = if max_len <= 32 {
        16u64
    } else {
        let words = max_len.div_ceil(8);
        2u64.saturating_mul(words.saturating_mul(words))
    };

    let iteration_count = calc_iteration_count(e_size, b_size, input);

    let cost = multiplication_complexity.saturating_mul(iteration_count.max(1));
    cost.max(500).min(i64::MAX as u64) as i64
}

fn calc_iteration_count(e_size: u64, b_size: u64, input: &[u8]) -> u64 {
    let data = &input[96..];
    let b_size_usize = b_size.min(input.len() as u64) as usize;
    let e_size_usize = e_size.min(input.len() as u64) as usize;
    let e_start = 96usize.saturating_add(b_size_usize);

    if e_size <= 32 {
        let e_bytes = safe_slice(data, b_size_usize, e_size_usize);
        let e = BigUint::from_bytes_be(&e_bytes);
        if e.is_zero() {
            return 0;
        }
        let bits = e.bits();
        bits - 1
    } else {
        // Get the first 32 bytes of the exponent
        let first_32 = safe_slice(
            if e_start < input.len() {
                &input[e_start..]
            } else {
                &[]
            },
            0,
            32,
        );
        let e_head = BigUint::from_bytes_be(&first_32);
        let head_bits = if e_head.is_zero() {
            0u64
        } else {
            e_head.bits() - 1
        };
        // EIP-7883: multiplier is 16 (was 8 in EIP-2565)
        head_bits.saturating_add(16u64.saturating_mul(e_size - 32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(b_size: u64, e_size: u64, m_size: u64) -> Vec<u8> {
        let mut input = vec![0u8; 96];
        input[24..32].copy_from_slice(&b_size.to_be_bytes());
        input[56..64].copy_from_slice(&e_size.to_be_bytes());
        input[88..96].copy_from_slice(&m_size.to_be_bytes());
        input.resize(96 + (b_size + e_size + m_size) as usize, 1);
        input
    }

    #[test]
    fn lengths_above_1024_bytes_fail_with_all_gas() {
        for (b, e, m) in [(1025, 1, 1), (1, 1025, 1), (1, 1, 1025)] {
            assert_eq!(
                modexp(&input(b, e, m), 1_000_000),
                (false, vec![], 1_000_000)
            );
        }
    }

    #[test]
    fn lengths_of_1024_bytes_are_accepted() {
        let (ok, out, _) = modexp(&input(1024, 1, 1024), 10_000_000);
        assert!(ok);
        assert_eq!(out.len(), 1024);
    }

    #[test]
    fn fermat_inverse_matches_modpow() {
        let bases = [
            U256::ZERO,
            U256::from(1),
            U256::from(2),
            U256::from(0xdead_beef_u64),
            U256::MAX,
        ];
        for p in PRIMES {
            let exp = (p - U256::from(2)).to_be_bytes::<32>();
            let modulus = p.to_be_bytes::<32>();
            let mut cases: Vec<Vec<u8>> = bases.iter().map(|b| b.to_be_bytes_vec()).collect();
            // Multiples of p, a value above p, and a base shorter than 32 bytes.
            cases.push(p.to_be_bytes_vec());
            cases.push(p.saturating_mul(U256::from(2)).to_be_bytes_vec());
            cases.push((p + U256::from(5)).to_be_bytes_vec());
            cases.push(vec![7]);
            for base in cases {
                let expected = BigUint::from_bytes_be(&base).modpow(
                    &BigUint::from_bytes_be(&exp),
                    &BigUint::from_bytes_be(&modulus),
                );
                let mut expected_bytes = [0u8; 32];
                let be = expected.to_bytes_be();
                expected_bytes[32 - be.len()..].copy_from_slice(&be);
                assert_eq!(fermat_inverse(&base, &exp, &modulus), Some(expected_bytes));
            }
        }
        // Not of the form: another exponent, or a modulus with a leading zero byte.
        let p = PRIMES[0];
        let exp = (p - U256::from(3)).to_be_bytes::<32>();
        assert_eq!(fermat_inverse(&[3], &exp, &p.to_be_bytes::<32>()), None);
        let mut padded = vec![0u8];
        padded.extend_from_slice(&p.to_be_bytes::<32>());
        let exp = (p - U256::from(2)).to_be_bytes::<32>();
        assert_eq!(fermat_inverse(&[3], &exp, &padded), None);
    }
}
