use yevm_base::{
    Int,
    math::{ONE, ZERO, lift},
};

use crate::evm::{self, Evm, EvmResult, EvmYield};
use crate::state::State;
use crate::trace::Event;

pub fn stop(_: &mut Evm) -> EvmResult<()> {
    Err(EvmYield::Return(vec![]))
}

#[inline]
pub fn add(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| a + b);
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn mul(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(5)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| a * b);
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn sub(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| a - b);
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn div(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(5)?;
    let [a, b] = evm.peek()?;
    if b.is_zero() {
        evm.push(Int::ZERO)?;
        return Ok(());
    }
    let f = lift(|[a, b]| a / b);
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn sdiv(evm: &mut Evm) -> EvmResult<()> {
    use yevm_base::math::U256;
    evm.gas_charge(5)?;
    let [a, b] = evm.peek()?;
    if b.is_zero() {
        evm.push(Int::ZERO)?;
        return Ok(());
    }
    let f = lift(|[a, b]| {
        let neg = |x: U256| (!x) + U256::ONE;
        let sign_a = a.bit(255);
        let sign_b = b.bit(255);
        let abs_a = if sign_a { neg(a) } else { a };
        let abs_b = if sign_b { neg(b) } else { b };
        let result = abs_a / abs_b;
        if sign_a != sign_b {
            neg(result)
        } else {
            result
        }
    });
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn r#mod(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(5)?;
    let [a, b] = evm.peek()?;
    if b.is_zero() {
        evm.push(Int::ZERO)?;
        return Ok(());
    }
    let f = lift(|[a, b]| a % b);
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn smod(evm: &mut Evm) -> EvmResult<()> {
    use yevm_base::math::U256;
    evm.gas_charge(5)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| {
        if b.is_zero() {
            return U256::ZERO;
        }
        let neg = |x: U256| (!x) + U256::ONE;
        let sign_a = a.bit(255);
        let abs_a = if sign_a { neg(a) } else { a };
        let abs_b = if b.bit(255) { neg(b) } else { b };
        let result = abs_a % abs_b;
        if sign_a && !result.is_zero() {
            neg(result)
        } else {
            result
        }
    });
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn addmod(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(8)?;
    let [a, b, m] = evm.peek()?;
    let f = lift(|[a, b, m]| a.add_mod(b, m));
    let r = f([a, b, m]);
    evm.push(r)?;
    Ok(())
}

pub fn mulmod(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(8)?;
    let [a, b, m] = evm.peek()?;
    let f = lift(|[a, b, m]| super::mulmod::mul_mod(a, b, m));
    let r = f([a, b, m]);
    evm.push(r)?;
    Ok(())
}

pub fn exp(evm: &mut Evm) -> EvmResult<()> {
    let [a, b] = evm.peek()?;
    // EIP-160: 10 + 50 * exponent_byte_size
    let exp_cost = if b.is_zero() {
        10
    } else {
        use yevm_base::math::U256;
        let b_u = U256::from_be_slice(b.as_ref());
        let bit_len = 256 - b_u.leading_zeros();
        10 + 50 * bit_len.div_ceil(8) as i64
    };
    evm.gas_charge(exp_cost)?;
    let f = lift(|[a, b]| a.pow(b));
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn signextend(evm: &mut Evm) -> EvmResult<()> {
    use yevm_base::math::U256;
    evm.gas_charge(5)?;
    let [b, x] = evm.peek()?;
    let f = lift(|[b, x]| {
        if b >= U256::from(32u32) {
            return x;
        }
        let b = b.saturating_to::<usize>();
        let sign_bit = b * 8 + 7;
        let low_bits = b * 8 + 8; // == (b+1)*8
        let mask = if low_bits == 256 {
            U256::MAX
        } else {
            (U256::ONE << low_bits) - U256::ONE
        };
        if x.bit(sign_bit) { x | !mask } else { x & mask }
    });
    let r = f([b, x]);
    evm.push(r)?;
    Ok(())
}

pub fn lt(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| if a < b { ONE } else { ZERO });
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn gt(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| if a > b { ONE } else { ZERO });
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn slt(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| {
        // Signed: flip the sign bit so the unsigned order matches signed order
        let key = |x| x ^ (ONE << 255);
        if key(a) < key(b) { ONE } else { ZERO }
    });
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn sgt(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| {
        let key = |x| x ^ (ONE << 255);
        if key(a) > key(b) { ONE } else { ZERO }
    });
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn eq(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| if a == b { ONE } else { ZERO });
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn iszero(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [x] = evm.peek()?;
    let f = lift(|[x]| if x.is_zero() { ONE } else { ZERO });
    let r = f([x]);
    evm.push(r)?;
    Ok(())
}

pub fn and(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| a & b);
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn or(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| a | b);
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn xor(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [a, b] = evm.peek()?;
    let f = lift(|[a, b]| a ^ b);
    let r = f([a, b]);
    evm.push(r)?;
    Ok(())
}

pub fn not(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [x] = evm.peek()?;
    let f = lift(|[x]| !x);
    let r = f([x]);
    evm.push(r)?;
    Ok(())
}

pub fn byte(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [idx, int] = evm.peek()?;
    let byte = idx
        .as_usize_checked()
        .and_then(|idx| int.as_ref().get(idx))
        .copied()
        .unwrap_or_default();
    evm.push(Int::from(byte))?;
    Ok(())
}

pub fn shl(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [shift, val] = evm.peek()?;
    let f = lift(|[shift, val]| val << shift);
    let r = f([shift, val]);
    evm.push(r)?;
    Ok(())
}

pub fn shr(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [shift, val] = evm.peek()?;
    let f = lift(|[shift, val]| val >> shift);
    let r = f([shift, val]);
    evm.push(r)?;
    Ok(())
}

pub fn sar(evm: &mut Evm) -> EvmResult<()> {
    evm.gas_charge(3)?;
    let [shift, val] = evm.peek()?;
    let f = lift(|[shift, val]| val.arithmetic_shr(shift.saturating_to::<usize>()));
    let r = f([shift, val]);
    evm.push(r)?;
    Ok(())
}

pub fn clz(evm: &mut Evm) -> EvmResult<()> {
    use yevm_base::math::U256;
    evm.gas_charge(5)?;
    let [x] = evm.peek()?;
    let f = lift(|[x]| U256::from(x.leading_zeros()));
    let r = f([x]);
    evm.push(r)?;
    Ok(())
}

pub fn hash(evm: &mut Evm, state: &mut dyn State) -> EvmResult<()> {
    evm.gas_charge(30)?;
    let [offset, size] = evm.peek()?;
    evm::mem_check_int(offset, size)?;
    let (offset, size) = (offset.as_usize(), size.as_usize());
    evm.gas_charge(6 * size.div_ceil(32) as i64)?;
    let data = evm.mem_get(offset, size)?;
    // The same keccak as the fast path (see `Evm::fast_run`).
    let hash_int = Int::from(alloy_primitives::keccak256(&data).as_slice());
    state.emit(Event::Hash(data.into(), hash_int));
    evm.push(hash_int)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call::Head;

    #[test]
    fn byte_index_beyond_usize_is_zero() {
        // Index 2^64 would truncate to 0, the most significant byte (0xFF here).
        let mut idx = [0u8; 32];
        idx[23] = 1;
        let mut evm = Evm::new(Head::default(), vec![], 1000, Int::ONE, Int::ONE, vec![]);
        evm.stack = [Int::MAX, Int::new(idx)].map(crate::evm::word).to_vec();
        byte(&mut evm).unwrap();
        assert_eq!(
            evm.pending_stack_push[..evm.pending_stack_push_len],
            [crate::evm::word(Int::ZERO)]
        );
    }
}
