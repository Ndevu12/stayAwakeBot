//! An integer of any size, as Python's `int` holds one.

use super::magnitudes::{add_magnitudes, compare_magnitudes, subtract_magnitudes};

/// An integer of any size: a sign and a magnitude in 32-bit limbs, least significant first.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct UnboundedInt {
    negative: bool,
    limbs: Vec<u32>,
}

impl UnboundedInt {
    /// Make an integer from a machine integer. Takes it. Returns the integer.
    pub fn from_i64(value: i64) -> UnboundedInt {
        let magnitude = value.unsigned_abs();
        UnboundedInt { negative: value < 0, limbs: vec![magnitude as u32, (magnitude >> 32) as u32] }.normalized()
    }

    /// Make an integer from bits, most significant first. Takes the value of each digit and how
    /// many bits each digit holds. Returns the integer.
    pub fn from_power_of_two_digits(digits: &[u32], bits_per_digit: u32) -> UnboundedInt {
        let mut limbs = Vec::with_capacity(digits.len() * bits_per_digit as usize / 32 + 1);
        let (mut current, mut filled) = (0u64, 0u32);
        for digit in digits.iter().rev() {
            current |= u64::from(*digit) << filled;
            filled += bits_per_digit;
            if filled >= 32 {
                limbs.push(current as u32);
                current >>= 32;
                filled -= 32;
            }
        }
        limbs.push(current as u32);
        UnboundedInt { negative: false, limbs }.normalized()
    }

    /// Make an integer from a float that holds a whole number. Takes the float. Returns the
    /// integer, or None when the float is not finite or not whole.
    pub fn from_whole_float(value: f64) -> Option<UnboundedInt> {
        if !value.is_finite() || value.fract() != 0.0 {
            return None;
        }
        let bits = value.abs().to_bits();
        let exponent = ((bits >> 52) & 0x7ff) as i64;
        if exponent == 0 {
            return Some(UnboundedInt::default());
        }
        let mantissa = (bits & ((1 << 52) - 1)) | (1 << 52);
        let shift = exponent - 1075;
        let base = if shift < 0 { mantissa >> (-shift) } else { mantissa };
        let mut whole = UnboundedInt::from_i64(base as i64);
        for _ in 0..shift.max(0) {
            whole = whole.times_small_plus(2, 0);
        }
        Some(if value < 0.0 { whole.negated() } else { whole })
    }

    /// Convert the integer to a machine integer. Returns it, or None when it does not fit.
    pub fn to_i64(&self) -> Option<i64> {
        if self.limbs.len() > 2 {
            return None;
        }
        let magnitude = self.limbs.iter().rev().fold(0u64, |total, limb| (total << 32) | u64::from(*limb));
        if self.negative {
            0i64.checked_sub_unsigned(magnitude)
        } else {
            i64::try_from(magnitude).ok()
        }
    }

    /// Return the integer's lowest 32 bits in two's complement, as Python's `value & 0xFFFFFFFF`
    /// gives them. Returns the bits.
    pub fn low_32_bits(&self) -> u32 {
        let low = self.limbs.first().copied().unwrap_or(0);
        if self.negative { low.wrapping_neg() } else { low }
    }

    /// Tell whether the integer is below zero. Returns the answer.
    pub fn is_negative(&self) -> bool {
        self.negative
    }

    /// Return the integer with its sign turned. Returns it.
    pub fn negated(mut self) -> UnboundedInt {
        self.negative = !self.negative;
        self.normalized()
    }

    /// Multiply the magnitude by a small factor and add a small amount, keeping the sign. Takes
    /// the factor and the amount. Returns the result.
    pub fn times_small_plus(&self, factor: u32, addend: u32) -> UnboundedInt {
        let mut carry = u64::from(addend);
        let mut limbs = Vec::with_capacity(self.limbs.len() + 1);
        for limb in &self.limbs {
            let product = u64::from(*limb) * u64::from(factor) + carry;
            limbs.push(product as u32);
            carry = product >> 32;
        }
        limbs.push(carry as u32);
        UnboundedInt { negative: self.negative, limbs }.normalized()
    }

    /// Add another integer. Takes it. Returns the sum.
    pub fn plus(&self, other: &UnboundedInt) -> UnboundedInt {
        if self.negative == other.negative {
            return UnboundedInt { negative: self.negative, limbs: add_magnitudes(&self.limbs, &other.limbs) }.normalized();
        }
        let (larger, smaller) = if compare_magnitudes(&self.limbs, &other.limbs).is_ge() { (self, other) } else { (other, self) };
        UnboundedInt { negative: larger.negative, limbs: subtract_magnitudes(&larger.limbs, &smaller.limbs) }.normalized()
    }

    /// Convert the integer to the nearest float, ties to even. Returns it, or None for an integer
    /// too large for a float.
    pub fn to_f64(&self) -> Option<f64> {
        let bit_length = self.bit_length();
        if bit_length <= 64 {
            let magnitude = self.limbs.iter().rev().fold(0u64, |total, limb| (total << 32) | u64::from(*limb));
            let value = magnitude as f64;
            return Some(if self.negative { -value } else { value });
        }
        let drop = bit_length - 54;
        let mut top = 0u64;
        for bit in (drop..bit_length).rev() {
            top = (top << 1) | u64::from(self.bit(bit));
        }
        let rest_nonzero = (0..drop).any(|bit| self.bit(bit));
        let mut mantissa = top >> 1;
        if top & 1 == 1 && (rest_nonzero || mantissa & 1 == 1) {
            mantissa += 1;
        }
        let exponent = i32::try_from(drop + 1).ok()?;
        let value = mantissa as f64 * 2f64.powi(exponent.min(1100));
        if !value.is_finite() {
            return None;
        }
        Some(if self.negative { -value } else { value })
    }

    /// Write the integer in decimal. Returns the digits, with a '-' first when negative.
    pub fn decimal_text(&self) -> String {
        let mut limbs = self.limbs.clone();
        let mut chunks = Vec::new();
        while !limbs.is_empty() {
            let mut remainder = 0u64;
            for limb in limbs.iter_mut().rev() {
                let current = (remainder << 32) | u64::from(*limb);
                *limb = (current / 1_000_000_000) as u32;
                remainder = current % 1_000_000_000;
            }
            chunks.push(remainder as u32);
            while limbs.last() == Some(&0) {
                limbs.pop();
            }
        }
        let mut written = if self.negative { "-".to_string() } else { String::new() };
        match chunks.split_last() {
            None => written.push('0'),
            Some((first, rest)) => {
                written.push_str(&first.to_string());
                for chunk in rest.iter().rev() {
                    written.push_str(&format!("{chunk:09}"));
                }
            }
        }
        written
    }

    fn bit_length(&self) -> usize {
        self.limbs.last().map_or(0, |top| (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize))
    }

    fn bit(&self, position: usize) -> bool {
        self.limbs.get(position / 32).is_some_and(|limb| limb >> (position % 32) & 1 == 1)
    }

    fn normalized(mut self) -> UnboundedInt {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
        if self.limbs.is_empty() {
            self.negative = false;
        }
        self
    }
}

impl Ord for UnboundedInt {
    /// Order two integers by value. Takes the other. Returns the ordering.
    fn cmp(&self, other: &UnboundedInt) -> std::cmp::Ordering {
        match (self.negative, other.negative) {
            (false, true) => std::cmp::Ordering::Greater,
            (true, false) => std::cmp::Ordering::Less,
            (false, false) => compare_magnitudes(&self.limbs, &other.limbs),
            (true, true) => compare_magnitudes(&other.limbs, &self.limbs),
        }
    }
}

impl PartialOrd for UnboundedInt {
    fn partial_cmp(&self, other: &UnboundedInt) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
