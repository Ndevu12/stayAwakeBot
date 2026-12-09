//! Arithmetic on the magnitudes of unbounded ints: unsigned limbs, least significant first.

/// Compare two magnitudes. Takes them, least significant limb first. Returns the ordering.
pub fn compare_magnitudes(left: &[u32], right: &[u32]) -> std::cmp::Ordering {
    left.len().cmp(&right.len()).then_with(|| left.iter().rev().cmp(right.iter().rev()))
}

/// Add two magnitudes. Takes them. Returns the sum, which may end in a zero limb.
pub fn add_magnitudes(left: &[u32], right: &[u32]) -> Vec<u32> {
    let mut sum = Vec::with_capacity(left.len().max(right.len()) + 1);
    let mut carry = 0u64;
    for index in 0..left.len().max(right.len()) {
        let total = u64::from(*left.get(index).unwrap_or(&0)) + u64::from(*right.get(index).unwrap_or(&0)) + carry;
        sum.push(total as u32);
        carry = total >> 32;
    }
    sum.push(carry as u32);
    sum
}

/// Subtract a smaller magnitude from a larger one. Takes them. Returns the difference.
pub fn subtract_magnitudes(larger: &[u32], smaller: &[u32]) -> Vec<u32> {
    let mut difference = Vec::with_capacity(larger.len());
    let mut borrow = 0i64;
    for (index, limb) in larger.iter().enumerate() {
        let mut current = i64::from(*limb) - i64::from(*smaller.get(index).unwrap_or(&0)) - borrow;
        borrow = i64::from(current < 0);
        if current < 0 {
            current += 1 << 32;
        }
        difference.push(current as u32);
    }
    difference
}
