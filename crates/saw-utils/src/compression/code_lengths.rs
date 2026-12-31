//! Builds the prefix codes a compressed block is written in from how often each symbol comes.

/// Give each symbol a code length from its count, the most frequent the shortest and none longer
/// than the limit, with at least two symbols coded.
pub fn limited_lengths(counts: &[u32], most_bits: usize) -> Vec<u8> {
    let mut counts = counts.to_vec();
    let mut coded = counts.iter().filter(|count| **count > 0).count();
    for count in counts.iter_mut() {
        if coded >= 2 {
            break;
        }
        if *count == 0 {
            *count = 1;
            coded += 1;
        }
    }
    let mut symbols: Vec<usize> = (0..counts.len()).filter(|symbol| counts[*symbol] > 0).collect();
    symbols.sort_by_key(|symbol| (counts[*symbol], *symbol));
    let leaves = symbols.len();
    let mut weight: Vec<u64> = symbols.iter().map(|symbol| u64::from(counts[*symbol])).collect();
    weight.resize(2 * leaves - 1, 0);
    let mut parent = vec![0usize; 2 * leaves - 1];
    let (mut next_leaf, mut next_joined) = (0, leaves);
    for next in leaves..2 * leaves - 1 {
        for _ in 0..2 {
            let take_leaf = next_leaf < leaves && (next_joined >= next || weight[next_leaf] <= weight[next_joined]);
            let lightest = if take_leaf { next_leaf } else { next_joined };
            (next_leaf, next_joined) = if take_leaf { (next_leaf + 1, next_joined) } else { (next_leaf, next_joined + 1) };
            parent[lightest] = next;
            weight[next] += weight[lightest];
        }
    }
    let next = 2 * leaves - 1;
    let mut depth = vec![0usize; next];
    for node in (0..next - 1).rev() {
        depth[node] = depth[parent[node]] + 1;
    }
    let mut per_length = vec![0u32; most_bits + 1];
    for leaf in &depth[..leaves] {
        per_length[(*leaf).min(most_bits)] += 1;
    }
    let mut total: u64 = (1..=most_bits).map(|bits| u64::from(per_length[bits]) << (most_bits - bits)).sum();
    while total > 1 << most_bits {
        per_length[most_bits] -= 1;
        if let Some(shorter) = (1..most_bits).rev().find(|bits| per_length[*bits] > 0) {
            per_length[shorter] -= 1;
            per_length[shorter + 1] += 2;
        }
        total -= 1;
    }
    let mut lengths = vec![0u8; counts.len()];
    let mut rarest_first = symbols.iter();
    for bits in (1..=most_bits).rev() {
        for symbol in rarest_first.by_ref().take(per_length[bits] as usize) {
            lengths[*symbol] = bits as u8;
        }
    }
    lengths
}

/// Give each symbol the canonical code its length gives it, the bits reversed for writing least
/// significant first.
pub fn canonical_codes(lengths: &[u8]) -> Vec<u16> {
    let mut per_length = [0u16; 16];
    for length in lengths.iter().filter(|length| **length > 0) {
        per_length[usize::from(*length)] += 1;
    }
    let mut next = [0u16; 16];
    let mut code = 0u16;
    for bits in 1..16 {
        code = (code + per_length[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|length| match usize::from(*length) {
            0 => 0,
            bits => {
                let code = next[bits];
                next[bits] += 1;
                code.reverse_bits() >> (16 - bits)
            }
        })
        .collect()
}
