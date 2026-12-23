//! Tests for matching two sequences of lines: each match against a plain search for the longest common
//! block, and files of many equal lines.

use saw_utils::line_matching::{Edit, Opcode, opcodes};

/// The longest common block of two ranges, earliest in the first then the second on ties, found by trying every place.
fn longest_common_block(first: &[&str], second: &[&str], (alo, ahi, blo, bhi): (usize, usize, usize, usize)) -> (usize, usize, usize) {
    let mut best = (alo, blo, 0);
    for i in alo..ahi {
        for j in blo..bhi {
            let size = (0..(ahi - i).min(bhi - j)).take_while(|at| first[i + at] == second[j + at]).count();
            if size > best.2 {
                best = (i, j, size);
            }
        }
    }
    best
}

/// Collect the lines two ranges share, block by longest block.
fn shared_lines(first: &[&str], second: &[&str], range: (usize, usize, usize, usize), into: &mut Vec<(usize, usize)>) {
    let (i, j, size) = longest_common_block(first, second, range);
    if size > 0 {
        shared_lines(first, second, (range.0, i, range.2, j), into);
        into.extend((0..size).map(|at| (i + at, j + at)));
        shared_lines(first, second, (i + size, range.1, j + size, range.3), into);
    }
}

fn equal_lines(codes: &[Opcode]) -> Vec<(usize, usize)> {
    codes.iter().filter(|code| code.edit == Edit::Equal).flat_map(|code| (code.first.0..code.first.1).zip(code.second.0..code.second.1)).collect()
}

/// Lines drawn from the first few of an alphabet, the same for the same seed.
fn drawn(seed: &mut u64, most: u64, kinds: u64) -> Vec<&'static str> {
    let mut draw = |below: u64| {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (*seed >> 33) % below
    };
    let length = draw(most + 1);
    (0..length).map(|_| ["a", "b", "", "}", "d", "e"][draw(kinds) as usize]).collect()
}

#[test]
fn every_match_is_the_longest_common_block() {
    let mut seed = 7;
    for round in 0..6_000 {
        let kinds = 1 + round % 6;
        let (first, second) = (drawn(&mut seed, 14, kinds), drawn(&mut seed, 14, kinds));
        let mut expected = Vec::new();
        shared_lines(&first, &second, (0, first.len(), 0, second.len()), &mut expected);
        assert_eq!(equal_lines(&opcodes(&first, &second, false)), expected, "{first:?} {second:?}");
    }
}

#[test]
fn a_line_common_in_a_long_text_never_anchors_a_match_but_joins_one() {
    let numbered: Vec<String> = (0..150).map(|at| at.to_string()).collect();
    let second: Vec<&str> = numbered.iter().flat_map(|line| [line.as_str(), ""]).collect();
    let first = ["", "7", "", "new", ""];
    assert_eq!(equal_lines(&opcodes(&first, &second, true)), [(0, 13), (1, 14), (2, 15)]);
    assert_eq!(equal_lines(&opcodes(&first, &second, false)), [(0, 13), (1, 14), (2, 15), (4, 17)]);
}

#[test]
fn a_text_of_many_equal_lines_is_matched_in_one_pass() {
    let clean = vec!["// same"; 200_000];
    let changed: Vec<&str> = std::iter::once("added").chain(clean.iter().copied()).collect();
    let codes = opcodes(&clean, &changed, false);
    assert_eq!(codes.iter().map(|code| (code.edit, code.second)).collect::<Vec<_>>(), [(Edit::Insert, (0, 1)), (Edit::Equal, (1, 200_001))]);
}
