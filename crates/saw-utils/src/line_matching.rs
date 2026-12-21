//! Matches two sequences of lines by their longest common blocks and groups the edit into the
//! hunks of a unified diff.

use std::collections::HashMap;

/// What one stretch of an edit from the first sequence to the second does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    Equal,
    Replace,
    Delete,
    Insert,
}

/// One stretch of an edit: what it does, the first sequence's range and the second's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opcode {
    pub edit: Edit,
    pub first: (usize, usize),
    pub second: (usize, usize),
}

/// The edit that turns `first` into `second`. With `autojunk`, lines common in a long `second` never anchor a match.
pub fn opcodes(first: &[&str], second: &[&str], autojunk: bool) -> Vec<Opcode> {
    let (mut i, mut j) = (0, 0);
    let mut answer = Vec::new();
    for (ai, bj, size) in matching_blocks(first, second, autojunk) {
        let edit = if i < ai && j < bj {
            Some(Edit::Replace)
        } else if i < ai {
            Some(Edit::Delete)
        } else if j < bj {
            Some(Edit::Insert)
        } else {
            None
        };
        if let Some(edit) = edit {
            answer.push(Opcode { edit, first: (i, ai), second: (j, bj) });
        }
        (i, j) = (ai + size, bj + size);
        if size > 0 {
            answer.push(Opcode { edit: Edit::Equal, first: (ai, i), second: (bj, j) });
        }
    }
    answer
}

/// The hunks of a unified diff with `context` lines around each change.
pub fn grouped_opcodes(first: &[&str], second: &[&str], context: usize) -> Vec<Vec<Opcode>> {
    let mut codes = opcodes(first, second, true);
    if codes.is_empty() {
        codes.push(Opcode { edit: Edit::Equal, first: (0, 1), second: (0, 1) });
    }
    if let Some(head) = codes.first_mut().filter(|code| code.edit == Edit::Equal) {
        head.first.0 = head.first.0.max(head.first.1.saturating_sub(context));
        head.second.0 = head.second.0.max(head.second.1.saturating_sub(context));
    }
    if let Some(tail) = codes.last_mut().filter(|code| code.edit == Edit::Equal) {
        tail.first.1 = tail.first.1.min(tail.first.0 + context);
        tail.second.1 = tail.second.1.min(tail.second.0 + context);
    }
    let mut groups = Vec::new();
    let mut group = Vec::new();
    for mut code in codes {
        if code.edit == Edit::Equal && code.first.1 - code.first.0 > 2 * context {
            group.push(Opcode { edit: Edit::Equal, first: (code.first.0, code.first.1.min(code.first.0 + context)), second: (code.second.0, code.second.1.min(code.second.0 + context)) });
            groups.push(std::mem::take(&mut group));
            code.first.0 = code.first.0.max(code.first.1.saturating_sub(context));
            code.second.0 = code.second.0.max(code.second.1.saturating_sub(context));
        }
        group.push(code);
    }
    if !group.is_empty() && !(group.len() == 1 && group[0].edit == Edit::Equal) {
        groups.push(group);
    }
    groups
}

/// The body lines of a unified diff with `context` lines of context, each prefixed ` `, `-` or `+`, headers left out.
pub fn unified_body(first: &[&str], second: &[&str], context: usize) -> Vec<String> {
    let mut out = Vec::new();
    for group in grouped_opcodes(first, second, context) {
        for code in group {
            if code.edit == Edit::Equal {
                out.extend(first[code.first.0..code.first.1].iter().map(|line| format!(" {line}")));
                continue;
            }
            if matches!(code.edit, Edit::Replace | Edit::Delete) {
                out.extend(first[code.first.0..code.first.1].iter().map(|line| format!("-{line}")));
            }
            if matches!(code.edit, Edit::Replace | Edit::Insert) {
                out.extend(second[code.second.0..code.second.1].iter().map(|line| format!("+{line}")));
            }
        }
    }
    out
}

/// The matching blocks, sorted and joined where adjacent, ending with the empty sentinel.
fn matching_blocks(first: &[&str], second: &[&str], autojunk: bool) -> Vec<(usize, usize, usize)> {
    let mut where_in_second: HashMap<&str, Vec<usize>> = HashMap::new();
    for (at, line) in second.iter().enumerate() {
        where_in_second.entry(line).or_default().push(at);
    }
    if autojunk && second.len() >= 200 {
        let most = second.len() / 100 + 1;
        where_in_second.retain(|_, places| places.len() <= most);
    }
    let mut queue = vec![(0, first.len(), 0, second.len())];
    let mut blocks = Vec::new();
    while let Some((alo, ahi, blo, bhi)) = queue.pop() {
        let (i, j, k) = longest_match(first, second, &where_in_second, (alo, ahi, blo, bhi));
        if k > 0 {
            blocks.push((i, j, k));
            if alo < i && blo < j {
                queue.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                queue.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    blocks.sort_unstable();
    let (mut i1, mut j1, mut k1) = (0, 0, 0);
    let mut joined = Vec::new();
    for (i2, j2, k2) in blocks {
        if i1 + k1 == i2 && j1 + k1 == j2 {
            k1 += k2;
        } else {
            if k1 > 0 {
                joined.push((i1, j1, k1));
            }
            (i1, j1, k1) = (i2, j2, k2);
        }
    }
    if k1 > 0 {
        joined.push((i1, j1, k1));
    }
    joined.push((first.len(), second.len(), 0));
    joined
}

/// The longest matching block in the given ranges, earliest in the first then the second on ties.
fn longest_match(first: &[&str], second: &[&str], where_in_second: &HashMap<&str, Vec<usize>>, (alo, ahi, blo, bhi): (usize, usize, usize, usize)) -> (usize, usize, usize) {
    let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0);
    let mut run_ending: HashMap<usize, usize> = HashMap::new();
    for (i, line) in first.iter().enumerate().take(ahi).skip(alo) {
        let mut next: HashMap<usize, usize> = HashMap::new();
        for &j in where_in_second.get(line).map(Vec::as_slice).unwrap_or_default() {
            if j < blo {
                continue;
            }
            if j >= bhi {
                break;
            }
            let k = run_ending.get(&j.wrapping_sub(1)).copied().unwrap_or(0) + 1;
            next.insert(j, k);
            if k > bestsize {
                (besti, bestj, bestsize) = (i + 1 - k, j + 1 - k, k);
            }
        }
        run_ending = next;
    }
    while besti > alo && bestj > blo && first[besti - 1] == second[bestj - 1] {
        (besti, bestj, bestsize) = (besti - 1, bestj - 1, bestsize + 1);
    }
    while besti + bestsize < ahi && bestj + bestsize < bhi && first[besti + bestsize] == second[bestj + bestsize] {
        bestsize += 1;
    }
    (besti, bestj, bestsize)
}
