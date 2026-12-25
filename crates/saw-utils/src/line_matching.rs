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
    let mut times_in_second: HashMap<&str, usize> = HashMap::new();
    for line in second {
        *times_in_second.entry(line).or_default() += 1;
    }
    let most = if autojunk && second.len() >= 200 { second.len() / 100 + 1 } else { usize::MAX };
    let mut anchors: HashMap<&str, usize> = HashMap::new();
    for line in second.iter().filter(|line| times_in_second[*line] <= most) {
        let next = anchors.len();
        anchors.entry(line).or_insert(next);
    }
    let anchored = |lines: &[&str]| lines.iter().map(|line| anchors.get(line).copied()).collect::<Vec<_>>();
    let (first_anchors, second_anchors) = (anchored(first), anchored(second));
    let mut queue = vec![(0, first.len(), 0, second.len())];
    let mut blocks = Vec::new();
    while let Some((alo, ahi, blo, bhi)) = queue.pop() {
        let (i, j, k) = longest_match(first, second, (&first_anchors, &second_anchors), (alo, ahi, blo, bhi));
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

/// The longest matching block in the given ranges, earliest in the first then the second on ties, grown from the lines that anchor.
fn longest_match(first: &[&str], second: &[&str], anchors: (&[Option<usize>], &[Option<usize>]), (alo, ahi, blo, bhi): (usize, usize, usize, usize)) -> (usize, usize, usize) {
    let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0);
    let runs = Runs::of(&anchors.1[blo..bhi]);
    let (mut state, mut size) = (0, 0);
    for (i, anchor) in anchors.0.iter().enumerate().take(ahi).skip(alo) {
        (state, size) = anchor.map_or((0, 0), |anchor| runs.extended(state, size, anchor));
        if size > bestsize {
            (besti, bestj, bestsize) = (i + 1 - size, blo + runs.states[state].first_end - size, size);
        }
    }
    while besti > alo && bestj > blo && first[besti - 1] == second[bestj - 1] {
        (besti, bestj, bestsize) = (besti - 1, bestj - 1, bestsize + 1);
    }
    while besti + bestsize < ahi && bestj + bestsize < bhi && first[besti + bestsize] == second[bestj + bestsize] {
        bestsize += 1;
    }
    (besti, bestj, bestsize)
}

/// Every run of a sequence, in the suffix automaton that takes a run's items one at a time.
struct Runs {
    states: Vec<State>,
    whole: usize,
}

/// The runs that end at the same places: the longest one's length, their first end, the state of the shorter runs and, by item, the state each next item leads to.
#[derive(Clone, Default)]
struct State {
    longest: usize,
    first_end: usize,
    shorter: Option<usize>,
    next: Vec<(Option<usize>, usize)>,
}

impl State {
    fn led_to(&self, item: Option<usize>) -> Option<usize> {
        self.next.binary_search_by_key(&item, |(item, _)| *item).ok().map(|at| self.next[at].1)
    }

    fn lead(&mut self, item: Option<usize>, state: usize) {
        match self.next.binary_search_by_key(&item, |(item, _)| *item) {
            Ok(at) => self.next[at].1 = state,
            Err(at) => self.next.insert(at, (item, state)),
        }
    }
}

impl Runs {
    fn of(items: &[Option<usize>]) -> Runs {
        let mut runs = Runs { states: vec![State::default()], whole: 0 };
        for item in items {
            runs.push(*item);
        }
        runs
    }

    /// Add the item that follows the whole sequence.
    fn push(&mut self, item: Option<usize>) {
        let end = self.states[self.whole].longest + 1;
        let added = self.states.len();
        self.states.push(State { longest: end, first_end: end, shorter: Some(0), next: Vec::new() });
        let mut at = Some(std::mem::replace(&mut self.whole, added));
        while let Some(state) = at.filter(|state| self.states[*state].led_to(item).is_none()) {
            self.states[state].lead(item, added);
            at = self.states[state].shorter;
        }
        let Some((state, led)) = at.and_then(|state| Some((state, self.states[state].led_to(item)?))) else { return };
        let longest = self.states[state].longest + 1;
        if self.states[led].longest == longest {
            self.states[added].shorter = Some(led);
            return;
        }
        let split = self.states.len();
        self.states.push(State { longest, ..self.states[led].clone() });
        self.states[led].shorter = Some(split);
        self.states[added].shorter = Some(split);
        while let Some(state) = at.filter(|state| self.states[*state].led_to(item) == Some(led)) {
            self.states[state].lead(item, split);
            at = self.states[state].shorter;
        }
    }

    /// The longest run that ends with an item, from the state and length of the longest one before it.
    fn extended(&self, mut state: usize, mut size: usize, item: usize) -> (usize, usize) {
        loop {
            if let Some(next) = self.states[state].led_to(Some(item)) {
                return (next, size + 1);
            }
            let Some(shorter) = self.states[state].shorter else { return (0, 0) };
            (state, size) = (shorter, self.states[shorter].longest);
        }
    }
}
