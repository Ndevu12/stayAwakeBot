//! Sorts as Python's `list.sort` sorts, comparison for comparison, so an ordering that is not
//! consistent leaves items in the order main leaves them.

mod galloping;
mod merging;

const MIN_GALLOP: usize = 7;
const MAX_MINRUN: usize = 64;

/// One run waiting to be merged: where it starts, how long it is, and its depth in the merge tree.
#[derive(Clone, Copy)]
struct Run {
    start: usize,
    length: usize,
    power: u32,
}

/// The state of one sort: the order so far, the comparison and the runs waiting to be merged.
struct Sorting<'a, T> {
    items: &'a [T],
    less: &'a dyn Fn(&T, &T) -> bool,
    order: Vec<usize>,
    pending: Vec<Run>,
    min_gallop: usize,
}

/// Sort items as Python's `list.sort` sorts them. Takes the items and the comparison standing in for
/// Python's `<`. Returns the items' indices in sorted order.
pub fn sorted_order<T>(items: &[T], less: &dyn Fn(&T, &T) -> bool) -> Vec<usize> {
    let mut sorting = Sorting { items, less, order: (0..items.len()).collect(), pending: Vec::new(), min_gallop: MIN_GALLOP };
    sorting.sort();
    sorting.order
}

impl<T> Sorting<'_, T> {
    fn lt(&self, left: usize, right: usize) -> bool {
        (self.less)(&self.items[left], &self.items[right])
    }

    fn sort(&mut self) {
        let total = self.order.len();
        if total < 2 {
            return;
        }
        let min_run = min_run(total);
        let (mut low, mut remaining) = (0, total);
        while remaining > 0 {
            let mut length = self.count_run(low, remaining);
            if length < min_run {
                let forced = remaining.min(min_run);
                self.binary_sort(low, forced, length);
                length = forced;
            }
            self.found_new_run(length);
            self.pending.push(Run { start: low, length, power: 0 });
            low += length;
            remaining -= length;
        }
        while self.pending.len() > 1 {
            let mut at = self.pending.len() - 2;
            if at > 0 && self.pending[at - 1].length < self.pending[at + 1].length {
                at -= 1;
            }
            self.merge_at(at);
        }
    }

    /// Insert each item from `sorted` on into the sorted prefix by binary search. Takes the start,
    /// the count and how many are already sorted.
    fn binary_sort(&mut self, low: usize, count: usize, sorted: usize) {
        for next in sorted.max(1)..count {
            let pivot = self.order[low + next];
            let (mut left, mut right) = (0, next);
            while left < right {
                let middle = (left + right) >> 1;
                if self.lt(pivot, self.order[low + middle]) {
                    right = middle;
                } else {
                    left = middle + 1;
                }
            }
            self.order.copy_within(low + left..low + next, low + left + 1);
            self.order[low + left] = pivot;
        }
    }

    /// Find the run that starts at `low`, reversing a descending one. Takes the start and how many
    /// items remain. Returns the run's length.
    fn count_run(&mut self, low: usize, remaining: usize) -> usize {
        let next_smaller = |this: &Self, at: usize| this.lt(this.order[low + at], this.order[low + at - 1]);
        let mut length = 1;
        while length < remaining && !next_smaller(self, length) {
            length += 1;
        }
        if length == remaining {
            return length;
        }
        if length > 1 {
            if self.lt(self.order[low], self.order[low + length - 1]) {
                return length;
            }
            self.order[low..low + length].reverse();
        }
        length += 1;
        let mut equal = 0;
        while length < remaining {
            if next_smaller(self, length) {
                self.reverse_equal_tail(low, length, &mut equal);
            } else if self.lt(self.order[low + length - 1], self.order[low + length]) {
                break;
            } else {
                equal += 1;
            }
            length += 1;
        }
        self.reverse_equal_tail(low, length, &mut equal);
        self.order[low..low + length].reverse();
        while length < remaining && !next_smaller(self, length) {
            length += 1;
        }
        length
    }

    fn reverse_equal_tail(&mut self, low: usize, length: usize, equal: &mut usize) {
        if *equal > 0 {
            let count = *equal + 1;
            self.order[low + length - count..low + length].reverse();
            *equal = 0;
        }
    }

    /// Merge the waiting runs deeper than a newly found run. Takes the new run's length.
    fn found_new_run(&mut self, length: usize) {
        let Some(top) = self.pending.last().copied() else { return };
        let power = power_of(top.start, top.length, length, self.order.len());
        while self.pending.len() > 1 && self.pending[self.pending.len() - 2].power > power {
            self.merge_at(self.pending.len() - 2);
        }
        if let Some(top) = self.pending.last_mut() {
            top.power = power;
        }
    }
}

/// Compute the shortest run worth sorting by insertion. Takes the item count. Returns the length.
fn min_run(mut count: usize) -> usize {
    let mut shifted_off = 0;
    while count >= MAX_MINRUN {
        shifted_off |= count & 1;
        count >>= 1;
    }
    count + shifted_off
}

/// Compute a run's depth in the merge tree. Takes its start and length, the next run's length and
/// the item count. Returns the depth.
fn power_of(start: usize, length: usize, next_length: usize, total: usize) -> u32 {
    let mut a = 2 * start + length;
    let mut b = a + length + next_length;
    let mut power = 0;
    loop {
        power += 1;
        if a >= total {
            a -= total;
            b -= total;
        } else if b >= total {
            return power;
        }
        a <<= 1;
        b <<= 1;
    }
}

