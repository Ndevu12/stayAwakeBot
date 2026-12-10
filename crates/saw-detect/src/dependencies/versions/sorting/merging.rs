//! Merges two neighbouring sorted runs as Python's sort merges them.

use super::galloping::{gallop_left, gallop_right};
use super::{MIN_GALLOP, Sorting};

/// How a merge ended: with the rest of the saved run still to copy back, or with one item of it
/// left that belongs at the far end.
enum MergeEnd {
    SavedRest,
    LastSaved,
}

fn at(index: isize) -> usize {
    index as usize
}

impl<T> Sorting<'_, T> {
    /// Merge the waiting runs at `at` and `at + 1`. Takes `at`.
    pub(super) fn merge_at(&mut self, at: usize) {
        let (first, second) = (self.pending[at], self.pending[at + 1]);
        self.pending[at].length = first.length + second.length;
        self.pending.remove(at + 1);
        let skipped = gallop_right(self, self.order[second.start], &self.order[first.start..first.start + first.length], 0);
        let (start_a, count_a) = (first.start + skipped, first.length - skipped);
        if count_a == 0 {
            return;
        }
        let key = self.order[start_a + count_a - 1];
        let count_b = gallop_left(self, key, &self.order[second.start..second.start + second.length], second.length - 1);
        if count_b == 0 {
            return;
        }
        if count_a <= count_b {
            self.merge_low(start_a, count_a, second.start, count_b);
        } else {
            self.merge_high(start_a, count_a, second.start, count_b);
        }
    }

    /// Merge a run into the run after it, the first run being the shorter. Takes each run's start
    /// and length.
    fn merge_low(&mut self, start_a: usize, mut count_a: usize, start_b: usize, mut count_b: usize) {
        let saved: Vec<usize> = self.order[start_a..start_a + count_a].to_vec();
        let (mut a, mut b, mut dest) = (0, start_b, start_a);
        self.order[dest] = self.order[b];
        (dest, b, count_b) = (dest + 1, b + 1, count_b - 1);
        let end = 'merging: {
            if count_b == 0 {
                break 'merging MergeEnd::SavedRest;
            }
            if count_a == 1 {
                break 'merging MergeEnd::LastSaved;
            }
            let mut min_gallop = self.min_gallop;
            loop {
                let (mut wins_a, mut wins_b) = (0, 0);
                loop {
                    if self.lt(self.order[b], saved[a]) {
                        self.order[dest] = self.order[b];
                        (dest, b, count_b, wins_b, wins_a) = (dest + 1, b + 1, count_b - 1, wins_b + 1, 0);
                        if count_b == 0 {
                            break 'merging MergeEnd::SavedRest;
                        }
                        if wins_b >= min_gallop {
                            break;
                        }
                    } else {
                        self.order[dest] = saved[a];
                        (dest, a, count_a, wins_a, wins_b) = (dest + 1, a + 1, count_a - 1, wins_a + 1, 0);
                        if count_a == 1 {
                            break 'merging MergeEnd::LastSaved;
                        }
                        if wins_a >= min_gallop {
                            break;
                        }
                    }
                }
                min_gallop += 1;
                loop {
                    min_gallop -= usize::from(min_gallop > 1);
                    self.min_gallop = min_gallop;
                    wins_a = gallop_right(self, self.order[b], &saved[a..a + count_a], 0);
                    if wins_a > 0 {
                        self.order[dest..dest + wins_a].copy_from_slice(&saved[a..a + wins_a]);
                        (dest, a, count_a) = (dest + wins_a, a + wins_a, count_a - wins_a);
                        if count_a == 1 {
                            break 'merging MergeEnd::LastSaved;
                        }
                        if count_a == 0 {
                            break 'merging MergeEnd::SavedRest;
                        }
                    }
                    self.order[dest] = self.order[b];
                    (dest, b, count_b) = (dest + 1, b + 1, count_b - 1);
                    if count_b == 0 {
                        break 'merging MergeEnd::SavedRest;
                    }
                    wins_b = gallop_left(self, saved[a], &self.order[b..b + count_b], 0);
                    if wins_b > 0 {
                        self.order.copy_within(b..b + wins_b, dest);
                        (dest, b, count_b) = (dest + wins_b, b + wins_b, count_b - wins_b);
                        if count_b == 0 {
                            break 'merging MergeEnd::SavedRest;
                        }
                    }
                    self.order[dest] = saved[a];
                    (dest, a, count_a) = (dest + 1, a + 1, count_a - 1);
                    if count_a == 1 {
                        break 'merging MergeEnd::LastSaved;
                    }
                    if wins_a < MIN_GALLOP && wins_b < MIN_GALLOP {
                        break;
                    }
                }
                min_gallop += 1;
                self.min_gallop = min_gallop;
            }
        };
        match end {
            MergeEnd::SavedRest => self.order[dest..dest + count_a].copy_from_slice(&saved[a..a + count_a]),
            MergeEnd::LastSaved => {
                self.order.copy_within(b..b + count_b, dest);
                self.order[dest + count_b] = saved[a];
            }
        }
    }

    /// Merge a run into the run before it, from the far end, the second run being the shorter.
    /// Takes each run's start and length.
    fn merge_high(&mut self, start_a: usize, mut count_a: usize, start_b: usize, mut count_b: usize) {
        let saved: Vec<usize> = self.order[start_b..start_b + count_b].to_vec();
        let mut dest = (start_b + count_b - 1) as isize;
        let mut a = (start_a + count_a - 1) as isize;
        let mut b = count_b as isize - 1;
        self.order[at(dest)] = self.order[at(a)];
        (dest, a, count_a) = (dest - 1, a - 1, count_a - 1);
        let end = 'merging: {
            if count_a == 0 {
                break 'merging MergeEnd::SavedRest;
            }
            if count_b == 1 {
                break 'merging MergeEnd::LastSaved;
            }
            let mut min_gallop = self.min_gallop;
            loop {
                let (mut wins_a, mut wins_b) = (0, 0);
                loop {
                    if self.lt(saved[at(b)], self.order[at(a)]) {
                        self.order[at(dest)] = self.order[at(a)];
                        (dest, a, count_a, wins_a, wins_b) = (dest - 1, a - 1, count_a - 1, wins_a + 1, 0);
                        if count_a == 0 {
                            break 'merging MergeEnd::SavedRest;
                        }
                        if wins_a >= min_gallop {
                            break;
                        }
                    } else {
                        self.order[at(dest)] = saved[at(b)];
                        (dest, b, count_b, wins_b, wins_a) = (dest - 1, b - 1, count_b - 1, wins_b + 1, 0);
                        if count_b == 1 {
                            break 'merging MergeEnd::LastSaved;
                        }
                        if wins_b >= min_gallop {
                            break;
                        }
                    }
                }
                min_gallop += 1;
                loop {
                    min_gallop -= usize::from(min_gallop > 1);
                    self.min_gallop = min_gallop;
                    wins_a = count_a - gallop_right(self, saved[at(b)], &self.order[start_a..start_a + count_a], count_a - 1);
                    if wins_a > 0 {
                        let moved = wins_a as isize;
                        (dest, a) = (dest - moved, a - moved);
                        self.order.copy_within(at(a + 1)..at(a + 1 + moved), at(dest + 1));
                        count_a -= wins_a;
                        if count_a == 0 {
                            break 'merging MergeEnd::SavedRest;
                        }
                    }
                    self.order[at(dest)] = saved[at(b)];
                    (dest, b, count_b) = (dest - 1, b - 1, count_b - 1);
                    if count_b == 1 {
                        break 'merging MergeEnd::LastSaved;
                    }
                    wins_b = count_b - gallop_left(self, self.order[at(a)], &saved[..count_b], count_b - 1);
                    if wins_b > 0 {
                        let moved = wins_b as isize;
                        (dest, b) = (dest - moved, b - moved);
                        self.order[at(dest + 1)..at(dest + 1 + moved)].copy_from_slice(&saved[at(b + 1)..at(b + 1 + moved)]);
                        count_b -= wins_b;
                        if count_b == 1 {
                            break 'merging MergeEnd::LastSaved;
                        }
                        if count_b == 0 {
                            break 'merging MergeEnd::SavedRest;
                        }
                    }
                    self.order[at(dest)] = self.order[at(a)];
                    (dest, a, count_a) = (dest - 1, a - 1, count_a - 1);
                    if count_a == 0 {
                        break 'merging MergeEnd::SavedRest;
                    }
                    if wins_a < MIN_GALLOP && wins_b < MIN_GALLOP {
                        break;
                    }
                }
                min_gallop += 1;
                self.min_gallop = min_gallop;
            }
        };
        match end {
            MergeEnd::SavedRest => {
                let first = at(dest + 1) - count_b;
                self.order[first..first + count_b].copy_from_slice(&saved[..count_b]);
            }
            MergeEnd::LastSaved => {
                let moved = count_a as isize;
                self.order.copy_within(at(a + 1 - moved)..at(a + 1), at(dest + 1 - moved));
                self.order[at(dest - moved)] = saved[at(b)];
            }
        }
    }
}
