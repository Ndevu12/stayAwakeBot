//! Finds where an item goes in a sorted run, galloping out from a hint as Python's sort does.

use super::Sorting;

/// Find where a key goes in a sorted slice, before any equal item. Takes the sort, the key, the
/// slice and where to start looking. Returns the position.
pub(super) fn gallop_left<T>(sorting: &Sorting<'_, T>, key: usize, slice: &[usize], hint: usize) -> usize {
    let lt = |left: usize, right: usize| sorting.lt(left, right);
    let count = slice.len();
    let (mut last, mut offset): (isize, isize) = (0, 1);
    let hint_at = hint as isize;
    if lt(slice[hint], key) {
        let max_offset = (count - hint) as isize;
        while offset < max_offset && lt(slice[hint + offset as usize], key) {
            last = offset;
            offset = (offset << 1) + 1;
        }
        offset = offset.min(max_offset);
        last += hint_at;
        offset += hint_at;
    } else {
        let max_offset = hint_at + 1;
        while offset < max_offset && !lt(slice[hint - offset as usize], key) {
            last = offset;
            offset = (offset << 1) + 1;
        }
        offset = offset.min(max_offset);
        (last, offset) = (hint_at - offset, hint_at - last);
    }
    last += 1;
    while last < offset {
        let middle = last + ((offset - last) >> 1);
        if lt(slice[middle as usize], key) {
            last = middle + 1;
        } else {
            offset = middle;
        }
    }
    offset as usize
}

/// Find where a key goes in a sorted slice, after any equal item. Takes the sort, the key, the slice
/// and where to start looking. Returns the position.
pub(super) fn gallop_right<T>(sorting: &Sorting<'_, T>, key: usize, slice: &[usize], hint: usize) -> usize {
    let lt = |left: usize, right: usize| sorting.lt(left, right);
    let count = slice.len();
    let (mut last, mut offset): (isize, isize) = (0, 1);
    let hint_at = hint as isize;
    if lt(key, slice[hint]) {
        let max_offset = hint_at + 1;
        while offset < max_offset && lt(key, slice[hint - offset as usize]) {
            last = offset;
            offset = (offset << 1) + 1;
        }
        offset = offset.min(max_offset);
        (last, offset) = (hint_at - offset, hint_at - last);
    } else {
        let max_offset = (count - hint) as isize;
        while offset < max_offset && !lt(key, slice[hint + offset as usize]) {
            last = offset;
            offset = (offset << 1) + 1;
        }
        offset = offset.min(max_offset);
        last += hint_at;
        offset += hint_at;
    }
    last += 1;
    while last < offset {
        let middle = last + ((offset - last) >> 1);
        if lt(key, slice[middle as usize]) {
            offset = middle;
        } else {
            last = middle + 1;
        }
    }
    offset as usize
}
