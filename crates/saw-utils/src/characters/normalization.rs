//! Composes and decomposes text by Unicode's canonical normalization, from the data file written from Python.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::LazyLock;

const DATA: &str = saw_data::NORMALIZATION;

/// The lowest character that may decompose or compose with the one after it.
const FIRST_THAT_MAY_CHANGE: char = '\u{C0}';

/// Where the Hangul syllables and their leading consonants, vowels and trailing consonants start, and how many of each there are.
const SYLLABLES: u32 = 0xAC00;
const LEADING: u32 = 0x1100;
const VOWELS: u32 = 0x1161;
const TRAILING: u32 = 0x11A7;
const LEADING_COUNT: u32 = 19;
const VOWEL_COUNT: u32 = 21;
const TRAILING_COUNT: u32 = 28;
const PER_LEADING: u32 = VOWEL_COUNT * TRAILING_COUNT;
const SYLLABLE_COUNT: u32 = LEADING_COUNT * PER_LEADING;

/// The combining class of each run of characters, each character's full decomposition and each pair composition joins.
#[derive(Default)]
struct Tables {
    classes: Vec<(u32, u32, u8)>,
    decompositions: HashMap<char, Vec<char>>,
    compositions: HashMap<(char, char), char>,
}

static TABLES: LazyLock<Tables> = LazyLock::new(|| read(DATA));

/// Read the tables from the data file's text.
fn read(text: &str) -> Tables {
    let mut tables = Tables::default();
    let character = |word: &str| u32::from_str_radix(word, 16).ok().and_then(char::from_u32);
    let number = |word: &str| u32::from_str_radix(word, 16).ok();
    for line in text.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["class", start, end, class] => {
                if let (Some(start), Some(end), Ok(class)) = (number(start), number(end), class.parse()) {
                    tables.classes.push((start, end, class));
                }
            }
            ["decomposed", from, into @ ..] => {
                if let (Some(from), Some(into)) = (character(from), into.iter().map(|word| character(word)).collect::<Option<Vec<_>>>()) {
                    tables.decompositions.insert(from, into);
                }
            }
            ["composed", first, second, into] => {
                if let (Some(first), Some(second), Some(into)) = (character(first), character(second), character(into)) {
                    tables.compositions.insert((first, second), into);
                }
            }
            _ => {}
        }
    }
    tables
}

/// Give a character's canonical combining class, 0 for a starter.
fn class_of(character: char) -> u8 {
    let code = u32::from(character);
    let classes = &TABLES.classes;
    let place = |(start, end, _): &(u32, u32, u8)| match () {
        _ if code < *start => Ordering::Greater,
        _ if code > *end => Ordering::Less,
        _ => Ordering::Equal,
    };
    classes.binary_search_by(place).map_or(0, |at| classes[at].2)
}

/// Write text in Unicode's canonical decomposed form.
pub fn decomposed_text(text: &str) -> String {
    if text.chars().all(|character| character < FIRST_THAT_MAY_CHANGE) {
        return text.to_string();
    }
    decomposed_characters(text).into_iter().collect()
}

/// Write text in Unicode's canonical composed form.
pub fn composed_text(text: &str) -> String {
    if text.chars().all(|character| character < FIRST_THAT_MAY_CHANGE) {
        return text.to_string();
    }
    let mut composed: Vec<char> = Vec::with_capacity(text.len());
    let (mut starter, mut last_class) = (None, 0_u8);
    for character in decomposed_characters(text) {
        let class = class_of(character);
        if let Some(at) = starter {
            let reaches_the_starter = composed.len() == at + 1 || (last_class != 0 && last_class < class);
            if let Some(joined) = reaches_the_starter.then(|| joined(composed[at], character)).flatten() {
                composed[at] = joined;
                continue;
            }
        }
        if class == 0 {
            starter = Some(composed.len());
        }
        last_class = class;
        composed.push(character);
    }
    composed.into_iter().collect()
}

/// Decompose each character of a text in full and put each run of combining marks in canonical order.
fn decomposed_characters(text: &str) -> Vec<char> {
    let mut decomposed = Vec::with_capacity(text.len());
    for character in text.chars() {
        let code = u32::from(character);
        if (SYLLABLES..SYLLABLES + SYLLABLE_COUNT).contains(&code) {
            let index = code - SYLLABLES;
            let trailing = index % TRAILING_COUNT;
            let parts = [LEADING + index / PER_LEADING, VOWELS + (index % PER_LEADING) / TRAILING_COUNT, TRAILING + trailing];
            decomposed.extend(parts[..if trailing == 0 { 2 } else { 3 }].iter().filter_map(|part| char::from_u32(*part)));
            continue;
        }
        match TABLES.decompositions.get(&character) {
            Some(parts) => decomposed.extend(parts),
            None => decomposed.push(character),
        }
    }
    let mut start = 0;
    while start < decomposed.len() {
        if class_of(decomposed[start]) == 0 {
            start += 1;
            continue;
        }
        let end = (start..decomposed.len()).find(|at| class_of(decomposed[*at]) == 0).unwrap_or(decomposed.len());
        decomposed[start..end].sort_by_key(|character| class_of(*character));
        start = end;
    }
    decomposed
}

/// Give the character canonical composition joins two characters into, None where it joins none.
fn joined(first: char, second: char) -> Option<char> {
    let (first_code, second_code) = (u32::from(first), u32::from(second));
    if (LEADING..LEADING + LEADING_COUNT).contains(&first_code) && (VOWELS..VOWELS + VOWEL_COUNT).contains(&second_code) {
        return char::from_u32(SYLLABLES + ((first_code - LEADING) * VOWEL_COUNT + (second_code - VOWELS)) * TRAILING_COUNT);
    }
    let syllable_without_trailing = (SYLLABLES..SYLLABLES + SYLLABLE_COUNT).contains(&first_code) && (first_code - SYLLABLES) % TRAILING_COUNT == 0;
    if syllable_without_trailing && (TRAILING + 1..TRAILING + TRAILING_COUNT).contains(&second_code) {
        return char::from_u32(first_code + (second_code - TRAILING));
    }
    TABLES.compositions.get(&(first, second)).copied()
}
