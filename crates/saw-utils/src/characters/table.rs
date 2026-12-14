//! Reads the tables of Python's character rules from the data file written from Python.

use std::sync::LazyLock;

const DATA: &str = include_str!("../../data/characters.txt");

/// The code points one rule holds for, as sorted ranges, each with the value of its first code point.
#[derive(Default)]
pub(super) struct Table {
    ranges: Vec<(u32, u32, u32)>,
}

impl Table {
    /// Find the value a rule gives a code point. Takes the code point. Returns the value, or None
    /// when the rule does not hold for it.
    pub(super) fn value_at(&self, code: u32) -> Option<u32> {
        let index = self.ranges.partition_point(|(_, last, _)| *last < code);
        let (first, _, value) = self.ranges.get(index).filter(|(first, _, _)| *first <= code)?;
        Some(value + (code - first))
    }

    /// Tell whether the rule holds for a code point. Takes the code point. Returns the answer.
    pub(super) fn holds(&self, code: u32) -> bool {
        self.value_at(code).is_some()
    }
}

/// The tables the data file holds.
#[derive(Default)]
pub(super) struct Tables {
    pub space: Table,
    pub alnum: Table,
    pub alpha: Table,
    pub printable: Table,
    pub line_boundary: Table,
    pub decimal: Table,
    pub cased: Table,
    pub digit: Table,
    pub identifier_start: Table,
    pub identifier_continue: Table,
    pub case_ignorable: Table,
    pub final_sigma_cased: Table,
    pub control_or_line_separator: Table,
    pub name_mark: Table,
    pub lowercase: Vec<(u32, u32, u32, i64)>,
    pub full_lowerings: Vec<(char, Vec<char>)>,
    pub other_cases: Vec<(char, Vec<char>)>,
    pub casefolds: Vec<(char, Vec<char>)>,
    pub uppercases: Vec<(char, Vec<char>)>,
    pub titles_unlike_capitals: Vec<(char, Vec<char>)>,
}

impl Tables {
    /// Find the character sre lowers a code point to. Takes the code point. Returns it, or None when
    /// the code point lowers to itself.
    pub(super) fn lowered(&self, code: u32) -> Option<u32> {
        let index = self.lowercase.partition_point(|(_, last, _, _)| *last < code);
        let (first, _, step, shift) = self.lowercase.get(index).filter(|(first, _, _, _)| *first <= code)?;
        (code - first).is_multiple_of(*step).then(|| u32::try_from(i64::from(code) + shift).ok()).flatten()
    }
}

static TABLES: LazyLock<Tables> =
    LazyLock::new(|| read(DATA).unwrap_or_else(|why| panic!("the Python character data is malformed: {why}")));

/// Return the tables, read once. Returns them.
pub(super) fn tables() -> &'static Tables {
    &TABLES
}

/// Read the data file. Takes its text. Returns the tables, or why the text is not a data file.
fn read(text: &str) -> Result<Tables, String> {
    let mut tables = Tables::default();
    for line in text.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        let table = match fields[0] {
            "python" | "unicode" | "assigned" => continue,
            "space" => &mut tables.space,
            "alnum" => &mut tables.alnum,
            "alpha" => &mut tables.alpha,
            "printable" => &mut tables.printable,
            "line_boundary" => &mut tables.line_boundary,
            "decimal" => &mut tables.decimal,
            "cased" => &mut tables.cased,
            "digit" => &mut tables.digit,
            "identifier_start" => &mut tables.identifier_start,
            "identifier_continue" => &mut tables.identifier_continue,
            "case_ignorable" => &mut tables.case_ignorable,
            "final_sigma_cased" => &mut tables.final_sigma_cased,
            "control_or_line_separator" => &mut tables.control_or_line_separator,
            "name_mark" => &mut tables.name_mark,
            "lower" | "fold" | "casefold" | "lowerfull" | "upper" | "title" => {
                read_case_line(&mut tables, &fields).ok_or_else(|| format!("a bad line {line:?}"))?;
                continue;
            }
            name => return Err(format!("an unknown rule {name:?}")),
        };
        let number = |at: usize, radix: u32| {
            fields.get(at).and_then(|field| u32::from_str_radix(field, radix).ok()).ok_or_else(|| format!("a bad line {line:?}"))
        };
        let (first, last) = (number(1, 16)?, number(2, 16)?);
        let value = if fields[0] == "decimal" { number(3, 10)? } else { 0 };
        if first > last || table.ranges.last().is_some_and(|(_, previous, _)| *previous >= first) {
            return Err(format!("a range out of order {line:?}"));
        }
        table.ranges.push((first, last, value));
    }
    let every = [
        &tables.space, &tables.alnum, &tables.alpha, &tables.printable, &tables.line_boundary, &tables.decimal, &tables.cased, &tables.digit, &tables.identifier_start,
        &tables.identifier_continue, &tables.case_ignorable, &tables.final_sigma_cased, &tables.control_or_line_separator, &tables.name_mark,
    ];
    let lists = [&tables.full_lowerings, &tables.other_cases, &tables.casefolds, &tables.uppercases, &tables.titles_unlike_capitals];
    let lists_empty = tables.lowercase.is_empty() || lists.iter().any(|list| list.is_empty());
    if every.iter().any(|table| table.ranges.is_empty()) || lists_empty {
        return Err("a rule without code points".to_string());
    }
    Ok(tables)
}

/// Read a line of sre's case rules into the tables. Takes the tables and the line's fields. Returns
/// None when the line is malformed.
fn read_case_line(tables: &mut Tables, fields: &[&str]) -> Option<()> {
    let code = |field: &&str| u32::from_str_radix(field, 16).ok();
    if matches!(fields[0], "fold" | "casefold" | "lowerfull" | "upper" | "title") {
        let key = char::from_u32(code(fields.get(1)?)?)?;
        let others: Option<Vec<char>> = fields[2..].iter().map(|field| code(field).and_then(char::from_u32)).collect();
        let list = match fields[0] {
            "fold" => &mut tables.other_cases,
            "casefold" => &mut tables.casefolds,
            "lowerfull" => &mut tables.full_lowerings,
            "title" => &mut tables.titles_unlike_capitals,
            _ => &mut tables.uppercases,
        };
        if list.last().is_some_and(|(previous, _)| *previous >= key) {
            return None;
        }
        list.push((key, others?));
        return Some(());
    }
    let (first, last) = (code(fields.get(1)?)?, code(fields.get(2)?)?);
    let (step, shift) = (fields.get(3)?.parse().ok()?, fields.get(4)?.parse().ok()?);
    if step == 0 || first > last || tables.lowercase.last().is_some_and(|(_, previous, _, _)| *previous >= first) {
        return None;
    }
    tables.lowercase.push((first, last, step, shift));
    Some(())
}
