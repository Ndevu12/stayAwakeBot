//! Reads the tables of Python's character rules from the data file written from Python.

use std::sync::LazyLock;

const DATA: &str = include_str!("../../../data/python_characters.txt");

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
    pub printable: Table,
    pub line_boundary: Table,
    pub decimal: Table,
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
            "printable" => &mut tables.printable,
            "line_boundary" => &mut tables.line_boundary,
            "decimal" => &mut tables.decimal,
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
    let every = [&tables.space, &tables.alnum, &tables.printable, &tables.line_boundary, &tables.decimal];
    if every.iter().any(|table| table.ranges.is_empty()) {
        return Err("a rule without code points".to_string());
    }
    Ok(tables)
}
