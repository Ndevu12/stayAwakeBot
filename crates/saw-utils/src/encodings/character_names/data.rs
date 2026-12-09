//! Reads the Unicode character names, aliases and derived-name rules from the data file written from
//! Python.

use std::collections::HashMap;
use std::sync::LazyLock;

const DATA: &str = include_str!("../../../data/character_names.txt");

/// The parts the Hangul syllable names are built from, and the syllables they build.
#[derive(Default)]
pub(super) struct Hangul {
    pub first: u32,
    pub last: u32,
    pub lead: Vec<&'static str>,
    pub vowel: Vec<&'static str>,
    pub tail: Vec<&'static str>,
}

/// A prefix that names each code point of a range by its hex value.
pub(super) struct Rule {
    pub prefix: &'static str,
    pub first: u32,
    pub last: u32,
}

/// The names the data file holds.
#[derive(Default)]
pub(super) struct Names {
    pub exact: HashMap<&'static str, char>,
    pub hangul: Hangul,
    pub rules: Vec<Rule>,
}

static NAMES: LazyLock<Names> =
    LazyLock::new(|| read(DATA).unwrap_or_else(|why| panic!("the character name data is malformed: {why}")));

/// Return the names, read once. Returns them.
pub(super) fn names() -> &'static Names {
    &NAMES
}

/// Read a hex code point. Takes the field. Returns the code point, or why it is not one.
fn code(field: &str) -> Result<u32, String> {
    u32::from_str_radix(field, 16).ok().filter(|code| *code < 0x11_0000).ok_or_else(|| format!("a bad code point {field:?}"))
}

/// Add a name or alias of one character. Takes the names, the hex code point and the name. Returns
/// nothing, or why the entry is bad.
fn add_exact(names: &mut Names, field: &str, name: &'static str) -> Result<(), String> {
    let found = char::from_u32(code(field)?).ok_or_else(|| format!("a surrogate named {name:?}"))?;
    match names.exact.insert(name, found) {
        None => Ok(()),
        Some(_) => Err(format!("the name {name:?} twice")),
    }
}

/// Add one Hangul part to its column. Takes the names, the column, the part's index and the part.
/// Returns nothing, or why the line is bad.
fn add_jamo(names: &mut Names, column: &str, index: &str, part: &'static str) -> Result<(), String> {
    let parts = match column {
        "lead" => &mut names.hangul.lead,
        "vowel" => &mut names.hangul.vowel,
        "tail" => &mut names.hangul.tail,
        other => return Err(format!("an unknown Hangul column {other:?}")),
    };
    if index.parse::<usize>().ok() != Some(parts.len()) {
        return Err(format!("the Hangul {column} part {index:?} out of order"));
    }
    parts.push(part);
    Ok(())
}

/// Read one line before the stored names. Takes the names and the line. Returns whether the stored
/// names start after it, or why the line is bad.
fn read_header_line(names: &mut Names, line: &'static str) -> Result<bool, String> {
    let bad = || format!("a bad line {line:?}");
    let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
    match kind {
        "names" => return Ok(true),
        "python" | "unicode" => {}
        "hangul" => {
            let (first, last) = rest.split_once(' ').ok_or_else(bad)?;
            (names.hangul.first, names.hangul.last) = (code(first)?, code(last)?);
        }
        "jamo" => {
            let mut fields = rest.splitn(3, ' ');
            let (column, index) = (fields.next().ok_or_else(bad)?, fields.next().ok_or_else(bad)?);
            add_jamo(names, column, index, fields.next().unwrap_or(""))?;
        }
        "rule" => {
            let mut fields = rest.splitn(3, ' ');
            let (first, last, prefix) = (fields.next(), fields.next(), fields.next());
            let (Some(first), Some(last), Some(prefix)) = (first, last, prefix) else { return Err(bad()) };
            let (first, last) = (code(first)?, code(last)?);
            if first > last {
                return Err(bad());
            }
            names.rules.push(Rule { prefix, first, last });
        }
        "alias" => {
            let (field, alias) = rest.split_once(' ').ok_or_else(bad)?;
            add_exact(names, field, alias)?;
        }
        _ => return Err(bad()),
    }
    Ok(false)
}

/// Read the data file. Takes its text. Returns the names, or why the text is not a data file.
fn read(text: &'static str) -> Result<Names, String> {
    let mut names = Names { exact: HashMap::with_capacity(text.lines().count()), ..Names::default() };
    let mut lines = text.lines().filter(|line| !line.starts_with('#'));
    for line in lines.by_ref() {
        if read_header_line(&mut names, line)? {
            break;
        }
    }
    for line in lines {
        let (field, name) = line.split_once(' ').ok_or_else(|| format!("a bad name line {line:?}"))?;
        add_exact(&mut names, field, name)?;
    }
    let hangul = &names.hangul;
    let built = hangul.lead.len() * hangul.vowel.len() * hangul.tail.len();
    if built == 0 || hangul.first.checked_add(u32::try_from(built - 1).unwrap_or(u32::MAX)) != Some(hangul.last) {
        return Err(format!("{built} Hangul syllables from parts for the range {:04X}..{:04X}", hangul.first, hangul.last));
    }
    if names.exact.is_empty() || names.rules.is_empty() {
        return Err("no names or no derived-name rules".to_string());
    }
    Ok(names)
}
