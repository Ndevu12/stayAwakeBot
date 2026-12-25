//! Puts a folder first on the PATH Windows keeps for a user and takes it out again, every other
//! entry kept byte for byte.

use saw_platform::registry_value::{PLAIN_TEXT, RawValue, StoredValue, TEXT_WITH_VARIABLES};

use super::path_entries::{names_folder, with_variables};

const SEPARATOR: u16 = b';' as u16;
/// The longest text Windows gives a program in one variable.
const LONGEST_VARIABLE: usize = 32_766;
/// The longest variable cmd reads.
const LONGEST_FOR_CMD: usize = 8_191;
/// The characters that end a folder's name on PATH or stand for something else there.
const NOT_ON_PATH: [char; 4] = [';', '%', '"', '\0'];

/// Why a change to PATH did not go through.
#[derive(Debug, PartialEq, Eq)]
pub enum NotDone {
    /// Its value is not text saw can read whole.
    NotText,
    /// The folder's name cannot stand on PATH.
    FolderNotForPath,
    /// It would be longer than a new terminal reads.
    TooLong,
    /// Something else changed it meanwhile.
    ChangedMeanwhile,
    NotRead(String),
    NotWritten(String),
    /// It was written and could not be read again.
    NotReadBack(String),
    /// It was written and does not hold what was written.
    ReadsBackDifferently,
}

/// What to do to a stored PATH.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Nothing,
    Write(RawValue),
    Remove,
}

/// What a user's PATH stands beside: the system's own PATH with its variables replaced, and the
/// value of each variable.
pub struct Beside<'a> {
    pub systems: &'a str,
    pub variable: &'a dyn Fn(&str) -> Option<String>,
}

/// Put a folder first on a stored PATH, once.
pub fn put_first(path: &dyn StoredValue, folder: &str, beside: &Beside) -> Result<bool, NotDone> {
    changed(path, |value| with_folder_first(value, folder, beside))
}

/// Take a folder out of a stored PATH in every spelling, each other entry kept.
pub fn take_out(path: &dyn StoredValue, folder: &str, variable: &dyn Fn(&str) -> Option<String>) -> Result<bool, NotDone> {
    changed(path, |value| without_folder(value, folder, variable))
}

/// Read a stored PATH, decide its change and make it. Gives whether it changed.
fn changed(path: &dyn StoredValue, decide: impl Fn(Option<&RawValue>) -> Result<Change, NotDone>) -> Result<bool, NotDone> {
    let read = || path.read().map_err(|error| NotDone::NotRead(error.to_string()));
    let before = read()?;
    let change = decide(before.as_ref())?;
    if change == Change::Nothing {
        return Ok(false);
    }
    if read()? != before {
        return Err(NotDone::ChangedMeanwhile);
    }
    let (done, wanted) = match change {
        Change::Write(value) => (path.write(&value), Some(value)),
        _ => (path.remove(), None),
    };
    done.map_err(|error| NotDone::NotWritten(error.to_string()))?;
    let now = path.read().map_err(|error| NotDone::NotReadBack(error.to_string()))?;
    if now == wanted { Ok(true) } else { Err(NotDone::ReadsBackDifferently) }
}

/// Decide how a folder comes first on PATH. A PATH that is missing becomes the folder alone.
pub fn with_folder_first(value: Option<&RawValue>, folder: &str, beside: &Beside) -> Result<Change, NotDone> {
    if folder.is_empty() || folder.contains(NOT_ON_PATH) {
        return Err(NotDone::FolderNotForPath);
    }
    let entry: Vec<u16> = folder.encode_utf16().collect();
    let text = value.map_or(Ok(Text::empty()), Text::of)?;
    let others = text.entries_without(|held| held == entry);
    let mut wanted = entry.clone();
    if value.is_some() && !others.is_empty() {
        wanted.push(SEPARATOR);
        wanted.extend(others.join(&SEPARATOR));
    }
    let in_a_terminal = |units: &[u16]| beside.systems.encode_utf16().count() + 1 + text.kind_read(units, beside.variable).encode_utf16().count();
    if wanted.len().max(in_a_terminal(&wanted)) > LONGEST_VARIABLE {
        return Err(NotDone::TooLong);
    }
    if wanted == text.units {
        return Ok(Change::Nothing);
    }
    if in_a_terminal(&text.units) <= LONGEST_FOR_CMD && in_a_terminal(&wanted) > LONGEST_FOR_CMD {
        return Err(NotDone::TooLong);
    }
    Ok(Change::Write(text.holding(&wanted)))
}

/// Decide how a folder leaves PATH. A PATH that is the folder alone is removed.
pub fn without_folder(value: Option<&RawValue>, folder: &str, variable: &dyn Fn(&str) -> Option<String>) -> Result<Change, NotDone> {
    let Some(value) = value else { return Ok(Change::Nothing) };
    let text = Text::of(value)?;
    let others = text.entries_without(|held| names_folder(&text.kind_read(held, variable), folder));
    if others.is_empty() {
        return Ok(Change::Remove);
    }
    let wanted = others.join(&SEPARATOR);
    Ok(if wanted == text.units { Change::Nothing } else { Change::Write(text.holding(&wanted)) })
}

/// Read a stored PATH the way a new terminal gets it, its variables replaced where its type says
/// they are. One that is missing is empty.
pub fn as_a_terminal_gets(value: Option<&RawValue>, variable: &dyn Fn(&str) -> Option<String>) -> Result<String, NotDone> {
    let Some(value) = value else { return Ok(String::new()) };
    let text = Text::of(value)?;
    Ok(text.kind_read(&text.units, variable))
}

/// A PATH value's text and the ending its bytes keep.
struct Text {
    kind: u32,
    units: Vec<u16>,
    ending: Vec<u16>,
}

impl Text {
    fn empty() -> Text {
        Text { kind: TEXT_WITH_VARIABLES, units: Vec::new(), ending: vec![0] }
    }

    /// Read a value's text, refusing one of another type, cut short or with more after its end.
    fn of(value: &RawValue) -> Result<Text, NotDone> {
        if ![PLAIN_TEXT, TEXT_WITH_VARIABLES].contains(&value.kind) || value.data.len() % 2 != 0 {
            return Err(NotDone::NotText);
        }
        let mut units: Vec<u16> = value.data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        let end = units.iter().position(|unit| *unit == 0).ok_or(NotDone::NotText)?;
        let ending = units.split_off(end);
        if ending.iter().any(|unit| *unit != 0) {
            return Err(NotDone::NotText);
        }
        Ok(Text { kind: value.kind, units, ending })
    }

    /// Read a part of the text, its variables replaced where the value's type says they are.
    fn kind_read(&self, part: &[u16], variable: &dyn Fn(&str) -> Option<String>) -> String {
        let text = String::from_utf16_lossy(part);
        if self.kind == TEXT_WITH_VARIABLES { with_variables(&text, variable) } else { text }
    }

    fn entries_without(&self, left_out: impl Fn(&[u16]) -> bool) -> Vec<&[u16]> {
        self.units.split(|unit| *unit == SEPARATOR).filter(|held| !left_out(held)).collect()
    }

    fn holding(&self, units: &[u16]) -> RawValue {
        RawValue { kind: self.kind, data: [units, &self.ending].concat().iter().flat_map(|unit| unit.to_le_bytes()).collect() }
    }
}
