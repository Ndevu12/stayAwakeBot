//! Splits a record line in the layout `saw db update` writes it without reading its values, and reads the record of a line in any layout.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::read_error::ReadErrorKind;

use super::osv::OsvRecord;
use super::raised::Raised;
use super::stored_record::record_from_stored;
use super::values::stripped;

/// One affected entry of a line: its ecosystem, its name and its whole text.
struct StoredEntry<'l> {
    ecosystem: &'l str,
    name: &'l str,
    text: &'l str,
}

/// A line that holds one record saw can match, each of its texts written without an escape.
pub struct StoredLine<'l> {
    affected: Vec<StoredEntry<'l>>,
    /// What follows the affected entries, from the aliases on.
    rest: &'l str,
}

impl<'l> StoredLine<'l> {
    /// Split a line, None for one in any other layout.
    pub fn of(line: &'l str) -> Option<StoredLine<'l>> {
        let mut at = Cursor { text: line, place: 0 };
        let mut affected = Vec::new();
        at.word("{\"affected\": ")?;
        at.list(|at| Some(affected.push(at.entry()?)))?;
        at.word(", ")?;
        let rest = &line[at.place..];
        at.word("\"aliases\": ")?;
        at.list(|at| at.string().map(|_| ()))?;
        at.word(", \"id\": ")?;
        at.string()?;
        at.word(", \"malicious\": ")?;
        at.word("true}").or_else(|| at.word("false}"))?;
        (at.place == line.len() && !affected.is_empty()).then_some(StoredLine { affected, rest })
    }

    /// List the ecosystem and name of each entry.
    pub fn packages(&self) -> impl Iterator<Item = (&'l str, &'l str)> {
        self.affected.iter().map(|entry| (entry.ecosystem, entry.name))
    }

    /// Tell whether the line can name an advisory by its id or an alias.
    pub fn names_advisory(&self, id: &str) -> bool {
        self.rest.contains(id)
    }

    /// Write the line with only the entries whose ecosystem and name are wanted.
    pub fn narrowed_to(&self, wanted: impl Fn(&str, &str) -> bool) -> String {
        let kept: Vec<&str> = self.affected.iter().filter(|entry| wanted(entry.ecosystem, entry.name)).map(|entry| entry.text).collect();
        format!("{{\"affected\": [{}], {}", kept.join(", "), self.rest)
    }
}

/// Read the record a line holds, None for a blank line, a line that is not JSON or a record with
/// nothing to match.
pub fn record_of_line(line: &str) -> Result<Option<OsvRecord>, Raised> {
    let line = stripped(&SurrogateText::Text(line.to_string()));
    let Some(line) = line.as_str().filter(|line| !line.is_empty()) else { return Ok(None) };
    match loads(line) {
        Ok(raw) => record_from_stored(&raw),
        Err(error) if error.exception() == ReadErrorKind::JSONDecodeError => Ok(None),
        Err(error) => Err(Raised::from_json(&error)),
    }
}

/// A place in a line. Each step moves past what it expects, or gives None.
struct Cursor<'l> {
    text: &'l str,
    place: usize,
}

impl<'l> Cursor<'l> {
    fn word(&mut self, word: &str) -> Option<()> {
        self.text.as_bytes()[self.place..].starts_with(word.as_bytes()).then(|| self.place += word.len())
    }

    /// Step past a JSON text that holds no escape and no control character, and give what it holds.
    fn string(&mut self) -> Option<&'l str> {
        self.word("\"")?;
        let start = self.place;
        let length = self.text.as_bytes()[start..].iter().position(|byte| matches!(byte, b'"' | b'\\' | 0..0x20))?;
        self.place += length;
        self.word("\"")?;
        Some(&self.text[start..start + length])
    }

    /// Step past a list and give how many items it holds.
    fn list(&mut self, mut item: impl FnMut(&mut Self) -> Option<()>) -> Option<usize> {
        self.word("[")?;
        if self.word("]").is_some() {
            return Some(0);
        }
        let mut count = 1;
        item(self)?;
        while self.word(", ").is_some() {
            item(self)?;
            count += 1;
        }
        self.word("]").map(|()| count)
    }

    /// Step past an affected entry that has a name and at least one version or range.
    fn entry(&mut self) -> Option<StoredEntry<'l>> {
        let start = self.place;
        self.word("{\"ecosystem\": ")?;
        let ecosystem = self.string()?;
        self.word(", \"name\": ")?;
        let name = self.string().filter(|name| !name.is_empty())?;
        self.word(", \"ranges\": ")?;
        let ranges = self.list(Cursor::range)?;
        self.word(", \"versions\": ")?;
        let versions = self.list(|at| at.string().map(|_| ()))?;
        self.word("}")?;
        (ranges + versions > 0).then(|| StoredEntry { ecosystem, name, text: &self.text[start..self.place] })
    }

    /// Step past a range with at least one event, each a pair of texts.
    fn range(&mut self) -> Option<()> {
        self.word("{\"events\": ")?;
        let events = self.list(|at| {
            at.word("[")?;
            at.string()?;
            at.word(", ")?;
            at.string()?;
            at.word("]")
        })?;
        self.word(", \"type\": ")?;
        self.string()?;
        self.word("}").filter(|()| events > 0)
    }
}
