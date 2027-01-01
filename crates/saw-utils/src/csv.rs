//! Reads CSV as Python's `csv.reader` reads a file opened with `newline=""`, in the default
//! dialect: fields split at commas, quoted with double quotes, a doubled quote inside quotes read as
//! one, and a record that ends at a line end outside quotes.

pub mod writing;

use std::fmt;
use std::iter::Peekable;
use std::str::Chars;

/// The most characters a field may hold, as `csv.field_size_limit()` sets it by default.
pub const FIELD_LIMIT: usize = 131_072;

/// Why the reader stopped, with the text of the `_csv.Error` Python raises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvError(String);

impl fmt::Display for CsvError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for CsvError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    StartRecord,
    StartField,
    InField,
    InQuotedField,
    QuoteInQuotedField,
    EatLineEnd,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    Char(char),
    LineEnd,
}

/// The records of a CSV text, read one at a time.
pub struct CsvRows<'a> {
    chars: Peekable<Chars<'a>>,
    state: State,
    fields: Vec<String>,
    field: String,
    field_length: usize,
    keeps_open_record: bool,
}

/// Read CSV text record by record. Takes the text. Returns the records, each a list of fields, an
/// empty list for a blank line, and the error Python raises where it raises one.
pub fn rows(text: &str) -> CsvRows<'_> {
    CsvRows { chars: text.chars().peekable(), state: State::StartRecord, fields: Vec::new(), field: String::new(), field_length: 0, keeps_open_record: true }
}

/// Read the CSV text a file gave before a read failed, as Python's reader reads it when the file
/// under it raises: only the lines that ended before the failure, so neither a last line with no
/// line end nor one whose line end is a last `\r` still waiting to see whether a `\n` follows, and
/// never a record still open at the end. Takes the text. Returns the records, as `rows` does.
pub fn rows_before_failed_read(text: &str) -> CsvRows<'_> {
    let ended = match text.rfind(['\n', '\r']) {
        Some(end) if &text[end..] == "\r" => text[..end].rfind(['\n', '\r']).map_or("", |previous| &text[..=previous]),
        Some(end) => &text[..=end],
        None => "",
    };
    CsvRows { keeps_open_record: false, ..rows(ended) }
}

impl CsvRows<'_> {
    fn save_field(&mut self) {
        self.fields.push(std::mem::take(&mut self.field));
        self.field_length = 0;
    }

    fn add_char(&mut self, ch: char) -> Result<(), CsvError> {
        if self.field_length >= FIELD_LIMIT {
            return Err(CsvError(format!("field larger than field limit ({FIELD_LIMIT})")));
        }
        self.field.push(ch);
        self.field_length += 1;
        Ok(())
    }

    fn end_record_or_line(&mut self, input: Input) {
        self.save_field();
        self.state = if input == Input::LineEnd { State::StartRecord } else { State::EatLineEnd };
    }

    fn process(&mut self, input: Input) -> Result<(), CsvError> {
        let ends_line = matches!(input, Input::Char('\n' | '\r') | Input::LineEnd);
        if self.state == State::StartRecord {
            match input {
                Input::LineEnd => return Ok(()),
                _ if ends_line => {
                    self.state = State::EatLineEnd;
                    return Ok(());
                }
                Input::Char(_) => self.state = State::StartField,
            }
        }
        match self.state {
            State::StartRecord | State::StartField => match input {
                _ if ends_line => self.end_record_or_line(input),
                Input::Char('"') => self.state = State::InQuotedField,
                Input::Char(',') => self.save_field(),
                Input::Char(ch) => {
                    self.add_char(ch)?;
                    self.state = State::InField;
                }
                Input::LineEnd => {}
            },
            State::InField => match input {
                _ if ends_line => self.end_record_or_line(input),
                Input::Char(',') => {
                    self.save_field();
                    self.state = State::StartField;
                }
                Input::Char(ch) => self.add_char(ch)?,
                Input::LineEnd => {}
            },
            State::InQuotedField => match input {
                Input::LineEnd => {}
                Input::Char('"') => self.state = State::QuoteInQuotedField,
                Input::Char(ch) => self.add_char(ch)?,
            },
            State::QuoteInQuotedField => match input {
                Input::Char('"') => {
                    self.add_char('"')?;
                    self.state = State::InQuotedField;
                }
                Input::Char(',') => {
                    self.save_field();
                    self.state = State::StartField;
                }
                _ if ends_line => self.end_record_or_line(input),
                Input::Char(ch) => {
                    self.add_char(ch)?;
                    self.state = State::InField;
                }
                Input::LineEnd => {}
            },
            State::EatLineEnd => match input {
                Input::LineEnd => self.state = State::StartRecord,
                Input::Char('\n' | '\r') => {}
                Input::Char(_) => {
                    return Err(CsvError("new-line character seen in unquoted field - do you need to open the file with newline=''?".to_string()));
                }
            },
        }
        Ok(())
    }

    /// Feed the next line, its line end included, then the end of the line. Returns whether a line
    /// was left to feed, or the error a character raised.
    fn feed_line(&mut self) -> Result<bool, CsvError> {
        if self.chars.peek().is_none() {
            return Ok(false);
        }
        while let Some(ch) = self.chars.next() {
            self.process(Input::Char(ch))?;
            if ch == '\r' && self.chars.next_if_eq(&'\n').is_some() {
                self.process(Input::Char('\n'))?;
            }
            if ch == '\n' || ch == '\r' {
                break;
            }
        }
        self.process(Input::LineEnd)?;
        Ok(true)
    }
}

impl Iterator for CsvRows<'_> {
    type Item = Result<Vec<String>, CsvError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.fields.clear();
        self.field.clear();
        self.field_length = 0;
        self.state = State::StartRecord;
        loop {
            match self.feed_line() {
                Err(error) => {
                    self.chars = "".chars().peekable();
                    return Some(Err(error));
                }
                Ok(false) if self.keeps_open_record && (self.field_length != 0 || self.state == State::InQuotedField) => {
                    self.save_field();
                    return Some(Ok(std::mem::take(&mut self.fields)));
                }
                Ok(false) => return None,
                Ok(true) if self.state == State::StartRecord => return Some(Ok(std::mem::take(&mut self.fields))),
                Ok(true) => {}
            }
        }
    }
}
