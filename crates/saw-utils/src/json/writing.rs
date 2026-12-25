//! Writes JSON in Python's `json.dumps` layouts.

use std::io;

use serde::Serialize;
use serde_json::ser::{CharEscape, Formatter, Serializer};

use super::quoting::push_escaped;
use crate::text_forms::float_text;

/// How a document is laid out, as the arguments of Python's `json.dumps` name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    /// Spaces per level, or `None` for one line.
    pub indent: Option<usize>,
    /// `separators=(",", ":")`.
    pub compact_separators: bool,
    /// Every character outside printable ASCII written as `\uXXXX`.
    pub ensure_ascii: bool,
}

impl Style {
    /// `json.dumps(value)`.
    pub const LINE: Style = Style { indent: None, compact_separators: false, ensure_ascii: true };
    /// `json.dumps(value, indent=2)`.
    pub const INDENTED: Style = Style { indent: Some(2), compact_separators: false, ensure_ascii: true };
    /// `json.dumps(value, separators=(",", ":"))`.
    pub const COMPACT: Style = Style { indent: None, compact_separators: true, ensure_ascii: true };
    /// `json.dumps(value, ensure_ascii=False)`.
    pub const LINE_KEEPING_NON_ASCII: Style = Style { indent: None, compact_separators: false, ensure_ascii: false };
}

/// Write a value as JSON. Takes the value and the style. Returns the text, without a final newline.
pub fn to_string<T: Serialize + ?Sized>(value: &T, style: Style) -> Result<String, serde_json::Error> {
    let mut out = Vec::new();
    let mut serializer = Serializer::with_formatter(&mut out, DumpsFormatter::new(style));
    value.serialize(&mut serializer)?;
    Ok(String::from_utf8(out).expect("the writer writes UTF-8"))
}

/// Write a float as main's JSON library writes it: non-finite values as `NaN`, `Infinity` and
/// `-Infinity`, every other value as Python's `repr` writes it. Takes the float. Returns the text.
pub fn json_float_text(value: f64) -> String {
    match value {
        value if value.is_nan() => "NaN".to_string(),
        f64::INFINITY => "Infinity".to_string(),
        f64::NEG_INFINITY => "-Infinity".to_string(),
        value => float_text(value),
    }
}

struct DumpsFormatter {
    style: Style,
    level: usize,
    has_value: bool,
}

impl DumpsFormatter {
    fn new(style: Style) -> Self {
        DumpsFormatter { style, level: 0, has_value: false }
    }

    fn item_separator(&self) -> &'static [u8] {
        if self.style.indent.is_some() || self.style.compact_separators { b"," } else { b", " }
    }

    fn newline<W: ?Sized + io::Write>(&self, writer: &mut W) -> io::Result<()> {
        if let Some(width) = self.style.indent {
            writer.write_all(b"\n")?;
            writer.write_all(" ".repeat(width * self.level).as_bytes())?;
        }
        Ok(())
    }

    fn open<W: ?Sized + io::Write>(&mut self, writer: &mut W, bracket: &[u8]) -> io::Result<()> {
        self.level += 1;
        self.has_value = false;
        writer.write_all(bracket)
    }

    fn close<W: ?Sized + io::Write>(&mut self, writer: &mut W, bracket: &[u8]) -> io::Result<()> {
        self.level -= 1;
        if self.has_value {
            self.newline(writer)?;
        }
        writer.write_all(bracket)
    }

    fn element<W: ?Sized + io::Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        if !first {
            writer.write_all(self.item_separator())?;
        }
        self.newline(writer)
    }
}

impl Formatter for DumpsFormatter {
    fn write_f64<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        writer.write_all(json_float_text(value).as_bytes())
    }

    fn write_f32<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f32) -> io::Result<()> {
        self.write_f64(writer, f64::from(value))
    }

    fn write_string_fragment<W: ?Sized + io::Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
        let mut written = String::with_capacity(fragment.len());
        for ch in fragment.chars() {
            push_escaped(&mut written, ch, self.style.ensure_ascii);
        }
        writer.write_all(written.as_bytes())
    }

    fn write_char_escape<W: ?Sized + io::Write>(&mut self, writer: &mut W, escape: CharEscape) -> io::Result<()> {
        let ch = match escape {
            CharEscape::Quote => '"',
            CharEscape::ReverseSolidus => '\\',
            CharEscape::Solidus => '/',
            CharEscape::Backspace => '\x08',
            CharEscape::FormFeed => '\x0c',
            CharEscape::LineFeed => '\n',
            CharEscape::CarriageReturn => '\r',
            CharEscape::Tab => '\t',
            CharEscape::AsciiControl(byte) => char::from(byte),
        };
        let mut written = String::new();
        push_escaped(&mut written, ch, self.style.ensure_ascii);
        writer.write_all(written.as_bytes())
    }

    /// Write a fragment already written as JSON, the only one being text that holds a lone
    /// surrogate, with each character past ASCII escaped when the style asks for it.
    fn write_raw_fragment<W: ?Sized + io::Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
        if !self.style.ensure_ascii {
            return writer.write_all(fragment.as_bytes());
        }
        let mut written = String::with_capacity(fragment.len());
        for ch in fragment.chars() {
            if u32::from(ch) < 0x7f { written.push(ch) } else { push_escaped(&mut written, ch, true) }
        }
        writer.write_all(written.as_bytes())
    }

    fn begin_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.open(writer, b"[")
    }

    fn end_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.close(writer, b"]")
    }

    fn begin_array_value<W: ?Sized + io::Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        self.element(writer, first)
    }

    fn end_array_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }

    fn begin_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.open(writer, b"{")
    }

    fn end_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.close(writer, b"}")
    }

    fn begin_object_key<W: ?Sized + io::Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        self.element(writer, first)
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(if self.style.compact_separators { b":" } else { b": " })
    }

    fn end_object_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }
}
