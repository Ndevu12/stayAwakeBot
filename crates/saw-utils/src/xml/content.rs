//! The content of an element: tags, text, CDATA sections, comments and processing instructions,
//! nested elements read with a depth count in place of recursion.

use super::builder::Builder;
use super::chars::is_document_text;
use super::cursor::{malformed, Cursor, Step};
use super::prolog::{comment, processing_instruction};

/// How a tag ends an element: open, closed by an end tag with its prefix and name, or empty.
#[derive(Clone, Copy)]
pub(super) enum TagEnd<'t> {
    Open,
    Close(&'t str, &'t str),
    Empty,
}

/// Read a start tag or an empty-element tag here, and tell whether the element stays open.
pub(super) fn start_tag<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<bool> {
    let start = cursor.pos();
    cursor.advance(1);
    let (prefix, local) = cursor.qualified_name()?;
    builder.element_start(prefix, local, start)?;
    while !cursor.at_end() {
        let spaced = cursor.at_space();
        cursor.skip_spaces();
        let start = cursor.pos();
        match cursor.byte()? {
            b'/' => {
                cursor.advance(1);
                cursor.expect_byte(b'>')?;
                builder.element_end(TagEnd::Empty, start..cursor.pos())?;
                return Ok(false);
            }
            b'>' => {
                cursor.advance(1);
                builder.element_end(TagEnd::Open, start..cursor.pos())?;
                return Ok(true);
            }
            _ => {
                if !spaced {
                    cursor.expect_spaces()?;
                }
                let (prefix, local) = cursor.qualified_name()?;
                cursor.equals()?;
                let quote = cursor.quote()?;
                let value_start = cursor.pos();
                cursor.advance_to_either(quote, b'<')?;
                if !is_document_text(cursor.slice_from(value_start)) {
                    return malformed("a character no XML document may hold");
                }
                let value = value_start..cursor.pos();
                cursor.expect_byte(quote)?;
                builder.attribute(prefix, local, value)?;
            }
        }
    }
    Ok(false)
}

/// Read an element's content here, up to the end tag that closes it or the end of the range.
pub(super) fn content<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<()> {
    let mut depth: u32 = 0;
    while !cursor.at_end() {
        if cursor.byte()? != b'<' {
            text(cursor, builder)?;
            continue;
        }
        match cursor.next_byte() {
            Ok(b'!') if cursor.starts_with(b"<!--") => comment(cursor, builder)?,
            Ok(b'!') if cursor.starts_with(b"<![CDATA[") => cdata(cursor, builder)?,
            Ok(b'!') => return malformed("unknown text in an element"),
            Ok(b'?') => processing_instruction(cursor, builder)?,
            Ok(b'/') => {
                end_tag(cursor, builder)?;
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            Ok(_) => {
                if start_tag(cursor, builder)? {
                    depth = depth.checked_add(1).ok_or(super::XmlError::NotWellFormed("elements nested too deep"))?;
                }
            }
            Err(_) => return malformed("unknown text in an element"),
        }
    }
    Ok(())
}

/// Read a CDATA section here.
fn cdata<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<()> {
    let start = cursor.pos();
    cursor.advance(9);
    let text = cursor.take_chars(|at, ch| !(ch == ']' && at.starts_with(b"]]>")))?;
    cursor.expect_text(b"]]>")?;
    builder.cdata(text, start..cursor.pos())
}

/// Read an end tag here.
fn end_tag<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<()> {
    let start = cursor.pos();
    cursor.advance(2);
    let (prefix, local) = cursor.qualified_name()?;
    cursor.skip_spaces();
    cursor.expect_byte(b'>')?;
    builder.element_end(TagEnd::Close(prefix, local), start..cursor.pos())
}

/// Read the text here, up to the next tag.
fn text<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<()> {
    let start = cursor.pos();
    let text = cursor.take_chars(|_, ch| ch != '<')?;
    if text.contains('>') && text.contains("]]>") {
        return malformed("']]>' in text");
    }
    builder.text(text, start..cursor.pos())
}
