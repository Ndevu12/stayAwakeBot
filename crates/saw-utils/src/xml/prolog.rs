//! The parts of a document around its root element: the declaration, comments, processing
//! instructions and the document type with its entity declarations.

use super::builder::Builder;
use super::content::{content, start_tag};
use super::cursor::{malformed, Cursor, Step};

/// Read a whole document into a builder. Gives an error for a document that is not well-formed.
pub(super) fn document<'t>(text: &'t str, builder: &mut Builder<'t>) -> Step<()> {
    let cursor = &mut Cursor::new(text);
    declaration(cursor)?;
    misc(cursor, builder)?;
    cursor.skip_spaces();
    if cursor.starts_with(b"<!DOCTYPE") {
        document_type(cursor, builder)?;
        misc(cursor, builder)?;
    }
    cursor.skip_spaces();
    if cursor.byte().ok() == Some(b'<') && start_tag(cursor, builder)? {
        content(cursor, builder)?;
    }
    misc(cursor, builder)?;
    if !cursor.at_end() {
        return malformed("text after the root element");
    }
    Ok(())
}

/// Read the comments, processing instructions and white space here.
fn misc<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<()> {
    while !cursor.at_end() {
        cursor.skip_spaces();
        if cursor.starts_with(b"<!--") {
            comment(cursor, builder)?;
        } else if cursor.starts_with(b"<?") {
            processing_instruction(cursor, builder)?;
        } else {
            break;
        }
    }
    Ok(())
}

/// Check the XML declaration at the start, after any byte order mark, and step over it.
pub(super) fn declaration(cursor: &mut Cursor<'_>) -> Step<()> {
    if cursor.starts_with(&[0xEF, 0xBB, 0xBF]) {
        cursor.advance(3);
    }
    if !cursor.starts_with(b"<?xml ") {
        return Ok(());
    }
    fn spaces_or_end(cursor: &mut Cursor<'_>) -> Step<()> {
        if cursor.at_space() {
            cursor.skip_spaces();
        } else if !cursor.starts_with(b"?>") && !cursor.at_end() {
            return malformed("white space expected in the XML declaration");
        }
        Ok(())
    }
    cursor.advance(5);
    spaces_or_end(cursor)?;
    if !cursor.starts_with(b"version") {
        return malformed("the XML declaration names no version");
    }
    declaration_attribute(cursor)?;
    spaces_or_end(cursor)?;
    if cursor.starts_with(b"encoding") {
        declaration_attribute(cursor)?;
        spaces_or_end(cursor)?;
    }
    if cursor.starts_with(b"standalone") {
        declaration_attribute(cursor)?;
    }
    cursor.skip_spaces();
    cursor.expect_text(b"?>")
}

/// Step over one `name="value"` of the XML declaration.
fn declaration_attribute(cursor: &mut Cursor<'_>) -> Step<()> {
    cursor.qualified_name()?;
    cursor.equals()?;
    let quote = cursor.quote()?;
    cursor.skip_chars(|_, ch| ch != quote as char && ch != '<')?;
    cursor.expect_byte(quote)
}

/// Read a comment here.
pub(super) fn comment<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<()> {
    let start = cursor.pos();
    cursor.advance(4);
    let text = cursor.take_chars(|at, ch| !(ch == '-' && at.starts_with(b"-->")))?;
    cursor.expect_text(b"-->")?;
    if text.contains("--") || text.ends_with('-') {
        return malformed("a comment holds two hyphens in a row");
    }
    builder.comment(start..cursor.pos())
}

/// Read a processing instruction here.
pub(super) fn processing_instruction<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<()> {
    if cursor.starts_with(b"<?xml ") {
        return malformed("an XML declaration after the start");
    }
    let start = cursor.pos();
    cursor.advance(2);
    let target = cursor.name()?;
    if target.eq_ignore_ascii_case("xml") {
        return malformed("a processing instruction named xml");
    }
    cursor.skip_spaces();
    cursor.skip_chars(|at, ch| !(ch == '?' && at.starts_with(b"?>")))?;
    cursor.expect_text(b"?>")?;
    builder.processing_instruction(start..cursor.pos())
}

/// Read the document type here, with the entities its internal part declares.
fn document_type<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<()> {
    cursor.advance(9);
    cursor.expect_spaces()?;
    cursor.skip_name()?;
    cursor.skip_spaces();
    external_id(cursor)?;
    cursor.skip_spaces();
    let after = cursor.byte()?;
    if after != b'[' && after != b'>' {
        return malformed("'[' or '>' expected in the document type");
    }
    if after == b'>' {
        cursor.advance(1);
        return Ok(());
    }
    cursor.advance(1);
    while !cursor.at_end() {
        cursor.skip_spaces();
        if cursor.starts_with(b"<!ENTITY") {
            entity_declaration(cursor, builder)?;
        } else if cursor.starts_with(b"<!--") {
            comment(cursor, builder)?;
        } else if cursor.starts_with(b"<?") {
            processing_instruction(cursor, builder)?;
        } else if cursor.starts_with(b"]") {
            cursor.advance(1);
            cursor.skip_spaces();
            cursor.expect_byte(b'>')?;
            break;
        } else if cursor.starts_with(b"<!ELEMENT") || cursor.starts_with(b"<!ATTLIST") || cursor.starts_with(b"<!NOTATION") {
            cursor.skip_bytes(|byte| byte != b'>');
            if cursor.expect_byte(b'>').is_err() {
                return malformed("a declaration in the document type is not closed");
            }
        } else {
            return malformed("unknown text in the document type");
        }
    }
    Ok(())
}

/// Step over a `SYSTEM "uri"` or `PUBLIC "id" "uri"` here, and tell whether one was there.
fn external_id(cursor: &mut Cursor<'_>) -> Step<bool> {
    let public = cursor.starts_with(b"PUBLIC");
    if !public && !cursor.starts_with(b"SYSTEM") {
        return Ok(false);
    }
    cursor.advance(6);
    cursor.expect_spaces()?;
    let quote = cursor.quote()?;
    cursor.skip_bytes(|byte| byte != quote);
    cursor.expect_byte(quote)?;
    if public {
        cursor.expect_spaces()?;
        let quote = cursor.quote()?;
        cursor.skip_bytes(|byte| byte != quote);
        cursor.expect_byte(quote)?;
    }
    Ok(true)
}

/// Read an entity declaration here. A general entity with a quoted value goes to the builder.
fn entity_declaration<'t>(cursor: &mut Cursor<'t>, builder: &mut Builder<'t>) -> Step<()> {
    cursor.advance(8);
    cursor.expect_spaces()?;
    let general = !cursor.take_byte(b'%');
    if !general {
        cursor.expect_spaces()?;
    }
    let name = cursor.name()?;
    cursor.expect_spaces()?;
    match cursor.byte()? {
        b'"' | b'\'' => {
            let quote = cursor.quote()?;
            let value_start = cursor.pos();
            cursor.skip_bytes(|byte| byte != quote);
            let value = value_start..cursor.pos();
            cursor.expect_byte(quote)?;
            if general {
                builder.entity_declared(name, value);
            }
        }
        b'S' | b'P' => {
            if !external_id(cursor)? {
                return malformed("an external entity names neither SYSTEM nor PUBLIC");
            }
            if general {
                cursor.skip_spaces();
                if cursor.starts_with(b"NDATA") {
                    cursor.advance(5);
                    cursor.expect_spaces()?;
                    cursor.skip_name()?;
                }
            }
        }
        _ => return malformed("a quote, SYSTEM or PUBLIC expected in an entity declaration"),
    }
    cursor.skip_spaces();
    cursor.expect_byte(b'>')
}
