//! Splits markup into tags, text, comments and declarations the way Python 3.14's
//! `html.parser.HTMLParser` does for text fed whole and then closed, its character references
//! converted.

mod tags;

use saw_utils::characters::is_space;
use saw_utils::html_text::unescape;

use tags::{attribute_end, tag_end, tag_name};

/// A handler refused a token, which stops the reading.
#[derive(Debug)]
pub struct HandlerStopped;

/// What the tokenizer reports, one call per token, named after `HTMLParser`'s handlers.
pub trait TokenHandler {
    /// Take a start tag's lowered name.
    fn start_tag(&mut self, tag: &str) -> Result<(), HandlerStopped>;
    /// Take an end tag's lowered name.
    fn end_tag(&mut self, tag: &str) -> Result<(), HandlerStopped>;
    /// Take a run of text.
    fn data(&mut self, text: &str);
    /// Take a comment's text.
    fn comment(&mut self, text: &str);
    /// Take a marked section's text, `CDATA[` first.
    fn unknown_declaration(&mut self, text: &str);
    /// Take a declaration's text.
    fn declaration(&mut self, text: &str);
    /// Take a processing instruction's text.
    fn processing_instruction(&mut self, text: &str);
}

/// Elements whose text runs raw up to their end tag.
const RAW_TEXT_ELEMENTS: [&str; 6] = ["script", "style", "xmp", "iframe", "noembed", "noframes"];
/// Elements whose text runs up to their end tag with its character references converted.
const ESCAPABLE_TEXT_ELEMENTS: [&str; 2] = ["textarea", "title"];

/// The element whose text runs up to its end tag, and whether that text converts references.
struct TextElement {
    name: String,
    escapable: bool,
}

struct Tokenizer<'a, 'h> {
    text: &'a str,
    handler: &'h mut dyn TokenHandler,
    text_element: Option<TextElement>,
}

/// Feed a whole text to the tokenizer and close it. Takes the text and the handler. Returns
/// whether every token was taken.
pub fn tokenize(text: &str, handler: &mut dyn TokenHandler) -> Result<(), HandlerStopped> {
    Tokenizer { text, handler, text_element: None }.run()
}

fn starts_tag_name(text: &str, at: usize) -> bool {
    text.as_bytes().get(at).is_some_and(u8::is_ascii_alphabetic)
}

fn find_from(text: &str, at: usize, wanted: &str) -> Option<usize> {
    text.get(at..)?.find(wanted).map(|found| at + found)
}

impl Tokenizer<'_, '_> {
    fn escapable(&self) -> bool {
        self.text_element.as_ref().is_none_or(|element| element.escapable)
    }

    fn give_text(&mut self, run: &str) {
        if self.escapable() { self.handler.data(&unescape(run)) } else { self.handler.data(run) }
    }

    /// Find where the open text element's end tag starts. Takes the element and the place to
    /// search from. Returns the place, or None.
    fn text_element_end(&self, element: &TextElement, at: usize) -> Option<usize> {
        if element.name == "plaintext" {
            return Some(self.text.len());
        }
        let bytes = self.text.as_bytes();
        let mut from = at;
        while let Some(found) = find_from(self.text, from, "</") {
            let name_end = found + 2 + element.name.len();
            let named = bytes.get(found + 2..name_end).is_some_and(|name| name.eq_ignore_ascii_case(element.name.as_bytes()));
            if named && bytes.get(name_end).is_some_and(|byte| b"\t\n\r\x0c />".contains(byte)) {
                return Some(found);
            }
            from = found + 1;
        }
        None
    }

    fn run(mut self) -> Result<(), HandlerStopped> {
        let length = self.text.len();
        let mut at = 0;
        while at < length {
            let next = match &self.text_element {
                None => find_from(self.text, at, "<").unwrap_or(length),
                Some(element) => match self.text_element_end(element, at) {
                    Some(found) => found,
                    None => break,
                },
            };
            if at < next {
                self.give_text(&self.text[at..next]);
            }
            at = next;
            if at == length {
                break;
            }
            at = match self.markup(at)? {
                Some(end) => end,
                None => {
                    self.unfinished(at);
                    length
                }
            };
        }
        if at < length {
            self.give_text(&self.text[at..]);
        }
        Ok(())
    }

    /// Read the markup that opens at a `<`. Returns where it ends, or None when it does not end.
    fn markup(&mut self, at: usize) -> Result<Option<usize>, HandlerStopped> {
        let rest = &self.text[at..];
        Ok(if starts_tag_name(self.text, at + 1) {
            self.start_tag(at)?
        } else if rest.starts_with("</") {
            self.end_tag(at)?
        } else if rest.starts_with("<!--") {
            self.comment(at)
        } else if rest.starts_with("<?") {
            find_from(self.text, at + 2, ">").map(|end| {
                self.handler.processing_instruction(&self.text[at + 2..end]);
                end + 1
            })
        } else if rest.starts_with("<!") {
            self.declaration(at)
        } else {
            self.handler.data("<");
            Some(at + 1)
        })
    }

    fn start_tag(&mut self, at: usize) -> Result<Option<usize>, HandlerStopped> {
        let end = tag_end(self.text, at + 1);
        if self.text.as_bytes()[end - 1] != b'>' {
            return Ok(None);
        }
        let (tag, mut place) = tag_name(self.text, at + 1);
        while place < end {
            match attribute_end(self.text, place) {
                Some(next) => place = next,
                None => break,
            }
        }
        let closing = self.text.get(place..end).unwrap_or("").trim_matches(is_space);
        if closing != ">" && closing != "/>" {
            self.handler.data(&self.text[at..end]);
            return Ok(Some(end));
        }
        self.handler.start_tag(&tag)?;
        if closing == "/>" {
            self.handler.end_tag(&tag)?;
        } else if RAW_TEXT_ELEMENTS.contains(&tag.as_str()) || tag == "plaintext" {
            self.text_element = Some(TextElement { name: tag, escapable: false });
        } else if ESCAPABLE_TEXT_ELEMENTS.contains(&tag.as_str()) {
            self.text_element = Some(TextElement { name: tag, escapable: true });
        }
        Ok(Some(end))
    }

    fn end_tag(&mut self, at: usize) -> Result<Option<usize>, HandlerStopped> {
        if find_from(self.text, at + 2, ">").is_none() {
            return Ok(None);
        }
        if !starts_tag_name(self.text, at + 2) {
            if self.text.as_bytes().get(at + 2) == Some(&b'>') {
                return Ok(Some(at + 3));
            }
            return Ok(self.bogus_comment(at));
        }
        let end = tag_end(self.text, at + 2);
        if self.text.as_bytes()[end - 1] != b'>' {
            return Ok(None);
        }
        let (tag, _) = tag_name(self.text, at + 2);
        self.handler.end_tag(&tag)?;
        self.text_element = None;
        Ok(Some(end))
    }

    fn comment(&mut self, at: usize) -> Option<usize> {
        let rest = &self.text[at + 4..];
        let (start, end) = if rest.starts_with('>') {
            (at + 4, at + 5)
        } else if rest.starts_with("->") {
            (at + 4, at + 6)
        } else {
            let mut from = at + 4;
            loop {
                let found = find_from(self.text, from, "--")?;
                let after = &self.text[found + 2..];
                if after.starts_with('>') {
                    break (found, found + 3);
                }
                if after.starts_with("!>") {
                    break (found, found + 4);
                }
                from = found + 1;
            }
        };
        self.handler.comment(&self.text[at + 4..start]);
        Some(end)
    }

    fn bogus_comment(&mut self, at: usize) -> Option<usize> {
        let end = find_from(self.text, at + 2, ">")?;
        self.handler.comment(&self.text[at + 2..end]);
        Some(end + 1)
    }

    fn declaration(&mut self, at: usize) -> Option<usize> {
        let rest = &self.text[at..];
        if rest.starts_with("<![CDATA[") {
            let end = find_from(self.text, at + 9, "]]>")?;
            self.handler.unknown_declaration(&self.text[at + 3..end]);
            Some(end + 3)
        } else if is_doctype(rest) {
            let end = find_from(self.text, at + 9, ">")?;
            self.handler.declaration(&self.text[at + 2..end]);
            Some(end + 1)
        } else {
            self.bogus_comment(at)
        }
    }

    /// Report the markup at a `<` that runs to the end of the text unclosed, as `HTMLParser`
    /// does on closing.
    fn unfinished(&mut self, at: usize) {
        let text = self.text;
        let rest = &text[at..];
        if starts_tag_name(text, at + 1) {
            return;
        }
        if rest.starts_with("</") {
            if at + 2 == text.len() {
                self.handler.data("</");
            } else if !starts_tag_name(text, at + 2) {
                self.handler.comment(&text[at + 2..]);
            }
        } else if rest.starts_with("<!--") {
            let body = &text[at + 4..];
            let cut = ["--!", "--", "-"].iter().find(|suffix| body.ends_with(*suffix)).map_or(0, |suffix| suffix.len());
            self.handler.comment(&body[..body.len() - cut]);
        } else if rest.starts_with("<![CDATA[") {
            self.handler.unknown_declaration(&text[at + 3..]);
        } else if is_doctype(rest) {
            self.handler.declaration(&text[at + 2..]);
        } else if rest.starts_with("<!") {
            self.handler.comment(&text[at + 2..]);
        } else if rest.starts_with("<?") {
            self.handler.processing_instruction(&text[at + 2..]);
        }
    }
}

fn is_doctype(text: &str) -> bool {
    text.as_bytes().get(..9).is_some_and(|start| start.eq_ignore_ascii_case(b"<!doctype"))
}
