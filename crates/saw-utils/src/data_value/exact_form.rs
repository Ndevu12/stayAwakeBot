//! Writes a value as bytes that identify it exactly: two values that differ in anything a reader
//! can see, their kinds, their content or the order of their members, never write the same bytes.

use super::{Element, Shared, Value};

type Open = Vec<(u8, (usize, usize))>;

impl Value {
    /// Write the value's exact form. Takes the buffer to write into. Every part is tagged and its
    /// length given, members are written in the order they are held, and a list, map or set met
    /// again inside itself is written as a reference to the one that holds it.
    pub fn write_exact_form(&self, out: &mut Vec<u8>) {
        write(self, &mut Vec::new(), out);
    }
}

fn write(value: &Value, open: &mut Open, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.push(b'N'),
        Value::Bool(on) => out.extend_from_slice(&[b'B', u8::from(*on)]),
        Value::Integer(number) => text(b'I', &number.to_string(), out),
        Value::UnboundedInteger(_) => text(b'J', &value.repr_text(), out),
        Value::Float(number) => {
            out.push(b'F');
            out.extend_from_slice(&number.to_bits().to_be_bytes());
        }
        Value::Text(words) => text(b'T', words, out),
        Value::TextWithSurrogates(points) => {
            out.push(b'U');
            length(points.len(), out);
            points.iter().for_each(|point| out.extend_from_slice(&point.to_be_bytes()));
        }
        Value::Bytes(bytes) => {
            out.push(b'Y');
            length(bytes.len(), out);
            out.extend_from_slice(bytes);
        }
        Value::Date(date) => text(b'D', &date.repr_text(), out),
        Value::DateTime(moment) => text(b'E', &moment.repr_text(), out),
        Value::Time(time) => text(b'H', &time.repr_text(), out),
        Value::Uid(number) => text(b'K', &number.to_string(), out),
        Value::Pair(pair) => {
            out.push(b'P');
            write(&pair.0, open, out);
            write(&pair.1, open, out);
        }
        Value::List(items) => members(b'L', items, open, out, |item, open, out| write(item, open, out)),
        Value::Set(items) => members(b'S', items, open, out, |item, open, out| write(item, open, out)),
        Value::Map(entries) => members(b'M', entries, open, out, |(key, value), open, out| {
            write(key, open, out);
            write(value, open, out);
        }),
    }
}

fn members<E: Element>(tag: u8, items: &Shared<E>, open: &mut Open, out: &mut Vec<u8>, each: impl Fn(&E, &mut Open, &mut Vec<u8>)) {
    let identity = (tag, items.identity());
    if let Some(at) = open.iter().rposition(|held| *held == identity) {
        out.push(b'R');
        length(open.len() - at, out);
        return;
    }
    out.push(tag);
    length(items.iter().count(), out);
    open.push(identity);
    items.iter().for_each(|item| each(&item, open, out));
    open.pop();
}

fn text(tag: u8, words: &str, out: &mut Vec<u8>) {
    out.push(tag);
    length(words.len(), out);
    out.extend_from_slice(words.as_bytes());
}

fn length(count: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&(count as u64).to_be_bytes());
}
