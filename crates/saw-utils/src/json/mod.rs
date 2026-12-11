//! JSON: the reader, the writer, documents that keep their key order, quoted JSON strings, and text
//! that may hold a lone surrogate written as JSON.

pub mod document;
pub mod ordered;
pub mod reading;
pub mod quoting;
pub mod surrogate_text;
pub mod value_writing;
pub mod writing;
