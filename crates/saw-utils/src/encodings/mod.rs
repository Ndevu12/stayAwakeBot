//! Text encodings: decoding UTF-8 and wide Unicode as main decodes them, text that may hold lone
//! surrogates, and the error text for text past ASCII.

pub mod ascii;
pub mod surrogate_text;
pub mod utf8;
pub mod wide_unicode;
