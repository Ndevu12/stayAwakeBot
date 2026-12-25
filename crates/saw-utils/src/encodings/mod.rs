//! Text encodings: decoding UTF-8 and wide Unicode as main decodes them, text that may hold lone
//! surrogates and bytes kept as them, hex, backslash escapes, the Unicode character names they may hold, and the error text for
//! text past ASCII.

pub mod ascii;
pub mod base64;
pub mod character_names;
pub mod hex;
pub mod stray_bytes;
pub mod surrogate_escape;
pub mod surrogate_text;
pub mod unicode_escape;
pub mod url_safe_base64;
pub mod utf8;
pub mod wide_unicode;
