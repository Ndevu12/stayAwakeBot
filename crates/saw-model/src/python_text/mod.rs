//! Python's rules for text, built once for every crate that must read text as Python reads it.

pub mod ascii;
pub mod characters;
pub mod exception;
pub mod numbers;
pub mod utf8;
