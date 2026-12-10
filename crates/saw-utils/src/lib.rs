//! The pure helpers every saw crate shares: character and number rules, text encodings, the data
//! value readers return, the JSON, JSON-with-comments, TOML and YAML readers and writer, the pattern
//! engine, and the reading of command lines.

pub mod characters;
pub mod data_value;
pub mod encodings;
pub mod invocation;
pub mod json;
pub mod jsonc;
pub mod numbers;
pub mod patterns;
pub mod read_error;
pub mod shell_words;
pub mod text_forms;
pub mod toml;
pub mod yaml;
