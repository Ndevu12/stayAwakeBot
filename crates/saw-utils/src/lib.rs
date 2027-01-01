//! The pure helpers every saw crate shares: readers and writers for archives, data formats and
//! Dockerfiles, text, number, path and command-line rules, the pattern engine, and safe printing.

pub mod archive;
pub mod characters;
pub mod compression;
pub mod csv;
pub mod data_value;
pub mod digests;
pub mod dockerfile;
pub mod encodings;
pub mod git_paths;
pub mod github_workflow;
pub mod html_text;
pub mod invocation;
pub mod json;
pub mod jsonc;
pub mod line_matching;
pub mod local_time;
pub mod numbers;
pub mod path_variables;
pub mod pathsafe;
pub mod patterns;
pub mod plist;
pub mod posix_paths;
pub mod program_text;
pub mod read_error;
pub mod rfc3339;
pub mod safe_text;
pub mod shell_words;
pub mod text_forms;
pub mod toml;
pub mod windows_paths;
pub mod xml;
pub mod yaml;
