//! The pure helpers every saw crate shares: the narrow ZIP archive reader, character and number
//! rules, text encodings, the data value readers return, the CSV, JSON, JSON-with-comments, TOML
//! and YAML readers and writer, the pattern engine, the reading of command lines, the rules of
//! POSIX paths, the environment variables a path names, the form git compares a path in, a GitHub
//! workflow's triggers and jobs, a program's output read as text, and text made safe to print.

pub mod archive;
pub mod characters;
pub mod compression;
pub mod csv;
pub mod data_value;
pub mod digests;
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
