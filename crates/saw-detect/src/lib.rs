//! Reads content and matches it against the signatures, and analyses code for concealed payloads and
//! wipes.

pub mod dependencies;
pub mod extensions;
pub mod lines;
pub mod matchers;
pub mod obfuscation;
pub mod signatures;
pub mod source_text;
pub mod taint;
pub mod tool_names;
pub mod write_sinks;
