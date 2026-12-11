//! Reads content and matches it against the signatures, and analyses code for concealed payloads and
//! wipes.

pub mod dependencies;
pub mod extensions;
pub mod github_workflow;
pub mod lines;
pub mod matchers;
pub mod obfuscation;
pub mod signatures;
pub mod source_text;
pub mod taint;
pub mod write_sinks;
