//! Reads YAML exactly as main's loader, PyYAML 6.0.3's `safe_load`, reads it: the same values of
//! the same types, the same documents refused, and the same error text.

mod composer;
mod constructor;
mod error;
mod nodes;
mod parser;
mod reader;
mod resolver;
mod scanner;
mod text;
mod tokens;

use crate::data_value::Value;

pub use composer::MAX_NESTING;
pub use constructor::{MAX_MERGE_CHAIN, MAX_VALUE_CHAIN};
pub use error::{PythonException, YamlError};

use composer::Composer;
use constructor::Constructor;
use parser::Parser;
use reader::Reader;
use scanner::Scanner;

/// Open a text for composing. Takes the text. Returns the composer, or the error for a character
/// YAML does not allow.
fn composer(text: &str) -> Result<Composer, YamlError> {
    Ok(Composer::new(Parser::new(Scanner::new(Reader::new(text)?))))
}

/// Load the one document of a YAML text as `yaml.safe_load` does. Takes the text. Returns the
/// value, Null for an empty stream, or the error main's loader raises.
pub fn load(text: &str) -> Result<Value, YamlError> {
    let mut composer = composer(text)?;
    let Some(root) = composer.single_document()? else { return Ok(Value::Null) };
    Constructor::new(&composer.nodes, composer.source()).construct_document(root)
}

/// Load every document of a YAML text as `yaml.safe_load_all` does. Takes the text. Returns the
/// values in order, or the error main's loader raises.
pub fn load_all(text: &str) -> Result<Vec<Value>, YamlError> {
    let mut composer = composer(text)?;
    let mut documents = Vec::new();
    while let Some(root) = composer.next_document()? {
        documents.push(Constructor::new(&composer.nodes, composer.source()).construct_document(root)?);
    }
    Ok(documents)
}
