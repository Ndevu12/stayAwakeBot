//! The tables saw's git stand-in reads, which saw reads too: the subcommands and global options it
//! reads as bringing no files, what such a command may still name, and gh's commands that bring files.

use std::collections::HashMap;
use std::sync::OnceLock;

use saw_utils::json::reading::loads;

const TABLES: &str = include_str!("../../../../src/stayawake/lib/data/git_runs_directly.json");

/// Give one of the stand-in's tables by its name. Panics when the shipped tables cannot be read.
pub fn table(name: &str) -> &'static [&'static str] {
    static READ: OnceLock<HashMap<String, Vec<&'static str>>> = OnceLock::new();
    let tables = READ.get_or_init(|| {
        let parsed = loads(TABLES).expect("saw's git tables");
        let entries = parsed.as_map().expect("saw's git tables name each table");
        entries
            .iter()
            .map(|(name, words)| {
                let words = words.as_list().map(|list| list.iter().filter_map(|word| word.as_text().map(leaked)).collect()).unwrap_or_default();
                (name.as_text().unwrap_or_default().to_string(), words)
            })
            .collect()
    });
    tables.get(name).map(Vec::as_slice).unwrap_or_else(|| panic!("saw's git tables have no {name}"))
}

fn leaked(word: &str) -> &'static str {
    Box::leak(word.to_string().into_boxed_str())
}
