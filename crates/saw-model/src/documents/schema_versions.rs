//! The JSON documents saw prints and the schema version each one is written in. A document's name
//! is the command that prints it, its words joined by `-`.

use crate::documents::audit::AUDIT_SCHEMA_VERSION;
use crate::documents::scan::SCAN_SCHEMA_VERSION;
use crate::events::ask::ASK_SCHEMA_VERSION;

/// Each document by name with its schema version, in the order `saw capabilities` lists them.
pub const SCHEMA_VERSION_OF_EACH_DOCUMENT: [(&str, u32); 10] = [
    ("scan", SCAN_SCHEMA_VERSION),
    ("fix", 1),
    ("doctor", 1),
    ("auth-status", 1),
    ("guard-drift", 1),
    ("audit", AUDIT_SCHEMA_VERSION),
    ("hook-status", 1),
    ("capabilities", 1),
    ("govern", 1),
    ("watch-status", 1),
];

/// The name of the questions `saw fix --ask=jsonl` writes, listed beside the documents.
pub const FIX_ASK_DOCUMENT: &str = "fix-ask";

/// The schema version of the questions `saw fix --ask=jsonl` writes.
pub const FIX_ASK_SCHEMA_VERSION: u32 = ASK_SCHEMA_VERSION;

/// Name the command words that print a document, `auth-status` giving `auth` then `status`.
pub fn command_of(document: &str) -> Vec<&str> {
    document.split('-').collect()
}

/// Find the schema version a document is written in, none for a name saw prints no document by.
pub fn schema_version_of(document: &str) -> Option<u32> {
    SCHEMA_VERSION_OF_EACH_DOCUMENT.iter().find(|(name, _)| *name == document).map(|(_, version)| *version)
}
