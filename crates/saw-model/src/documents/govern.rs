//! The `govern` document: what `saw govern prepare`, `apply`, `classify`, `verdict` and `restore`
//! print.
//!
//! An answer holds the fields saw wrote, in the order saw wrote them.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};

use saw_utils::json::document::Document;
use crate::documents::scan::{Finding, ScanDocument};
use saw_utils::json::ordered::Ordered;

/// The way through for an update.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Decision {
    /// An update saw held: let it in after review, or leave the folder unchanged.
    Held(HeldDecision),
    /// An update saw could not check: run it as typed, or leave the folder unchanged.
    Unchecked(UncheckedDecision),
    /// An update saw checked but cannot bring in: leave the folder unchanged.
    LeaveUnchanged(LeaveUnchangedDecision),
}

/// The way through an update saw held.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldDecision {
    pub choices: Vec<String>,
    pub let_in: Vec<String>,
    pub confirm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_to_confirm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub let_in_later: Option<Vec<String>>,
}

/// The way through an update saw could not check.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UncheckedDecision {
    pub choices: Vec<String>,
    pub scan_after: Vec<String>,
}

/// The way through an update saw checked but cannot bring in.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaveUnchangedDecision {
    pub choices: Vec<String>,
}

/// What git wrote to its output and its errors.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
}

/// How git ended a command it refused.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub exit: Option<i64>,
}

/// Where the open folder is after an apply that did not finish.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interrupted {
    pub matches: String,
}

/// One setting a command runs with.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub key: String,
    pub value: String,
}

/// How to run a command saw does not check: git's own options, the settings they give and the
/// environment variables to set.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunWith {
    pub arguments: Vec<String>,
    pub settings: Vec<Setting>,
    pub environment: Ordered<String>,
}

macro_rules! govern_fields {
    ($($variant:ident($value:ty) = $key:literal,)*) => {
        /// One field of a `govern` answer, named by the key saw writes it under.
        #[derive(Debug, Clone, PartialEq)]
        pub enum GovernField {
            $($variant($value),)*
        }

        pub const GOVERN_KEYS: &[&str] = &[$($key,)*];

        impl GovernField {
            /// Name the key this field is written under. Returns the key.
            pub fn key(&self) -> &'static str {
                match self {
                    $(GovernField::$variant(_) => $key,)*
                }
            }

            fn write_into<M: SerializeMap>(&self, map: &mut M) -> Result<(), M::Error> {
                match self {
                    $(GovernField::$variant(value) => map.serialize_entry($key, value),)*
                }
            }

            fn read_from<'de, A: MapAccess<'de>>(key: &str, map: &mut A) -> Result<Self, A::Error> {
                match key {
                    $($key => Ok(GovernField::$variant(map.next_value()?)),)*
                    other => Err(de::Error::unknown_field(other, GOVERN_KEYS)),
                }
            }
        }
    };
}

govern_fields! {
    SchemaVersion(u32) = "schema_version",
    Id(Document) = "id",
    Passthrough(bool) = "passthrough",
    Readable(bool) = "readable",
    Subcommand(Option<String>) = "subcommand",
    Folder(Option<String>) = "folder",
    BringsFiles(bool) = "brings_files",
    Checked(bool) = "checked",
    RunWith(RunWith) = "run_with",
    Scan(ScanDocument) = "scan",
    StateId(String) = "state_id",
    PreExisting(Vec<Finding>) = "pre_existing",
    Conflicts(Vec<String>) = "conflicts",
    NextSteps(Vec<String>) = "next_steps",
    Output(Output) = "output",
    Refused(Refusal) = "refused",
    Applied(bool) = "applied",
    Outcome(String) = "outcome",
    Matches(String) = "matches",
    Governed(String) = "governed",
    Code(String) = "code",
    Head(String) = "head",
    LetIn(String) = "let_in",
    Interrupted(Interrupted) = "interrupted",
    Restored(bool) = "restored",
    Commit(String) = "commit",
    Reason(String) = "reason",
    Decision(Decision) = "decision",
}

/// Every answer `saw govern` prints: its fields in the order saw wrote them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GovernDocument(pub Vec<GovernField>);

impl GovernDocument {
    /// Find the field written under a key. Takes the key. Returns the field, None when the answer
    /// does not carry it.
    pub fn field(&self, key: &str) -> Option<&GovernField> {
        self.0.iter().find(|field| field.key() == key)
    }
}

impl Serialize for GovernDocument {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for field in &self.0 {
            field.write_into(&mut map)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for GovernDocument {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = GovernDocument;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a govern answer")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields: Vec<GovernField> = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    if fields.iter().any(|field| field.key() == key) {
                        return Err(de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    fields.push(GovernField::read_from(&key, &mut map)?);
                }
                if !matches!(fields.first(), Some(GovernField::SchemaVersion(_))) {
                    return Err(de::Error::custom("a govern answer starts with its schema version"));
                }
                Ok(GovernDocument(fields))
            }
        }
        deserializer.deserialize_map(Fields)
    }
}
