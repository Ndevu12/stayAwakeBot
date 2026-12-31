//! The options of a `RUN --mount=…` flag: its type and its comma-separated settings.

use crate::csv::rows;

/// Holds one `--mount`: its type in lower case, `bind` when none is written, and its settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub kind: String,
    pub options: Vec<MountOption>,
}

/// Holds one mount setting: its key in lower case and its value, none for a bare key such as `ro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountOption {
    pub key: String,
    pub value: Option<String>,
}

impl Mount {
    /// Gives the value of the last setting with this key.
    pub fn option(&self, key: &str) -> Option<&str> {
        self.options.iter().rev().find(|option| option.key == key).and_then(|option| option.value.as_deref())
    }
}

/// Reads a `--mount` value. Gives the mount, or none when its fields do not read.
pub(crate) fn mount_from(value: &str) -> Option<Mount> {
    let fields = rows(value).next().unwrap_or(Ok(Vec::new())).ok()?;
    let mut kind = String::from("bind");
    let mut options = Vec::new();
    for field in fields {
        let (key, value) = match field.split_once('=') {
            Some((key, value)) => (key.to_ascii_lowercase(), Some(value.to_string())),
            None => (field.to_ascii_lowercase(), None),
        };
        if key == "type"
            && let Some(written) = &value
        {
            kind = written.to_ascii_lowercase();
        }
        options.push(MountOption { key, value });
    }
    Some(Mount { kind, options })
}
