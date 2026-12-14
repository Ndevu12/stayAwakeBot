//! Names a package the way every ecosystem shares: its type, its name and its version, and the
//! file that declared or locked it.

use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText, joined};

use crate::matchers::FilePath;

/// A package as `pkg:{type}/{name}@{version}`, its name written as its ecosystem writes it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Purl {
    pub ecosystem: String,
    pub name: SurrogateText,
    pub version: SurrogateText,
}

impl Purl {
    /// Build a package's identity. Takes its type, name and version. Returns it.
    pub fn new(ecosystem: &str, name: SurrogateText, version: SurrogateText) -> Purl {
        Purl { ecosystem: ecosystem.to_string(), name, version }
    }

    /// Write the package as `name@version`. Returns the text.
    pub fn coordinate(&self) -> SurrogateText {
        joined([self.name.view(), "@".into(), self.version.view()], "")
    }

    /// Write the package as `pkg:{type}/{name}@{version}`. Returns the text.
    pub fn spelled_out(&self) -> SurrogateText {
        joined([format!("pkg:{}/", self.ecosystem).as_str().into(), self.coordinate().view()], "")
    }
}

/// A package with the path, relative to the scanned folder, of the file that declared or locked it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedDependency {
    pub purl: Purl,
    pub source_path: FilePath,
}

impl ResolvedDependency {
    /// Return the bare file name of the declaring file, every byte kept. Returns it.
    pub fn source_name(&self) -> SurrogateStr<'_> {
        self.source_path.exact().view().after_last('/')
    }
}

