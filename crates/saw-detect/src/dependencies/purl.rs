//! Names a package the way every ecosystem shares: its type, its name and its version, and the
//! file that declared or locked it.

use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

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
        joined(&[&self.name, &SurrogateText::Text("@".to_string()), &self.version])
    }

    /// Write the package as `pkg:{type}/{name}@{version}`. Returns the text.
    pub fn spelled_out(&self) -> SurrogateText {
        joined(&[&SurrogateText::Text(format!("pkg:{}/", self.ecosystem)), &self.coordinate()])
    }
}

/// A package with the path, relative to the scanned folder, of the file that declared or locked it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedDependency {
    pub purl: Purl,
    pub source_path: String,
}

impl ResolvedDependency {
    /// Return the bare file name of the declaring file. Returns it.
    pub fn source_name(&self) -> &str {
        self.source_path.rsplit('/').next().unwrap_or_default()
    }
}

fn joined(pieces: &[&SurrogateText]) -> SurrogateText {
    let mut built = SurrogateTextBuilder::default();
    for piece in pieces {
        match piece {
            SurrogateText::Text(text) => built.push_str(text),
            SurrogateText::CodePoints(points) => points.iter().for_each(|point| built.push_code_point(*point)),
        }
    }
    built.finish()
}
