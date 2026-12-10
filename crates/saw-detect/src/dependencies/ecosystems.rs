//! Maps each package type to the name the OSV advisory database gives its ecosystem, and back.

use saw_utils::characters::lowercase_text;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::text::{before_first, lowered};

/// Each package type and the OSV name of its ecosystem.
pub const PURL_TO_OSV: [(&str, &str); 9] = [
    ("npm", "npm"),
    ("pypi", "PyPI"),
    ("cargo", "crates.io"),
    ("golang", "Go"),
    ("gem", "RubyGems"),
    ("composer", "Packagist"),
    ("nuget", "NuGet"),
    ("maven", "Maven"),
    ("pub", "Pub"),
];

/// Map an OSV ecosystem name, or a package type, to the package type, as main's
/// `canonical_ecosystem` does. Takes the name. Returns the package type, or the name lowered and cut
/// at its first `:` when no package type has it.
pub fn canonical_ecosystem(name: &SurrogateText) -> SurrogateText {
    let key = before_first(&lowered(name), ':');
    let package_type = key.as_str().and_then(|key| PURL_TO_OSV.iter().find(|(_, osv)| lowercase_text(osv) == key));
    package_type.map_or(key, |(purl, _)| SurrogateText::Text((*purl).to_string()))
}
