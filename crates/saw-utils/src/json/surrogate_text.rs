//! Writes text that may hold a lone surrogate as main's JSON library writes the string.

use serde::ser::{Error, Serialize, Serializer};
use serde_json::value::RawValue;

use crate::encodings::surrogate_text::SurrogateText;
use crate::json::quoting::quoted_code_points;

/// A lone surrogate is written `\uXXXX`, as main's JSON library writes it; every other character
/// is written as any other string's. The writer in `json::writing` escapes the characters past
/// ASCII of such a string when its style asks it to.
impl Serialize for SurrogateText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.holds_lone_surrogate() {
            return serializer.serialize_str(&self.with_surrogates_replaced());
        }
        let written = RawValue::from_string(quoted_code_points(&self.code_points(), false)).map_err(S::Error::custom)?;
        written.serialize(serializer)
    }
}
