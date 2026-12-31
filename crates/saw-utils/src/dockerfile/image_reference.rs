//! An image reference as `FROM` writes it: `name[:tag][@digest]`, a registry port kept in the name.

/// Holds an image reference split into its name, tag and digest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageReference {
    pub name: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

impl ImageReference {
    /// Reads `name[:tag][@digest]`, a colon before the last `/` kept in the name with its registry port.
    pub fn parse(text: &str) -> ImageReference {
        let (rest, digest) = match text.split_once('@') {
            Some((rest, digest)) => (rest, Some(digest.to_string())),
            None => (text, None),
        };
        let last_part = rest.rfind('/').map_or(0, |slash| slash + 1);
        match rest[last_part..].rfind(':') {
            Some(colon) => ImageReference {
                name: rest[..last_part + colon].to_string(),
                tag: Some(rest[last_part + colon + 1..].to_string()),
                digest,
            },
            None => ImageReference { name: rest.to_string(), tag: None, digest },
        }
    }

    /// Gives whether the reference is the empty `scratch` image.
    pub fn is_scratch(&self) -> bool {
        self.name.eq_ignore_ascii_case("scratch") && self.tag.is_none() && self.digest.is_none()
    }
}
