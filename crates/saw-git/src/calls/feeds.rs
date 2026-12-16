//! What a registered git call reads on its input, each line checked by its kind.

const OBJECT_ID_LENGTHS: [usize; 2] = [40, 64];

/// What a call reads on its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feed {
    /// Nothing.
    Nothing,
    /// Any bytes, read as one file's content.
    Content,
    /// Object names, one per line, never starting with `-`.
    ObjectNames,
    /// Whole object ids, one per line.
    ObjectIds,
    /// Whole object ids, one per line, each one excluded when it starts with `^`.
    ObjectIdsOrExcluded,
}

impl Feed {
    /// Say why the bytes are not what the call reads, or nothing when they are.
    pub fn refusal(self, fed: &[u8]) -> Option<String> {
        if fed.is_empty() || self == Feed::Content {
            return None;
        }
        if self == Feed::Nothing {
            return Some("the call reads nothing on its input".into());
        }
        let body = fed.strip_suffix(b"\n").unwrap_or(fed);
        body.split(|byte| *byte == b'\n').find(|line| !self.admits(line)).map(|line| format!("`{}` on the input is not {}", String::from_utf8_lossy(line), self.name()))
    }

    fn admits(self, line: &[u8]) -> bool {
        let whole_id = |id: &[u8]| OBJECT_ID_LENGTHS.contains(&id.len()) && id.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        match self {
            Feed::Nothing => false,
            Feed::Content => true,
            Feed::ObjectNames => !line.is_empty() && !line.starts_with(b"-") && !line.contains(&b'\0'),
            Feed::ObjectIds => whole_id(line),
            Feed::ObjectIdsOrExcluded => whole_id(line.strip_prefix(b"^").unwrap_or(line)),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Feed::Nothing => "nothing",
            Feed::Content => "content",
            Feed::ObjectNames => "an object name",
            Feed::ObjectIds => "a whole object id",
            Feed::ObjectIdsOrExcluded => "a whole object id or one excluded",
        }
    }
}
