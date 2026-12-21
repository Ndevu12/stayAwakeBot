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
    /// Index entries, each `<mode> <id> [<stage>]\t<path>` ended by a NUL.
    IndexEntries,
    /// Paths, each ended by a NUL.
    Paths,
    /// Ref updates, one per line: `option no-deref`, or a create, update or delete of a ref under `refs/`.
    RefUpdates,
    /// Commits, one per line, each a whole object id with an optional second one for its parent.
    CommitsAndParents,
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
        let ending = if matches!(self, Feed::IndexEntries | Feed::Paths) { b'\0' } else { b'\n' };
        let body = fed.strip_suffix(&[ending]).unwrap_or(fed);
        body.split(|byte| *byte == ending).find(|line| !self.admits(line)).map(|line| format!("`{}` on the input is not {}", String::from_utf8_lossy(line), self.name()))
    }

    fn admits(self, line: &[u8]) -> bool {
        let whole_id = |id: &[u8]| OBJECT_ID_LENGTHS.contains(&id.len()) && id.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        match self {
            Feed::Nothing => false,
            Feed::Content => true,
            Feed::ObjectNames => !line.is_empty() && !line.starts_with(b"-") && !line.contains(&b'\0'),
            Feed::ObjectIds => whole_id(line),
            Feed::ObjectIdsOrExcluded => whole_id(line.strip_prefix(b"^").unwrap_or(line)),
            Feed::IndexEntries => index_entry(line, whole_id),
            Feed::Paths => !line.is_empty(),
            Feed::RefUpdates => ref_update(line, whole_id),
            Feed::CommitsAndParents => line.split(|byte| *byte == b' ').count() <= 2 && line.split(|byte| *byte == b' ').all(whole_id),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Feed::Nothing => "nothing",
            Feed::Content => "content",
            Feed::ObjectNames => "an object name",
            Feed::ObjectIds => "a whole object id",
            Feed::ObjectIdsOrExcluded => "a whole object id or one excluded",
            Feed::IndexEntries => "an index entry",
            Feed::Paths => "a path",
            Feed::RefUpdates => "a ref update",
            Feed::CommitsAndParents => "a commit with its parent",
        }
    }
}

/// Tell whether a record is `<mode> <id> [<stage>]\t<path>`.
fn index_entry(record: &[u8], whole_id: impl Fn(&[u8]) -> bool) -> bool {
    let Some(tab) = record.iter().position(|byte| *byte == b'\t') else { return false };
    let (info, path) = (&record[..tab], &record[tab + 1..]);
    let fields: Vec<&[u8]> = info.split(|byte| *byte == b' ').collect();
    let mode = fields.first().is_some_and(|mode| !mode.is_empty() && mode.iter().all(|digit| matches!(digit, b'0'..=b'7')));
    let stage = fields.get(2).is_none_or(|stage| matches!(*stage, b"0" | b"1" | b"2" | b"3"));
    mode && fields.len() <= 3 && fields.get(1).is_some_and(|id| whole_id(id)) && stage && !path.is_empty()
}

/// Tell whether a line is `option no-deref` or a create, update or delete of a ref under `refs/`.
fn ref_update(line: &[u8], whole_id: impl Fn(&[u8]) -> bool) -> bool {
    let words: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
    let named = |at: usize| words.get(at).is_some_and(|name| name.starts_with(b"refs/"));
    let ids = |from: usize| words.len() > from && words[from..].iter().all(|id| whole_id(id));
    match words.first().copied() {
        Some(b"option") => words == [b"option".as_slice(), b"no-deref"],
        Some(b"create") | Some(b"delete") => words.len() == 3 && named(1) && ids(2),
        Some(b"update") => words.len() == 4 && named(1) && ids(2),
        _ => false,
    }
}
