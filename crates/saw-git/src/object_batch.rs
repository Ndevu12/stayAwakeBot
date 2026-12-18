//! Frames the objects of a `cat-file --batch` stream.

/// Frame each object of a `cat-file --batch` stream. Takes the raw stream. Returns each object's
/// id, kind, body and whether the body was whole, all empty for an id git did not resolve.
pub fn batch_objects(raw: &[u8]) -> Vec<(String, String, Vec<u8>, bool)> {
    let mut objects = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        let Some(newline) = raw[at..].iter().position(|byte| *byte == b'\n').map(|offset| at + offset) else { break };
        let Some((oid, kind, size)) = batch_header(&raw[at..newline]) else {
            objects.push((String::new(), String::new(), Vec::new(), false));
            at = newline + 1;
            continue;
        };
        let start = (newline + 1).min(raw.len());
        let end = start.saturating_add(size).min(raw.len());
        let body = raw[start..end].to_vec();
        let whole = body.len() == size;
        objects.push((oid, kind, body, whole));
        at = start.saturating_add(size).saturating_add(1);
    }
    objects
}

/// Read one `cat-file --batch` header line, its newline left off: the object's id, kind and size, None for an id git did not resolve.
pub fn batch_header(line: &[u8]) -> Option<(String, String, usize)> {
    let parts: Vec<&[u8]> = line.split(|byte| byte.is_ascii_whitespace() || *byte == 0x0b).filter(|part| !part.is_empty()).collect();
    if parts.len() < 3 || parts[2].is_empty() || !parts[2].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let size: usize = String::from_utf8_lossy(parts[2]).parse().unwrap_or(usize::MAX);
    Some((String::from_utf8_lossy(parts[0]).into_owned(), String::from_utf8_lossy(parts[1]).into_owned(), size))
}
