//! Text from UTF-8 with stray Latin-1 bytes in it.

/// Decode UTF-8, reading each byte outside a character by its Latin-1 meaning.
pub fn with_stray_bytes_as_latin1(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Err(stray) = std::str::from_utf8(rest) {
        let (valid, from_stray) = rest.split_at(stray.valid_up_to());
        text.push_str(std::str::from_utf8(valid).unwrap_or_default());
        text.push(char::from(from_stray[0]));
        rest = &from_stray[1..];
    }
    text.push_str(std::str::from_utf8(rest).unwrap_or_default());
    text
}
