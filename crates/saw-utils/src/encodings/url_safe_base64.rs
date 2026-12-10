//! Writes bytes in base64's URL-safe alphabet without padding, the form a wheel's RECORD file
//! writes its digests in.

const URL_SAFE_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode bytes as Python's `base64.urlsafe_b64encode` does, with the `=` padding stripped. Takes
/// the bytes. Returns the text, empty for no bytes.
pub fn encode_url_safe_unpadded(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let joined = group.iter().enumerate().fold(0u32, |joined, (at, byte)| joined | (u32::from(*byte) << (16 - 8 * at)));
        for at in 0..=group.len() {
            let index = (joined >> (18 - 6 * at)) & 0x3f;
            text.push(char::from(URL_SAFE_ALPHABET[index as usize]));
        }
    }
    text
}
