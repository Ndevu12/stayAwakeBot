//! Reads an RSA private key's modulus size from its PEM, as main's signer parses the key.

use saw_utils::encodings::base64::decode_base64;

const RSA_ALGORITHM: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// Return the modulus size in bytes of an unencrypted PKCS#1 or PKCS#8 RSA key, or none. Takes the PEM.
pub fn modulus_bytes(private_key_pem: &str) -> Option<usize> {
    let text = private_key_pem.trim();
    let body: String = text.lines().filter(|line| !line.is_empty() && !line.starts_with("-----")).collect();
    let der = decode_base64(body.as_bytes()).ok().filter(|der| !der.is_empty())?;
    let pkcs1 = if text.contains("BEGIN RSA PRIVATE KEY") { der } else { unwrapped_pkcs8(&der)? };
    let (_, sequence, _) = element(&pkcs1, 0)?;
    let (_, _, after_version) = element(sequence, 0)?;
    let (_, modulus, _) = element(sequence, after_version)?;
    let leading_zeros = modulus.iter().take_while(|byte| **byte == 0).count();
    Some(modulus.len() - leading_zeros).filter(|size| *size > 0)
}

fn unwrapped_pkcs8(der: &[u8]) -> Option<Vec<u8>> {
    let (_, sequence, _) = element(der, 0)?;
    let (_, _, after_version) = element(sequence, 0)?;
    let (_, algorithm, after_algorithm) = element(sequence, after_version)?;
    let (_, identifier, _) = element(algorithm, 0)?;
    if identifier != RSA_ALGORITHM {
        return None;
    }
    element(sequence, after_algorithm).map(|(_, key, _)| key.to_vec())
}

/// Read one DER element. Takes the bytes and where it starts. Returns its tag, value and the end.
fn element(data: &[u8], start: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(start)?;
    let first = *data.get(start + 1)? as usize;
    let (length, value_start) = if first & 0x80 == 0 {
        (first, start + 2)
    } else {
        let count = first & 0x7f;
        let bytes = data.get(start + 2..start + 2 + count).filter(|bytes| !bytes.is_empty() && bytes.len() <= 4)?;
        (bytes.iter().fold(0usize, |length, byte| (length << 8) | *byte as usize), start + 2 + count)
    };
    let end = value_start.checked_add(length)?;
    Some((tag, data.get(value_start..end)?, end))
}
