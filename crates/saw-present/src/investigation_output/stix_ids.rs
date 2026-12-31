//! Gives the indicator documents deterministic ids: name-based UUIDs, version 5, under saw's own namespace.

use saw_git::history::object_hash::Sha1;

/// The namespace every id saw names lives under.
pub const SAW_NAMESPACE: [u8; 16] = [0x6f, 0x1c, 0x5a, 0x2e, 0x9b, 0x3d, 0x4f, 0x71, 0xa8, 0x52, 0x0e, 0xc4, 0x7d, 0x19, 0x63, 0xb0];

/// Give the version 5 UUID of a name under a namespace, as RFC 9562 sets it out.
pub fn name_based_uuid(namespace: &[u8; 16], name: &[u8]) -> String {
    let mut hash = Sha1::new();
    hash.update(namespace);
    hash.update(name);
    let digest = hash.finish();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

/// Give a STIX id for an object type, its UUID named by the type and a name under saw's namespace.
pub fn stix_id(object_type: &str, name: &str) -> String {
    format!("{object_type}--{}", name_based_uuid(&SAW_NAMESPACE, format!("{object_type}:{name}").as_bytes()))
}

/// Give a UUID named by a name under saw's namespace.
pub fn saw_uuid(name: &str) -> String {
    name_based_uuid(&SAW_NAMESPACE, name.as_bytes())
}
