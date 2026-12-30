//! The CRC-32 checksum zip entries carry over their bytes.

use std::sync::OnceLock;

const POLYNOMIAL: u32 = 0xedb8_8320;

/// A running CRC-32 over the bytes added to it.
#[derive(Debug, Clone, Default)]
pub struct Crc32 {
    remainder: u32,
}

impl Crc32 {
    /// Start a checksum over no bytes.
    pub fn new() -> Self {
        Crc32::default()
    }

    /// Add bytes to the checksum.
    pub fn update(&mut self, bytes: &[u8]) {
        let table = table();
        let mut remainder = !self.remainder;
        for byte in bytes {
            remainder = table[((remainder ^ u32::from(*byte)) & 0xff) as usize] ^ (remainder >> 8);
        }
        self.remainder = !remainder;
    }

    /// The checksum of the bytes added until now.
    pub fn sum(&self) -> u32 {
        self.remainder
    }
}

/// The remainder of each byte value, worked out once.
fn table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (value, slot) in table.iter_mut().enumerate() {
            let mut remainder = value as u32;
            for _ in 0..8 {
                remainder = if remainder & 1 == 1 { POLYNOMIAL ^ (remainder >> 1) } else { remainder >> 1 };
            }
            *slot = remainder;
        }
        table
    })
}
