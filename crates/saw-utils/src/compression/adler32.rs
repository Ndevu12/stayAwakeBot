//! Computes the Adler-32 checksum a zlib stream ends with.

const MODULUS: u32 = 65521;
/// The most bytes added before the sums are reduced, the largest count that cannot overflow them.
const BYTES_PER_REDUCTION: usize = 5552;

/// A running Adler-32 checksum.
#[derive(Debug, Clone, Copy)]
pub struct Adler32 {
    low: u32,
    high: u32,
}

impl Default for Adler32 {
    fn default() -> Self {
        Adler32 { low: 1, high: 0 }
    }
}

impl Adler32 {
    /// Start a checksum of no bytes.
    pub fn new() -> Self {
        Adler32::default()
    }

    /// Add bytes to the checksum.
    pub fn update(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(BYTES_PER_REDUCTION) {
            for byte in chunk {
                self.low += u32::from(*byte);
                self.high += self.low;
            }
            self.low %= MODULUS;
            self.high %= MODULUS;
        }
    }

    /// Give the checksum of every byte added.
    pub fn sum(&self) -> u32 {
        self.high << 16 | self.low
    }
}
