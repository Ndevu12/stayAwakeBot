//! Writes the bits of a deflate stream, least significant first, into bytes.

/// Bits gathered into bytes, least significant first.
#[derive(Debug, Default)]
pub struct BitWriter {
    bytes: Vec<u8>,
    held: u64,
    count: u32,
}

impl BitWriter {
    /// Add the low bits of a value, at most thirty-two of them.
    pub fn put(&mut self, value: u32, bits: u32) {
        self.held |= (u64::from(value) & ((1 << bits) - 1)) << self.count;
        self.count += bits;
        if self.count >= 32 {
            self.bytes.extend_from_slice(&(self.held as u32).to_le_bytes());
            self.held >>= 32;
            self.count -= 32;
        }
    }

    /// Fill the byte being written with zero bits.
    pub fn align_to_byte(&mut self) {
        self.move_whole_bytes();
        if self.count > 0 {
            self.bytes.push(self.held as u8);
            (self.held, self.count) = (0, 0);
        }
    }

    /// Add whole bytes after filling the byte being written.
    pub fn put_bytes(&mut self, bytes: &[u8]) {
        self.align_to_byte();
        self.bytes.extend_from_slice(bytes);
    }

    /// Take the whole bytes written, leaving the bits of the byte not yet full.
    pub fn take_bytes(&mut self) -> Vec<u8> {
        self.move_whole_bytes();
        std::mem::take(&mut self.bytes)
    }

    fn move_whole_bytes(&mut self) {
        while self.count >= 8 {
            self.bytes.push(self.held as u8);
            self.held >>= 8;
            self.count -= 8;
        }
    }
}
