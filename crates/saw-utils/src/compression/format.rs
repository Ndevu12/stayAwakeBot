//! The numbers the deflate format fixes, shared by the reader and the writer.

/// The most bytes back a copy reaches.
pub(super) const WINDOW_BYTES: usize = 32 * 1024;
pub(super) const END_OF_BLOCK: u16 = 256;
/// The longest code a prefix code holds.
pub const MAX_CODE_BITS: usize = 15;
/// The longest code the code that writes a block's code lengths holds.
pub(super) const MAX_CODE_LENGTH_CODE_BITS: usize = 7;
pub(super) const LENGTH_BASES: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
pub(super) const LENGTH_EXTRA_BITS: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
pub(super) const DISTANCE_BASES: [u16; 30] =
    [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
pub(super) const DISTANCE_EXTRA_BITS: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
/// The order a dynamic block's header lists the code lengths of its code-length code in.
pub(super) const CODE_LENGTH_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
pub(super) const MOST_LITERAL_CODES: usize = 286;
pub(super) const MOST_DISTANCE_CODES: usize = 30;
