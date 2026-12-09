//! Python's rules for numbers: reading `int` and `float` from text, and ints of any size.

mod magnitudes;
mod nearest_float;
mod reading;
mod unbounded_int;

pub use reading::{NumberReadingError, float_from_text, int_from_text};
pub use unbounded_int::UnboundedInt;
