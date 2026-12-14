//! Facts about the terminal saw prints to: its width, whether a standard stream is one, and how much
//! colour it takes.

mod colour;
mod streams;
mod width;

pub use colour::{ColorLevel, color_level, supports_color};
pub use streams::StandardStream;
pub use width::columns;
