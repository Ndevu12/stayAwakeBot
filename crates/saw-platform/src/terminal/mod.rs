//! Facts about the terminal saw prints to: its size, whether a standard stream is one, and how much
//! colour it takes.

mod colour;
mod size;
mod streams;

pub use colour::{ColorLevel, color_level, supports_color};
pub use size::{columns, lines};
pub use streams::StandardStream;
