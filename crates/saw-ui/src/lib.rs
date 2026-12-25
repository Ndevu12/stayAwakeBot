//! The terminal toolkit: icons, palette, paint, the layout of rules, wrapped text, paragraphs and
//! lists, the live output a run shows while it works, and the paging of a finished report.

pub mod icons;
pub mod layout;
pub mod live_output;
pub mod paging;
pub mod paint;
pub mod palette;

pub use layout::{LINE, block, marked_list, rule, wrap};
pub use paint::{RESET, paint};
