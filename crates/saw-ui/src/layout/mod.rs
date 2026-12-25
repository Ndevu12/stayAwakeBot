//! The layout of terminal text: rules, wrapped text, paragraphs and lists.

mod block;
mod lists;
mod rule;
mod wrap;

pub use block::block;
pub use lists::marked_list;
pub use rule::{LINE, rule};
pub use wrap::wrap;
