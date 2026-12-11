//! The toolkit of readable terminal output, as main's `utils.render` keeps it: the icons, the palette,
//! the one place a colour is written, and the layout of rules, wrapped text, paragraphs and lists.
//! The format of each line stays with its caller. Untrusted text is made safe by saw-utils'
//! `safe_text` before it reaches here.

pub mod icons;
pub mod layout;
pub mod paint;
pub mod palette;

pub use layout::{LINE, block, marked_list, rule, wrap};
pub use paint::{RESET, paint};
