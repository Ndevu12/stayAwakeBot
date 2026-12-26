//! Finds what makes git run files from a working tree on its own: the folder git runs hooks from,
//! the files a hook manager runs or reads, settings whose value names a file or folder there, and
//! the operator's own settings file when it lies there.

mod hooks;
mod landing;
mod on_arrival;
pub mod places;
pub mod settings;
mod your_settings;

pub use hooks::{hook_files, hooks_folder};
pub use landing::Landing;
pub use on_arrival::run_on_arrival;
pub use settings::{configured_paths, lies_in_a_working_tree, lies_in_any_working_tree, path_lies_in_a_working_tree, settings_running_working_tree_files, top_of};
pub use your_settings::{MACHINE_SETTINGS_FILES, own_settings_files};
