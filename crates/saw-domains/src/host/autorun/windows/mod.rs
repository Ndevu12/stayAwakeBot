//! The Windows start-up surfaces: the registry Run keys, the Startup folders, scheduled tasks,
//! automatic services and WMI event consumers, read as autorun entries through readers passed in.
//! A place that exists but cannot be read is added to the unread places.

mod command_line;
mod registry;
mod shapes;
mod startup;
mod tasks;
mod text;
mod wmi;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_platform::env::Environment;
use saw_platform::programs::Asker;

use super::entry::AutorunEntry;

pub use command_line::{quote_keeping_words, split_command, RUNNABLE_EXTENSIONS};
pub use registry::{place_text, run_key_entries, service_entries, windows_path_text, RegistryReader, SystemRegistry};
pub use shapes::command_shapes;
pub use startup::{shortcut_strings, startup_entries, startup_folders, windows_folder};
pub use tasks::{parse_task, task_entries, tasks_folder, TaskDefinition};
pub use text::windows_text;
pub use wmi::{wmi_entries, WMI_QUERY};

/// The most bytes of one start-up file read.
pub const MAX_READ: usize = 1 << 20;

/// What the Windows readers read the machine through: the registry, the environment that names
/// the folders, and the programs asked for the WMI consumers.
pub struct WindowsReaders<'a> {
    pub registry: &'a dyn RegistryReader,
    pub env: &'a Environment,
    pub programs: &'a dyn Asker,
}

/// Tell whether this machine is Windows. Returns the answer.
pub fn applies() -> bool {
    cfg!(windows)
}

/// Read every Windows start-up surface. Takes the list each place that cannot be read is added to,
/// and the readers. Returns the entries, in a stable order.
pub fn entries(unread: &mut Vec<SurrogateText>, readers: &WindowsReaders<'_>) -> Vec<AutorunEntry> {
    let mut found = run_key_entries(readers.registry, unread);
    found.extend(startup_entries(&startup_folders(readers.env), unread));
    found.extend(task_entries(tasks_folder(readers.env).as_deref(), unread));
    found.extend(service_entries(readers.registry, unread));
    found.extend(wmi_entries(readers.programs, unread));
    found
}
