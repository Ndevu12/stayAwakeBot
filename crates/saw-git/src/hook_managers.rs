//! Reads what hook managers run or read from `lib/data/git_hook_managers.json`.

use std::sync::OnceLock;

use saw_utils::json::reading::loads;

const MANAGERS_FILE: &str = include_str!("../../../src/stayawake/lib/data/git_hook_managers.json");

/// What hook managers run or read: file patterns, and the package.json keys they read.
pub struct HookManagers {
    pub files: Vec<String>,
    pub package_keys: Vec<String>,
}

/// Give what hook managers run or read, read once.
pub fn hook_managers() -> &'static HookManagers {
    static READ: OnceLock<HookManagers> = OnceLock::new();
    READ.get_or_init(|| {
        let table = loads(MANAGERS_FILE).expect("saw's hook manager files");
        let texts = |key: &str| -> Vec<String> {
            let listed = table.get(key).expect("saw's hook manager files name each list");
            listed.as_list().expect("saw's hook manager lists").iter().filter_map(|item| item.as_text().map(String::from)).collect()
        };
        HookManagers { files: texts("files"), package_keys: texts("package_keys") }
    })
}
