//! The SAW Guard action's name and repository, the actions its workflow pins, and where a repository
//! keeps its workflows.

/// The gate's name, shown to the operator.
pub const SAW_GUARD_NAME: &str = "SAW Guard";
/// The account that publishes the SAW Guard action.
pub const SAW_GUARD_OWNER: &str = "Ndevu12";
/// The repository of the SAW Guard action.
pub const SAW_GUARD_REPO: &str = "SAW_GUARD";
/// The action's owner and repository.
pub const SAW_GUARD_ACTION: &str = "Ndevu12/SAW_GUARD";
/// The folder a repository keeps its GitHub Actions workflows in.
pub const WORKFLOW_DIR: &str = ".github/workflows";
/// The workflow the gate is written to.
pub const SAW_GUARD_FILE: &str = ".github/workflows/saw-guard.yml";
/// The SAW Guard releases that need `pr-comment` turned on to comment on a pull request, by tag and commit.
pub const RELEASES_COMMENTING_ON_REQUEST: [(&str, &str); 6] = [
    ("v0.1.0", "8df4c81dd02d0b0b0386f554586c1a016c0fddf8"),
    ("v0.1.1", "e3c7e0817d3c36aaa6e27ffb84dbeaf4382c4b61"),
    ("v0.1.2", "ebbf19924da4d8b89cefad5786684bcc3392e188"),
    ("v0.1.3", "1bd7ef32c31c89d058ca5ba1726058a8a2f4bb86"),
    ("v0.1.4", "93fe465d7b0266c6010778999b73b591ae082f3e"),
    ("v0.2.0", "7d3ef571f0094c223902fcfc500838abc46e1d7b"),
];
/// The checkout action the workflow uses, by its commit.
pub const CHECKOUT_ACTION: &str = "actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0"; // v7.0.0
/// The Python action the workflow uses, by its commit.
pub const SETUP_PYTHON_ACTION: &str = "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1"; // v6.3.0
