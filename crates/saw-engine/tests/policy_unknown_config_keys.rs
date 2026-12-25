//! Tests what becomes of a config with a key saw does not know: a run that names it is refused, and a run under the config
//! saw's hooks were installed with names the key and uses the rest.

use std::fs;
use std::path::{Path, PathBuf};

use saw_engine::policy::{PolicyRequest, Resolution, Switches, resolve, resolve_for_folders};
use saw_platform::sandbox::Isolated;

const RULE: &str = "allowlist:\n  - {signature: evil-merge, path_glob: 'x/**'}\n";

struct Operator {
    sandbox: Isolated,
    config: PathBuf,
}

impl Operator {
    fn new(name: &str) -> Operator {
        let sandbox = Isolated::new(name).unwrap();
        let config = sandbox.root().join("saw.yml");
        Operator { sandbox, config }
    }

    fn write(&self, contents: &str) -> &Operator {
        fs::write(&self.config, contents).unwrap();
        self
    }

    fn request(&self) -> PolicyRequest<'_> {
        PolicyRequest { named_config: None, installed_with: None, working_folder: self.sandbox.root(), acts_on: "the current repository", switches: Switches::default() }
    }

    fn named(&self) -> Resolution {
        resolve(&PolicyRequest { named_config: Some(&self.config), ..self.request() })
    }

    /// Resolve the way a scan does under the config the hooks were installed with, then the way the hooks do.
    fn installed(&self) -> [Resolution; 2] {
        let hooks = PolicyRequest { named_config: Some(&self.config), ..self.request() };
        [resolve(&PolicyRequest { installed_with: Some(&self.config), ..self.request() }), resolve_for_folders(&hooks, &self.config, &[]).resolution]
    }
}

#[test]
fn a_named_config_with_a_key_saw_does_not_know_is_refused_and_the_key_is_named() {
    let operator = Operator::new("unknown-config-keys");
    let nested = format!("security:\n  {}", RULE.replace('\n', "\n  "));
    for (contents, said) in [
        (nested.as_str(), "has a key saw does not know: `security`. `allowlist` belongs at the top level. Correct it,"),
        ("allowlists: []\n", "has a key saw does not know: `allowlists`. Correct it,"),
        ("exclude_dirs: [vendor]\n", "has a key saw does not know: `exclude_dirs`. `exclude_dirs` belongs under `settings`. Correct it,"),
        ("settings:\n  requre_db: true\n", "has a key saw does not know: `settings.requre_db`. Correct it,"),
        ("settings:\n  allowlist: []\n", "`settings.allowlist`. `allowlist` belongs at the top level."),
        ("targets:\n  users: [someone]\n", "`targets.users`. `users` belongs under `targets.github`."),
        ("targets:\n  mail: true\n1: a\n", "has keys saw does not know: `1`, `targets.mail`. Correct them,"),
    ] {
        let resolution = operator.write(contents).named();
        assert!(resolution.policy.is_none(), "{contents}");
        let error = resolution.notices.last().unwrap();
        assert!(error.starts_with("error: config '") && error.contains(said) && error.ends_with("or pass another with --config <path>."), "{error}");
    }
}

#[test]
fn an_installed_config_with_such_a_key_is_named_and_the_rest_stays_in_effect() {
    let operator = Operator::new("unknown-config-keys-installed");
    operator.write(&format!("{RULE}settings:\n  exclude_dir: [vendor]\n"));
    for resolution in operator.installed() {
        assert_eq!(resolution.policy.expect("a policy").allowlist().len(), 1);
        let told: Vec<&String> = resolution.notices.iter().filter(|notice| notice.starts_with("warning: ")).collect();
        assert_eq!(told.len(), 1, "{:?}", resolution.notices);
        assert!(told[0].contains("`settings.exclude_dir`") && told[0].ends_with("Correct it. Until then, saw leaves that part out."), "{}", told[0]);
    }
}

#[test]
fn a_config_with_only_keys_saw_knows_is_in_effect() {
    let operator = Operator::new("known-config-keys");
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let shipped = fs::read_to_string(project.join("config/security.yml")).unwrap();
    let reference = fs::read_to_string(project.join("docs/reference/configuration.md")).unwrap();
    let documented: Vec<&str> = reference.lines().filter_map(|line| line.strip_prefix("| `")?.split_once('`')).map(|(key, _)| key).collect();
    assert!(documented.contains(&"exclude_dirs") && documented.contains(&"signatures_path"), "{documented:?}");
    let settings: String = documented.iter().map(|key| format!("  {key}: \n")).collect();
    let merged = "settings:\n  <<: {deep: true}\n  jobs: 2\n";
    for contents in [shipped.as_str(), merged, "", RULE] {
        let resolution = operator.write(contents).named();
        assert!(resolution.policy.is_some(), "{:?}", resolution.notices);
    }
    let resolution = operator.write(&format!("settings:\n{settings}")).named();
    assert!(!resolution.notices.iter().any(|notice| notice.contains("does not know")), "{:?}", resolution.notices);
}

#[test]
fn a_key_with_control_characters_is_shown_without_them() {
    let operator = Operator::new("unknown-config-key-shown");
    let resolution = operator.write("\"a\\e[2Jb\\nc\": 1\n").named();
    assert!(resolution.policy.is_none() && !resolution.notices.concat().contains(['\u{1b}', '\n']), "{:?}", resolution.notices);
}

#[test]
fn a_config_with_an_alerts_section_is_in_effect_and_the_section_is_said_to_do_nothing() {
    let operator = Operator::new("alerts-section");
    let off = "alerts:\n  slack: false\n  github_issues: false\n  min_severity: high\n";
    for alerts in [off, "alerts: 7\n", "alerts:\n"] {
        operator.write(&format!("{RULE}{alerts}"));
        let [installed, hooks] = operator.installed();
        for resolution in [operator.named(), installed, hooks] {
            assert_eq!(resolution.policy.expect("a policy").allowlist().len(), 1);
            let told: Vec<&String> = resolution.notices.iter().filter(|notice| notice.starts_with("warning: ")).collect();
            assert_eq!(told.len(), 1, "{:?}", resolution.notices);
            assert!(told[0].contains("`alerts` section, which has no effect") && told[0].contains("saw scan --alert"), "{}", told[0]);
        }
    }
    let shipped = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/security.yml")).unwrap();
    let resolution = operator.write(&shipped).named();
    assert!(!resolution.notices.iter().any(|notice| notice.contains("`alerts`")), "{:?}", resolution.notices);
}
