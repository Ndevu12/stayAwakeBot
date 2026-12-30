//! Tests of the packaged patterns on whole lines: what each one names, and the harmless lines it leaves alone.

use saw_detect::matchers::content::{Corroborators, matching_signatures};
use saw_detect::signatures::load_signatures;
use saw_platform::deadline::Deadline;
use saw_utils::patterns::Pattern;

/// Tell whether a signature names a file with this text.
fn names(signature: &str, text: &str) -> bool {
    let signatures = load_signatures(None).expect("the packaged signatures load");
    let known = signatures.every_signature().into_iter().find(|known| known.id() == signature).expect(signature);
    let pattern = Pattern::ignoring_case(known.pattern().expect("text").expect("a pattern")).expect("compiles");
    !matching_signatures(text, &[(known, &pattern)], &Corroborators::new(Box::new(|_| Ok(true))), Deadline::none()).expect("answers").is_empty()
}

#[test]
fn require_given_to_global_under_its_own_name_is_no_loader() {
    let global = ["glo", "bal"].concat();
    let is_loader = |line: &str| names("loader-require-escapes-esm", &format!("// one\n{line}\n"));
    for key in ["[\"require\"]", "[ \"require\"]", "[\"require\" ]", "[ \"require\" ]", "[\t'module'  ]", ".require", ".module"] {
        assert!(!is_loader(&format!("{global}{key} = require;")), "{key}");
    }
    for key in ["[\"r\"]", "[ \"r\" ]", "[ key ]", "[ \"req\" + \"uire\" ]", "[ \"require\" + x ]", "[ \"required\" ]", "[ require ]", ".r"] {
        assert!(is_loader(&format!("{global}{key} = require;")), "{key}");
    }
}

#[test]
fn an_environment_section_that_ignores_env_after_blank_lines_is_whole() {
    let is_unignored = |section: &str| names("gitignore-unignored-env", &format!("node_modules\n# environment\n{section}"));
    for ending in ["\n", "\r\n"] {
        for blanks in [1, 2, 3, 25] {
            let after = |entry: &str| format!("{}{entry}{ending}dist{ending}", ending.repeat(blanks));
            for entry in [".env", "/.env", "**/.env", "*.env", ".env*", ".env  "] {
                assert!(!is_unignored(&after(entry)), "{blanks} {entry:?}");
            }
            for entry in ["dist", "!.env", "/.env.local", "# more", "x.env"] {
                assert!(is_unignored(&after(entry)), "{blanks} {entry:?}");
            }
        }
        assert!(is_unignored(&ending.repeat(2)));
        assert!(is_unignored(&format!("  {ending}\t{ending}.env.local{ending}")));
        assert!(!is_unignored(&format!("  {ending}\t{ending}.env{ending}")));
    }
    assert!(!is_unignored("\n\n.env"));
}

#[test]
fn an_environment_section_that_names_only_other_env_files_is_unignored() {
    let is_unignored = |text: &str| names("gitignore-unignored-env", text);
    for ending in ["\n", "\r\n"] {
        let file = |lines: &[&str]| lines.join(ending);
        for lines in [
            &["# environment", ".env.local", "dist", ""][..],
            &["# Environment", ".env.*", "!.env.example", ""],
            &["# environment", ".env.local", "# more", "x", ""],
            &["# environment", ".env.local"],
        ] {
            assert!(is_unignored(&file(lines)), "{lines:?}");
        }
        for lines in [
            &["# environment files", ".env.local", ".env", ""][..],
            &["# environment", ".env.local", "# more", ".env", ""],
            &["# Virtual environments", ".venv/", "venv/", "ENV/", ""],
            &["# environment", ".env", ""],
            &["# environment", "**/.env", ".env.local", ""],
        ] {
            assert!(!is_unignored(&file(lines)), "{lines:?}");
        }
    }
}
