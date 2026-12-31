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

#[test]
fn a_function_called_with_the_global_object_and_require_is_a_loader() {
    let (global, require) = (["glo", "bal"].concat(), ["requ", "ire"].concat());
    let is_loader = |text: String| names("loader-given-global-and-require", &text);
    for called in [
        format!("(function(a,b){{var c=a();while(!![]){{c.push(c.shift());}}}}({global},{require}));"),
        format!("!function(a,b){{a[k[0]]=b;}}({global},{require}),k[1];"),
        format!("((a, b) => {{ b('x'); }})( {global} , {require} );"),
        format!("(function (a, b) {{ return a; }}) ({global}This, {require})"),
        format!("export default config;{}var z = '1';(function(a,b){{}}({global},{require}));", " ".repeat(150)),
    ] {
        assert!(is_loader(called.clone()), "{called}");
    }
    for ordinary in [
        format!("factory({global}, {require});"),
        format!("}}({global}Config, {require});"),
        format!("}}({global}, {require}d);"),
        format!("}}({global}, {require}.main);"),
        format!("}}(this, {require});"),
        format!("}}({global});"),
        format!("define(['{require}'], function ({require}) {{ return {global}; }});"),
    ] {
        assert!(!is_loader(ordinary.clone()), "{ordinary}");
    }
}

#[test]
fn a_script_that_sets_the_clock_back_amends_and_force_pushes_is_forged() {
    let amend = ["--am", "end"].concat();
    let is_forged = |text: String| names("forged-amend-script", &text);
    for script in [
        format!("@echo off\r\ndate %OLD_DATE%\r\ntime %OLD_TIME%\r\ngit add .\r\ngit commit {amend} -m \"%MSG%\" --no-verify\r\ndate %NOW%\r\ngit -c credential.helper=\"\" push -uf origin %BRANCH% --no-verify\r\n"),
        format!("#!/bin/sh\nsudo date -s \"$old\"\ngit commit {amend} --no-edit\ngit push --force origin main\n"),
        format!("Set-Date $old\ngit commit {amend} --no-edit\ngit push -f\n"),
        format!("timedatectl set-time \"$old\"\ngit commit -a {amend} -C HEAD\ngit push origin +main --force-with-lease\n"),
    ] {
        assert!(is_forged(script.clone()), "{script}");
    }
    for script in [
        format!("git commit {amend} --no-edit\ngit push --force\n"),
        format!("date -s \"$old\"\ngit commit -m x\ngit push -f\n"),
        format!("date -s \"$old\"\ngit commit {amend} --no-edit\ngit push origin fix-foo --follow-tags\n"),
        format!("echo %date%\ndate /t\ngit commit {amend} --no-edit\ngit push -f\n"),
        format!("git commit {amend} --no-edit\ngit push -f\ndate -s \"$now\"\n"),
        format!("# update the date\nupdate %X%\ngit commit {amend}\ngit push -f\n"),
    ] {
        assert!(!is_forged(script.clone()), "{script}");
    }
}
