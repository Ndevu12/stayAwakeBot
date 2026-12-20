//! Tests what a command the stand-in sends for what it names has git do: what its options name, the
//! setting a `git config` writes, and the template a `git init` copies from.

use saw_git::command_typing::config_and_init::{EDITS_BY_HAND, setting_a_config_command_writes, template_an_init_copies_from};
use saw_git::command_typing::named_by_options::{NamedByOptions, named_by_its_options};

fn words(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| arg.to_string()).collect()
}

#[test]
fn an_option_that_runs_a_program_writes_a_file_or_fetches_is_named() {
    let cases: [(&str, &[&str], Option<NamedByOptions>); 10] = [
        ("push", &["--receive-pack=git-receive-pack", "origin"], Some(NamedByOptions::RunsAProgram)),
        ("push", &["--rec", "git-receive-pack", "origin"], Some(NamedByOptions::RunsAProgram)),
        ("ls-remote", &["--upload-pack=x", "origin"], Some(NamedByOptions::RunsAProgram)),
        ("diff", &["--output=out.txt", "HEAD"], Some(NamedByOptions::WritesAFile)),
        ("remote", &["add", "-f", "other", "https://example.invalid/r"], Some(NamedByOptions::Fetches)),
        ("push", &["--no-such-option", "origin"], Some(NamedByOptions::NotRead)),
        ("fetch", &["origin"], Some(NamedByOptions::NotRead)),
        ("push", &["origin", "main"], None),
        ("config", &["--file=x", "core.hooksPath", "y"], None),
        ("remote", &["add", "other", "https://example.invalid/r"], None),
    ];
    for (sub, args, named) in cases {
        assert_eq!(named_by_its_options(sub, args), named, "{sub} {args:?}");
    }
}

#[test]
fn a_value_in_the_next_word_that_may_name_an_option_counts_as_one() {
    assert_eq!(named_by_its_options("log", &["--author", "--output=x"]), Some(NamedByOptions::WritesAFile));
    assert_eq!(named_by_its_options("log", &["--author=--output=x"]), None);
}

#[test]
fn a_config_command_writes_the_setting_it_names_and_an_edit_cannot_be_read() {
    let set = |key: &str, value: &str| Ok(vec![(key.to_string(), Some(value.to_string()))]);
    assert_eq!(setting_a_config_command_writes(&words(&["core.hooksPath", "hooks"])), set("core.hooksPath", "hooks"));
    assert_eq!(setting_a_config_command_writes(&words(&["set", "--type", "bool", "a.b", "true"])), set("a.b", "true"));
    assert_eq!(setting_a_config_command_writes(&words(&["--", "a.b", "c"])), set("a.b", "c"));
    assert_eq!(setting_a_config_command_writes(&words(&["--get", "user.name"])), Ok(Vec::new()));
    for edits in [&["--edit"][..], &["-e"], &["rename-section", "a", "b"], &["--unknown", "a.b", "c"]] {
        assert_eq!(setting_a_config_command_writes(&words(edits)), Err(EDITS_BY_HAND), "{edits:?}");
    }
}

#[test]
fn an_init_copies_from_the_template_its_option_setting_or_variable_names() {
    let setting = [("init.templateDir".to_string(), Some("from-setting".to_string()))];
    assert_eq!(template_an_init_copies_from(&words(&["--template=a", "x"]), "", &[]), "a");
    assert_eq!(template_an_init_copies_from(&words(&["--templ", "b", "x"]), "", &[]), "b");
    assert_eq!(template_an_init_copies_from(&words(&["--te=c"]), "variable", &setting), "c");
    assert_eq!(template_an_init_copies_from(&words(&["x"]), "variable", &setting), "from-setting");
    assert_eq!(template_an_init_copies_from(&words(&["--t=d", "x"]), "variable", &[]), "variable");
}
