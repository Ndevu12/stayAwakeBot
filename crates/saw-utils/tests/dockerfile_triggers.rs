//! The `ONBUILD` triggers of a base stage, read at the start of the stage built on it, and the `USER`
//! in effect in that build order.

use saw_utils::dockerfile::{Arguments, read_dockerfile};

/// Gives the user a stage's `USER` in effect names, read with the variables in effect where it runs.
fn user_of_stage(dockerfile: &str, stage: usize) -> Option<String> {
    let read = read_dockerfile(dockerfile);
    let user = read.user_in_effect(&read.stages[stage])?;
    let Arguments::User(arguments) = &user.instruction.arguments else { panic!("USER reads as a user") };
    Some(user.variables.expand(&arguments.user, read.escape).text)
}

#[test]
fn an_onbuild_env_or_arg_is_in_effect_in_the_stage_built_on_its_stage_only() {
    let read = read_dockerfile("FROM scratch AS base\nONBUILD ENV RUN_AS=0\nONBUILD ARG GROUP=wheel\nUSER $RUN_AS\nFROM base\nUSER $RUN_AS:$GROUP\n");
    assert_eq!(read.expand_at(3, "$RUN_AS").unresolved, ["RUN_AS"]);
    assert_eq!(read.expand_at(5, "$RUN_AS:$GROUP").text, "0:wheel");
}

#[test]
fn a_trigger_runs_before_the_stage_s_own_instructions_and_not_again_further_on() {
    let read = read_dockerfile("FROM scratch AS base\nONBUILD ENV RUN_AS=0\nFROM base AS child\nENV RUN_AS=1000\nFROM child\nUSER $RUN_AS\n");
    assert_eq!(read.expand_at(5, "$RUN_AS").text, "1000");
    let only_child = read_dockerfile("FROM scratch AS base\nONBUILD ENV RUN_AS=0\nFROM base AS child\nFROM child\nUSER $RUN_AS\n");
    assert_eq!(only_child.expand_at(4, "$RUN_AS").text, "0");
}

#[test]
fn an_inherited_onbuild_user_is_the_user_of_the_stage_built_on_it() {
    let base = "FROM alpine AS base\nUSER app\nONBUILD USER root\n";
    assert_eq!(user_of_stage(&format!("{base}FROM base\nCMD app\n"), 1).as_deref(), Some("root"));
    assert_eq!(user_of_stage(&format!("{base}FROM base AS child\nFROM child\nCMD app\n"), 2).as_deref(), Some("root"));
    assert_eq!(user_of_stage(&format!("{base}FROM base\nUSER app\nCMD app\n"), 1).as_deref(), Some("app"));
    assert_eq!(user_of_stage(base, 0).as_deref(), Some("app"));
}

#[test]
fn a_trigger_reads_the_variables_earlier_triggers_set() {
    let set_first = "FROM alpine AS base\nONBUILD ENV RUN_AS=root\nONBUILD USER $RUN_AS\nFROM base\n";
    assert_eq!(user_of_stage(set_first, 1).as_deref(), Some("root"));
    let set_after = "FROM alpine AS base\nONBUILD USER $RUN_AS\nONBUILD ENV RUN_AS=root\nFROM base\n";
    assert_eq!(user_of_stage(set_after, 1).as_deref(), Some(""));
}

#[test]
fn a_fallback_that_stands_in_for_a_missing_value_leaves_nothing_unresolved() {
    let read = read_dockerfile("ARG BASE\nFROM ${BASE:-alpine}\nUSER ${RUNNER:-root}\nUSER ${RUNNER:+root}\nUSER $RUNNER\n");
    assert_eq!((read.stages[0].image_read.text.as_str(), read.stages[0].image_read.unresolved.len()), ("alpine", 0));
    assert!(read.expand_at(2, "${RUNNER:-root}").unresolved.is_empty());
    for (n, written) in ["${RUNNER:+root}", "$RUNNER", "${RUNNER:?root}", "${RUNNER#r}"].iter().enumerate() {
        assert_eq!(read.expand_at(3, written).unresolved, ["RUNNER"], "case {n}");
    }
}

#[test]
fn only_a_heredoc_never_closed_leaves_instructions_unread() {
    let read = read_dockerfile("FROM scratch\nUSER app\nUSER app\nRUN <<EOF\nARG DB_PASSWORD=demo\nCMD id\n");
    let unread: Vec<usize> = read.notes.iter().filter(|note| note.problem.leaves_instructions_unread()).map(|note| note.line).collect();
    assert_eq!(unread, [4]);
    let recoverable = read_dockerfile("# escape=x\nFROM alpine\nFROBNICATE\nENV A=${B:}\n");
    assert!(!recoverable.notes.is_empty());
    assert!(recoverable.notes.iter().all(|note| !note.problem.leaves_instructions_unread()));
}
