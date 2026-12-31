//! Variables in effect at each instruction: declaration order, the last value set, stages built on
//! one another, references not applied exactly, and the limits on expanded size and stage depth.

use saw_utils::dockerfile::{MOST_HELD_CHARACTERS, MOST_LISTED_NAMES, MOST_NAME_CHARACTERS, MOST_SUBSTITUTED_CHARACTERS, ReadProblem, VariableSource, expand_word, read_dockerfile};

#[test]
fn an_arg_with_a_value_replaces_an_earlier_env_value() {
    let read = read_dockerfile("FROM scratch\nENV X=env\nARG X=arg\nLABEL result=$X\nARG X\nENV Y=env\nARG Y\nRUN true\n");
    assert_eq!(read.expand_at(3, "$X").text, "arg");
    assert_eq!(read.variables_before(3).get("X").map(|variable| variable.source), Some(VariableSource::Arg));
    assert_eq!(read.variables_before(7).value("X"), Some("arg"));
    assert_eq!(read.variables_before(7).get("Y").map(|variable| (variable.source, variable.value.as_deref())), Some((VariableSource::Env, Some("env"))));
}

#[test]
fn a_later_stage_gets_back_an_env_value_an_arg_set_over() {
    let read = read_dockerfile("FROM scratch AS base\nENV X=env\nARG X=arg\nARG Z=zed\nENV W=$Z\nFROM base\nRUN true\n");
    let later = read.variables_before(6);
    assert_eq!(later.get("X").map(|variable| (variable.source, variable.value.as_deref())), Some((VariableSource::Env, Some("env"))));
    assert_eq!(later.value("W"), Some("zed"));
    assert_eq!(read.expand_at(6, "$X-$Z").text, "env-zed");
}

#[test]
fn arg_declarations_read_in_order_within_one_instruction() {
    let read = read_dockerfile("ARG A=one B=$A\nFROM app:$B\nARG C=two D=${C}-x\nRUN true\n");
    assert_eq!(read.stages[0].image.tag.as_deref(), Some("one"));
    assert_eq!(read.variables_before(3).value("D"), Some("two-x"));
}

#[test]
fn an_arg_declared_again_without_a_value_keeps_the_earlier_one() {
    let read = read_dockerfile("ARG A=one\nARG A\nFROM app:$A\nARG B=two\nARG B\nRUN true\n");
    assert_eq!(read.stages[0].image.tag.as_deref(), Some("one"));
    assert_eq!(read.variables_before(5).value("B"), Some("two"));
}

#[test]
fn env_keys_expand_like_their_values() {
    let read = read_dockerfile("FROM alpine\nENV PREFIX=APP\nENV ${PREFIX}_MODE=production PREFIX=OTHER\nRUN true\n");
    let scope = read.variables_before(3);
    assert_eq!((scope.value("APP_MODE"), scope.value("PREFIX")), (Some("production"), Some("OTHER")));
}

#[test]
fn a_repeated_stage_name_resolves_to_the_latest_earlier_stage() {
    let read = read_dockerfile("FROM alpine AS base\nENV V=first\nFROM alpine AS base\nENV V=second\nFROM base\nRUN true\n");
    assert_eq!(read.stages[2].base_stage, Some(1));
    assert_eq!(read.variables_before(5).value("V"), Some("second"));
    assert_eq!(read.stage_named("BASE").map(|stage| stage.index), Some(1));
}

#[test]
fn values_resting_on_inexact_references_stay_marked() {
    let read = read_dockerfile("ARG A=alpine\nARG B=${A#al}\nFROM $B\nENV C=${A:?unset} D=$UNSET\nENV E=$C$D\nRUN true\n");
    assert_eq!(read.stages[0].image_read.inexact, ["A"]);
    let scope = read.variables_before(5);
    let rests_on = scope.get("E").map(|variable| (variable.inexact.clone(), variable.unresolved.clone()));
    assert_eq!(rests_on, Some((vec!["A".to_string()], vec!["A".to_string(), "UNSET".to_string()])));
}

#[test]
fn doubling_values_stop_at_the_size_limits_and_are_noted() {
    let mut text = String::from("ARG A0=abcdefgh\n");
    for step in 1..=40 {
        text.push_str(&format!("ARG A{step}=${{A{previous}}}${{A{previous}}}\n", previous = step - 1));
    }
    text.push_str("FROM alpine:$A40\nENV B0=abcdefgh\n");
    for step in 1..=40 {
        text.push_str(&format!("ENV B{step}=$B{previous}$B{previous} C{step}=$B{previous}\n", previous = step - 1));
    }
    text.push_str("RUN true\n");
    let read = read_dockerfile(&text);
    assert!(read.notes.iter().any(|note| matches!(&note.problem, ReadProblem::ValueCutShort(name) if name == "A11")));
    assert!(read.stages[0].image_read.inexact.contains(&"A40".to_string()));
    assert!(read.stages[0].image.tag.as_ref().is_some_and(|tag| tag.len() <= MOST_SUBSTITUTED_CHARACTERS));
    let scope = read.variables_before(read.instructions.len() - 1);
    let held: usize = scope.entries().iter().map(|variable| variable.value.as_ref().map_or(0, String::len)).sum();
    assert!(held <= MOST_HELD_CHARACTERS);
    assert!(scope.get("B40").is_some_and(|variable| variable.inexact.contains(&"B25".to_string())));
}

#[test]
fn fifty_thousand_chained_stages_read_and_query_on_a_small_stack() {
    let mut text = String::from("FROM alpine AS s0\nUSER app\nENV ROOT_VALUE=kept\n");
    for stage in 1..50_000 {
        text.push_str(&format!("FROM s{} AS s{stage}\n", stage - 1));
    }
    text.push_str("RUN true\n");
    let answers = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let read = read_dockerfile(&text);
            let last = read.instructions.len() - 1;
            let user = read.final_stage().and_then(|stage| read.user_in_effect(stage)).map(|user| user.instruction.line);
            (read.stages.len(), read.final_stage().and_then(|stage| stage.base_stage), user, read.expand_at(last, "$ROOT_VALUE").text)
        })
        .expect("a thread starts")
        .join()
        .expect("the reader keeps within the stack");
    assert_eq!(answers, (50_000, Some(49_998), Some(2), String::from("kept")));
}

#[test]
fn a_discarded_alternative_leaves_the_substitution_room_alone() {
    let big = "b".repeat(MOST_SUBSTITUTED_CHARACTERS);
    let lookup = |name: &str| match name {
        "SET" => Some("v"),
        "BIG" => Some(big.as_str()),
        _ => None,
    };
    let kept = expand_word("${SET:-$BIG}$SET", '\\', &lookup);
    assert_eq!((kept.text.as_str(), kept.cut_short), ("vv", false));
    assert_eq!(expand_word("${SET:+x$BIG}", '\\', &|name| (name == "NONE").then_some("")).cut_short, false);
    let used = expand_word("${NONE:-$BIG}$SET", '\\', &lookup);
    assert_eq!((used.text.len(), used.cut_short), (MOST_SUBSTITUTED_CHARACTERS, true));
}

#[test]
fn ten_thousand_chained_args_keep_a_bounded_list_of_names_each() {
    let mut text = String::from("ARG A0=$X0\n");
    for step in 1..10_000 {
        text.push_str(&format!("ARG A{step}=$A{previous}$X{step}\n", previous = step - 1));
    }
    text.push_str("FROM alpine\n");
    let read = read_dockerfile(&text);
    let globals = read.global_variables();
    let retained: usize = globals.entries().iter().map(|variable| variable.unresolved.len() + variable.inexact.len()).sum();
    assert!(retained <= globals.entries().len() * MOST_LISTED_NAMES, "{retained}");
    assert!(globals.get("A9999").is_some_and(|last| last.names_cut_short && last.unresolved.len() == MOST_LISTED_NAMES));
    assert!(read.notes.iter().any(|note| matches!(&note.problem, ReadProblem::ValueCutShort(name) if name == "A9999")));
}

#[test]
fn a_long_name_chained_through_ten_thousand_args_is_not_copied_into_each() {
    let mut text = format!("ARG A0=${}\n", "N".repeat(100_000));
    for step in 1..10_000 {
        text.push_str(&format!("ARG A{step}=$A{previous}\n", previous = step - 1));
    }
    text.push_str("FROM alpine\n");
    let globals = read_dockerfile(&text).global_variables();
    let held: usize = globals.entries().iter().flat_map(|variable| variable.unresolved.iter().chain(&variable.inexact)).map(String::len).sum();
    assert!(held <= globals.entries().len() * MOST_LISTED_NAMES * MOST_NAME_CHARACTERS, "{held}");
    assert!(globals.get("A0").is_some_and(|first| first.names_cut_short && first.unresolved.is_empty()));
    assert!(globals.get("A9999").is_some_and(|last| last.names_cut_short));
}

#[test]
fn an_env_key_cut_short_keeps_that_status() {
    let read = read_dockerfile(&format!("FROM alpine\nENV P={}\nENV ${{P}}=ok\nRUN true\n", "A".repeat(MOST_SUBSTITUTED_CHARACTERS + 1)));
    let scope = read.variables_before(3);
    let key = "A".repeat(MOST_SUBSTITUTED_CHARACTERS);
    let stored = scope.get(&key).expect("the key read within the limit is stored");
    assert_eq!(stored.value.as_deref(), Some("ok"));
    assert_eq!(stored.inexact, ["${P}"]);
    assert!(read.expand_at(3, &format!("${{{key}}}")).inexact.contains(&"${P}".to_string()));
}
