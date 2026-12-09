//! The YAML reader returns main's values and refusals, and stays bounded on hostile input.

use saw_model::data_value::{Value, documents_in_memory};
use saw_detect::yaml::{MAX_NESTING, load, load_all};
use saw_model::python_text::exception::PythonException;

#[test]
fn a_mapping_keeps_its_first_key_and_takes_the_last_value() {
    let value = load("a: 1\nb: 2\na: 3\ntrue: x\n1: y\n").unwrap();
    let entries = value.as_map().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries.get(0), Some((Value::Text("a".into()), Value::Integer(3))));
    assert_eq!(entries.get(2), Some((Value::Bool(true), Value::Text("y".into()))));
}

#[test]
fn an_alias_shares_the_collection_it_names() {
    let value = load("a: &x [1]\nb: *x\nc: &y [*y]\n").unwrap();
    let (Some(Value::List(first)), Some(Value::List(second))) = (value.get("a"), value.get("b")) else { panic!("{value:?}") };
    assert_eq!(first.identity(), second.identity());
    let Some(Value::List(itself)) = value.get("c") else { panic!("{value:?}") };
    assert!(matches!(itself.get(0), Some(Value::List(inner)) if inner.identity() == itself.identity()));
    assert_eq!(value.get("c").unwrap().python_repr(), "[[...]]");
}

#[test]
fn a_stream_of_documents_is_refused_with_mains_words() {
    let error = load("--- a\n--- b\n").unwrap_err();
    assert_eq!(error.exception(), PythonException::YAMLError);
    assert!(error.to_string().starts_with("expected a single document in the stream"), "{error}");
    assert_eq!(load_all("--- a\n--- b\n").unwrap().len(), 2);
}

#[test]
fn nesting_past_mains_recursion_limit_is_refused_without_overflowing() {
    let deep = format!("{}{}", "[".repeat(MAX_NESTING + 1), "]".repeat(MAX_NESTING + 1));
    assert_eq!(load(&deep).unwrap_err().exception(), PythonException::RecursionError);
    let deepest = format!("{}{}", "[".repeat(MAX_NESTING), "]".repeat(MAX_NESTING));
    assert!(load(&deepest).is_ok());
}

#[test]
fn merges_repeated_without_end_finish() {
    let mut text = String::from("a0: &a0 {k: 1}\n");
    for level in 1..60 {
        text.push_str(&format!("a{level}: &a{level} {{<<: [*a{prior}, *a{prior}], k{level}: 1}}\n", prior = level - 1));
    }
    let value = load(&text).unwrap();
    assert_eq!(value.get("a59").as_ref().and_then(Value::as_map).map(|entries| entries.len()), Some(60));
}

#[test]
fn a_tag_the_safe_loader_lacks_is_refused() {
    let error = load("!!python/tuple [a]").unwrap_err();
    assert!(error.to_string().starts_with("could not determine a constructor for the tag 'tag:yaml.org,2002:python/tuple'"), "{error}");
}

#[test]
fn a_document_that_holds_itself_is_freed_when_its_values_are_dropped() {
    let before = documents_in_memory();
    let cyclic = "a: &a [*a, {b: *a}]\nm: &m {self: *m, list: *a}\nmerged: {<<: *m, x: 1}\npairs: !!omap [k: *a]\n";
    for _ in 0..2000 {
        let value = load(cyclic).unwrap();
        assert_eq!(documents_in_memory(), before + 1);
        drop(value);
        assert!(load("a: &a [*a]\nset: !!set {? *a}\n").is_err());
    }
    assert_eq!(documents_in_memory(), before);
    let kept = load(cyclic).unwrap().get("a").unwrap();
    assert_eq!(documents_in_memory(), before + 1);
    assert_eq!(kept.python_repr(), "[[...], {'b': [...]}]");
    drop(kept);
    assert_eq!(documents_in_memory(), before);
}
