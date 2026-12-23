//! A terminal shows each question, re-asks after an answer that is not one, and gives up after three tries or at
//! the end of input. A file's bytes are withheld when they are binary or mostly control and format characters.

use std::io::Cursor;

use saw_cli::commands::fix::question_render::content_withheld;
use saw_cli::commands::fix::terminal_questions::TerminalQuestions;
use saw_model::fix_report::questions::{ArrivedFile, DeliveryQuestion, DependencyQuestion, KEEP, REMOVE, TAKE_OUT, UNANSWERED, UncertainItem};
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn asking(typed: &str) -> TerminalQuestions<Cursor<Vec<u8>>, Vec<u8>> {
    TerminalQuestions::new(Cursor::new(typed.as_bytes().to_vec()), Vec::new())
}

fn file(preview: &str) -> UncertainItem {
    UncertainItem { path: "src/util.js".into(), category: "code-loader".into(), preview: preview.as_bytes().to_vec(), ..UncertainItem::default() }
}

fn delivery() -> DeliveryQuestion {
    let files = [("src/a.js", "1"), ("src/b.js", "2"), ("top.js", "3")].iter().map(|(path, blob)| ArrivedFile { path: SurrogateText::from(*path), blob: blob.repeat(40) }).collect();
    DeliveryQuestion { commit: "a".repeat(40), files, ..DeliveryQuestion::default() }
}

#[test]
fn a_file_answered_remove_is_removed() {
    assert_eq!(asking("remove\n").resolution(&file("x\n")).action, REMOVE);
}

#[test]
fn a_file_asked_three_times_without_an_answer_is_kept() {
    assert_eq!(asking("what\nwhy\nhow\nremove\n").resolution(&file("x\n")).action, KEEP);
}

#[test]
fn a_delivery_chosen_by_number_and_confirmed_takes_out_that_folder() {
    let answer = asking("2\nyes\n").delivery(&delivery());
    assert_eq!((answer.action.as_str(), answer.chosen), (TAKE_OUT, vec!["src/a.js".into(), "src/b.js".into()]));
}

#[test]
fn two_files_shown_alike_are_chosen_one_at_a_time() {
    let files = [&b"a\xe8.js"[..], b"a\xe9.js"].map(|name| ArrivedFile { path: decoded(name), blob: "1".repeat(40) });
    let question = DeliveryQuestion { commit: "a".repeat(40), files: files.to_vec(), ..DeliveryQuestion::default() };
    assert_eq!(asking("1.2\nyes\n").delivery(&question).chosen, [decoded(b"a\xe9.js")]);
    assert_eq!(asking("all\nyes\n").delivery(&question).chosen, [decoded(b"a\xe8.js"), decoded(b"a\xe9.js")]);
}

#[test]
fn two_folders_shown_alike_are_chosen_one_at_a_time() {
    let inside = |folder: &[u8], at: usize| decoded(&[folder, format!("/{at}.js").as_bytes()].concat());
    let (first, second) = (b"caf\xe8".as_slice(), b"caf\xe9".as_slice());
    for more_folders in [0, 25] {
        let mut paths = vec![inside(first, 1), inside(second, 1), inside(second, 2)];
        paths.extend((0..more_folders).map(|at| inside(format!("folder{at:02}/deeper").as_bytes(), 1)));
        paths.extend((0..more_folders).map(|at| inside(&[second, format!("/deeper{at:02}").as_bytes()].concat(), 3)));
        let files = paths.into_iter().map(|path| ArrivedFile { path, blob: "1".repeat(40) }).collect();
        let question = DeliveryQuestion { commit: "a".repeat(40), files, ..DeliveryQuestion::default() };
        assert_eq!(asking("1\nyes\n").delivery(&question).chosen, [inside(first, 1)]);
        assert_eq!(asking("2.1\nyes\n").delivery(&question).chosen, [inside(second, 1)]);
    }
}

#[test]
fn two_files_shown_alike_carry_their_own_mark_and_count() {
    let (first, second) = (decoded(b"a\xe8.js"), decoded(b"a\xe9.js"));
    let files = [(&first, "1"), (&second, "2")].map(|(path, blob)| ArrivedFile { path: path.clone(), blob: blob.repeat(40) });
    let named_by = vec![(first, 2), (second, 0)];
    let mut terminal = asking("");
    terminal.delivery(&DeliveryQuestion { commit: "a".repeat(40), files: files.to_vec(), named_by, ..DeliveryQuestion::default() });
    let said = String::from_utf8(terminal.into_prompts()).unwrap();
    assert!(said.contains("1.1 a\u{fffd}.js [111111111111] (named by 2)   1.2 a\u{fffd}.js [222222222222] (named by none)"), "{said}");
}

#[test]
fn a_habitual_yes_is_re_asked_with_a_hint() {
    let mut terminal = asking("y\n");
    assert_eq!(terminal.delivery(&delivery()).action, UNANSWERED);
    let said = String::from_utf8(terminal.into_prompts()).unwrap();
    assert!(said.contains("  'y' is not an answer here — type 'all' to take out every file listed"), "{said}");
}

#[test]
fn a_package_answered_yes_is_taken_out_and_enter_keeps_it() {
    let package = DependencyQuestion { name: "evil".into(), versions: vec!["1.0.0".into()], declared_in: vec!["package.json".into()], proposed: Vec::new() };
    assert_eq!(asking("yes\n").dependency(&package).action, TAKE_OUT);
    assert_eq!(asking("\n").dependency(&package).action, KEEP);
    assert_eq!(asking("maybe\nmaybe\nmaybe\n").dependency(&package).action, UNANSWERED);
}

#[test]
fn bytes_mostly_format_or_bidi_characters_are_withheld_and_ordinary_text_is_shown() {
    assert!(!content_withheld(&file("hello\nworld\n")));
    assert!(content_withheld(&file("\u{200b}\u{200b}\u{200b}ab")));
    assert!(content_withheld(&file("\u{202e}\u{2066}x")));
    assert!(content_withheld(&file("\u{e000}\u{e001}x")));
    assert!(!content_withheld(&file("\u{2028}\u{2029}abc")));
    assert!(content_withheld(&file("")));
}
