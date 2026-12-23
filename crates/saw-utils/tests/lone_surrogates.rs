//! Text holding lone surrogates decodes, splits, quotes, searches and resolves as Python reads a `str`
//! that holds them.

use saw_utils::characters::{is_digit, is_identifier, is_space, is_word, point_holds};
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::encodings::unicode_escape::{EscapeError, decode};
use saw_utils::invocation::{program_name, resolve_invocation};
use saw_utils::patterns::Pattern;
use saw_utils::shell_words::{Splitting, quote, split};

const HIGH: u32 = 0xD800;
const LOW: u32 = 0xDC80;

fn points(text: &str, lone: u32) -> SurrogateText {
    SurrogateText::CodePoints(text.chars().map(|ch| if ch == '~' { lone } else { u32::from(ch) }).collect())
}

#[test]
fn an_escape_of_a_surrogate_decodes_to_a_lone_surrogate_and_pairs_stay_apart() {
    assert_eq!(decode("\\ud800"), Ok(SurrogateText::CodePoints(vec![HIGH])));
    assert_eq!(decode("a\\U0000dc80b"), Ok(points("a~b", LOW)));
    assert_eq!(decode("\\ud83d\\ude00"), Ok(SurrogateText::CodePoints(vec![0xD83D, 0xDE00])));
    assert_eq!(decode("\\U00110000"), Err(EscapeError::PastLastCodePoint));
    assert_eq!(decode(points("~\\x41", HIGH).view()), Ok(points("~A", HIGH)));
}

#[test]
fn a_lone_surrogate_stays_inside_its_word_and_is_quoted() {
    let shell = Splitting { operators: true, comments: true };
    assert_eq!(split(points("echo a~b 'c~'|x", HIGH).view(), shell), Ok(vec![SurrogateText::from("echo"), points("a~b", HIGH), points("c~", HIGH), "|".into(), "x".into()]));
    assert_eq!(quote(points("~", HIGH).view()), points("'~'", HIGH));
    assert_eq!(quote(points("it's~", LOW).view()), points("'it'\"'\"'s~'", LOW));
}

#[test]
fn a_lone_surrogate_answers_no_character_rule_and_keeps_its_case() {
    assert!(!is_identifier(points("a~", HIGH).view()) && is_identifier("a"));
    assert!([is_space, is_word, is_digit].iter().all(|rule| !point_holds(HIGH, *rule) && !point_holds(LOW, *rule)));
    assert_eq!(points("AB~C", HIGH).view().lowercase(), points("ab~c", HIGH));
    assert!(points("x~", HIGH).view().split_once('=').is_none());
    let assignment = points("A=~", HIGH);
    let (name, value) = assignment.view().split_once('=').unwrap_or((SurrogateStr::Text(""), SurrogateStr::Text("")));
    assert!(name.is("A") && value.points().eq([HIGH]));
}

#[test]
fn patterns_search_and_replace_around_a_lone_surrogate() -> Result<(), saw_utils::patterns::PatternError> {
    let word = Pattern::new(r"\w+")?;
    let text = points("ab~cd", HIGH);
    assert_eq!(word.find_all_text(text.view())?.len(), 2);
    assert_eq!(word.replace_all_text(text.view(), &mut |_| SurrogateText::from("w"))?, points("w~w", HIGH));
    assert!(Pattern::new(r"\A\S+\Z")?.is_full_match_text(text.view())? && !Pattern::new(r"\s")?.is_match_text(text.view())?);
    let past_surrogates = Pattern::new(r"[\uE000-\uFFFF]")?;
    assert!(!past_surrogates.is_match_text(text.view())? && past_surrogates.is_match_text(SurrogateStr::Text("\u{FFFD}"))?);
    Ok(())
}

#[test]
fn a_word_holding_a_lone_surrogate_resolves_as_a_program_or_an_operand() {
    let argv = [SurrogateText::from("node"), points("a~.js", HIGH)];
    assert_eq!(resolve_invocation(&argv).payload_path, Some(points("a~.js", HIGH)));
    assert_eq!(program_name(points("/usr/bin/NO~DE.exe", HIGH).view()), points("no~de", HIGH));
    let argv = [points("no~de", HIGH), SurrogateText::from("x")];
    assert_eq!(resolve_invocation(&argv).interpreter, Some(points("no~de", HIGH)));
}

#[test]
fn text_sorts_by_code_point_a_lone_surrogate_before_the_replacement_character() {
    let mut paths = vec![SurrogateText::from("a\u{FFFD}"), points("a~", 0xDCFF), points("a~", 0xDC80), SurrogateText::from("a\u{E000}"), SurrogateText::from("a")];
    paths.sort();
    assert_eq!(paths, vec![SurrogateText::from("a"), points("a~", 0xDC80), points("a~", 0xDCFF), SurrogateText::from("a\u{E000}"), SurrogateText::from("a\u{FFFD}")]);
}

#[test]
fn a_piece_of_text_is_replaced_at_every_copy_and_never_inside_another_name() {
    let home = points("/home/caf~", 0xDCE9);
    let replaced = |text: SurrogateText| text.view().replace_text(home.view(), "~");
    assert_eq!(replaced(points("/home/caf~/work", 0xDCE9)), SurrogateText::from("~/work"));
    assert_eq!(replaced(points("/home/caf~/work", 0xDCE8)), points("/home/caf~/work", 0xDCE8));
    assert_eq!(points("a/a~", HIGH).view().replace_text("a".into(), "b"), points("b/b~", HIGH));
    assert_eq!(points("a~", HIGH).view().replace_text("".into(), "b"), points("a~", HIGH));
}
