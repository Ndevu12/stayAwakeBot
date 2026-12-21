//! Puts each question to the operator on a terminal and reads the typed answer, re-asking up to three times.

use std::io::{BufRead, Write};

use saw_model::fix_report::questions::{Answer, DeliveryAnswer, DeliveryQuestion, DependencyAnswer, DependencyQuestion, KEEP, Question, REMOVE, RESTORE, Resolution, Resolver, SUPPLY, TAKE_OUT, UNANSWERED, UncertainItem};
use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

use super::question_render::{FOLDERS_LISTED, FolderGroup, NAMES_LISTED_PER_FOLDER, delivery_groups, render_delivery, render_dependency, render_item};
use super::supplied_file::read_supplied_file;

const TRIES: usize = 3;
const REMOVE_WORDS: [&str; 4] = ["remove", "r", "yes", "y"];
const RESTORE_WORDS: [&str; 2] = ["restore", "re"];
const SUPPLY_WORDS: [&str; 2] = ["supply", "su"];
const KEEP_WORDS: [&str; 7] = ["keep", "k", "no", "n", "skip", "s", ""];
const DELIVERY_KEEP: [&str; 5] = ["keep", "k", "no", "n", ""];
const HABITUAL_YES: [&str; 4] = ["yes", "y", "remove", "r"];
const CHOOSE: &str = "type 'all' to take out every file listed, or the numbers to take out (e.g. 1 2.3), or press Enter to keep them all > ";
const CONFIRM: &str = "type 'yes' to take them out, or press Enter to keep them all > ";
const REMOVE_DEPENDENCY: &str = "type 'yes' to remove it from your project, or press Enter to keep it > ";
const SHOWN_IN_CONFIRMATION: usize = 3;

/// Asks on a terminal: answers typed on the input, questions and prompts written to the error stream.
pub struct TerminalQuestions<R: BufRead, W: Write> {
    typed: R,
    prompts: W,
}

fn file_prompt(can_restore: bool, can_supply: bool) -> String {
    let mut parts = vec!["type 'remove' to delete it from every commit that carries it"];
    if can_restore {
        parts.push("'restore' to put back the clean version");
    }
    if can_supply {
        parts.push("'supply' to replace it with a file you provide");
    }
    format!("{}, or press Enter to keep > ", parts.join(", "))
}

fn number(text: &str, highest: usize) -> Option<usize> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<usize>().ok().filter(|value| (1..=highest).contains(value))
}

fn chosen(answer: &str, groups: &[FolderGroup], every: &[String]) -> Option<Vec<String>> {
    let replaced = answer.replace(',', " ");
    let words: Vec<&str> = replaced.split(is_space).filter(|word| !word.is_empty()).collect();
    if words == ["all"] {
        return Some(every.to_vec());
    }
    let mut picked: Vec<String> = Vec::new();
    for word in words {
        let (group_text, entry_text) = match word.split_once('.') {
            Some((group, entry)) => (group, Some(entry)),
            None => (word, None),
        };
        let paths = &groups[number(group_text, groups.len())? - 1].1;
        match entry_text {
            None => picked.extend(paths.iter().cloned()),
            Some(entry) => picked.push(paths[number(entry, paths.len().min(NAMES_LISTED_PER_FOLDER))? - 1].clone()),
        }
    }
    let mut once: Vec<String> = Vec::new();
    for path in picked {
        if !once.contains(&path) {
            once.push(path);
        }
    }
    (!once.is_empty()).then_some(once)
}

fn lowered(answer: &str) -> String {
    answer.trim_matches(is_space).to_lowercase()
}

impl<R: BufRead, W: Write> TerminalQuestions<R, W> {
    /// Ask on these streams: answers typed on the first, questions written to the second.
    pub fn new(typed: R, prompts: W) -> Self {
        TerminalQuestions { typed, prompts }
    }

    /// Give back the stream the questions were written to.
    pub fn into_prompts(self) -> W {
        self.prompts
    }

    fn say(&mut self, text: &str) {
        let _ = writeln!(self.prompts, "{text}");
    }

    /// Write a prompt and read one typed line without its line ending, None at the end of input.
    fn ask_line(&mut self, prompt: &str) -> Option<String> {
        write!(self.prompts, "{prompt}").ok()?;
        self.prompts.flush().ok()?;
        let mut read = Vec::new();
        if self.typed.read_until(b'\n', &mut read).ok()? == 0 {
            return None;
        }
        let line = String::from_utf8(read).ok()?;
        Some(line.trim_end_matches(['\r', '\n']).to_string())
    }

    /// Show an uncertain file and read whether to remove, restore, supply or keep it.
    pub fn resolution(&mut self, item: &UncertainItem) -> Resolution {
        self.say(&render_item(item));
        let (can_restore, can_supply) = (item.restore_candidate.is_some(), item.keep_content);
        let prompt = file_prompt(can_restore, can_supply);
        for _ in 0..TRIES {
            let Some(answer) = self.ask_line(&prompt) else { break };
            let choice = lowered(&answer);
            if REMOVE_WORDS.contains(&choice.as_str()) {
                return Resolution { action: REMOVE.into(), ..Resolution::default() };
            }
            if can_restore && RESTORE_WORDS.contains(&choice.as_str()) {
                return Resolution { action: RESTORE.into(), restore: item.restore_candidate.clone(), supply: None };
            }
            if can_supply && SUPPLY_WORDS.contains(&choice.as_str()) {
                if let Some(content) = self.ask_line("  path to the replacement file > ").and_then(|path| read_supplied_file(&path)) {
                    return Resolution { action: SUPPLY.into(), restore: None, supply: Some(content) };
                }
                continue;
            }
            if KEEP_WORDS.contains(&choice.as_str()) {
                break;
            }
        }
        Resolution::default()
    }

    fn confirmed(&mut self, picked: &[String]) -> &'static str {
        let names: Vec<String> = picked.iter().take(SHOWN_IN_CONFIRMATION).map(|path| plain(&SurrogateText::from(path.as_str()), PLAIN_LIMIT)).collect();
        let more = picked.len().saturating_sub(SHOWN_IN_CONFIRMATION);
        self.say(&format!("  saw will take out {} file(s) from every commit that still holds them as they were added: {}{}.", picked.len(), names.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() }));
        for _ in 0..TRIES {
            let Some(answer) = self.ask_line(&format!("  {CONFIRM}")) else { return UNANSWERED };
            let choice = lowered(&answer);
            if choice == "yes" {
                return TAKE_OUT;
            }
            if DELIVERY_KEEP.contains(&choice.as_str()) {
                return KEEP;
            }
        }
        UNANSWERED
    }

    /// Show one delivery and read which of its files to take out.
    pub fn delivery(&mut self, question: &DeliveryQuestion) -> DeliveryAnswer {
        self.say(&render_delivery(question));
        let groups: Vec<FolderGroup> = delivery_groups(question).into_iter().take(FOLDERS_LISTED).collect();
        let every: Vec<String> = question.files.iter().map(|file| file.path.with_surrogates_replaced()).collect();
        let mut hint = String::new();
        for _ in 0..TRIES {
            let Some(answer) = self.ask_line(&format!("  {hint}{CHOOSE}")) else { return DeliveryAnswer::default() };
            let choice = lowered(&answer);
            if DELIVERY_KEEP.contains(&choice.as_str()) {
                return DeliveryAnswer { action: KEEP.into(), chosen: Vec::new() };
            }
            if HABITUAL_YES.contains(&choice.as_str()) {
                hint = format!("'{}' is not an answer here — ", plain(&SurrogateText::from(choice.as_str()), PLAIN_LIMIT));
                continue;
            }
            let Some(picked) = chosen(&choice, &groups, &every) else {
                hint = "that names nothing listed — ".to_string();
                continue;
            };
            let decision = self.confirmed(&picked);
            return DeliveryAnswer { action: decision.into(), chosen: if decision == TAKE_OUT { picked } else { Vec::new() } };
        }
        DeliveryAnswer::default()
    }

    /// Show one known-malicious package and read whether to remove it from the project's manifests.
    pub fn dependency(&mut self, question: &DependencyQuestion) -> DependencyAnswer {
        self.say(&render_dependency(question));
        let mut hint = String::new();
        for _ in 0..TRIES {
            let Some(answer) = self.ask_line(&format!("  {hint}{REMOVE_DEPENDENCY}")) else { return DependencyAnswer::default() };
            let choice = lowered(&answer);
            if choice == "yes" {
                return DependencyAnswer { action: TAKE_OUT.into() };
            }
            if DELIVERY_KEEP.contains(&choice.as_str()) {
                return DependencyAnswer { action: KEEP.into() };
            }
            hint = format!("'{}' is not an answer here — ", plain(&SurrogateText::from(choice.as_str()), PLAIN_LIMIT));
        }
        DependencyAnswer::default()
    }
}

impl<R: BufRead, W: Write> Resolver for TerminalQuestions<R, W> {
    fn resolve(&mut self, question: &Question) -> Answer {
        match question {
            Question::Finding(item) => Answer::Finding(self.resolution(item)),
            Question::Delivery(asked) => Answer::Delivery(self.delivery(asked)),
            Question::Dependency(asked) => Answer::Dependency(self.dependency(asked)),
        }
    }
}
