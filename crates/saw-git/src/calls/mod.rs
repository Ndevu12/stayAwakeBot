//! The git calls saw makes, each declared once by its exact shape and filled with checked values.

mod feeds;
pub mod location_options;
mod registered;
pub mod signing_options;
mod slots;
pub mod typed_options;

pub use feeds::Feed;
pub use registered::*;
pub use slots::{SCOPE_FILE_VARIABLES, Slot};

use crate::contexts::Context;
use crate::{GitError, refusal};

const NOT_REGISTERED: &str = "not one of the git calls saw makes";
const SHOWN_WORDS: usize = 3;

/// One word of a call's arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Word {
    /// A fixed word.
    Fixed(&'static str),
    /// One value of the slot's kind, never starting with `-`.
    Value(Slot),
    /// A fixed prefix joined to one value of the slot's kind.
    Joined(&'static str, Slot),
    /// Any number of values of the slot's kind at the end, each never starting with `-`.
    Each(Slot),
    /// Any number of values of the slot's kind, each after the fixed option and never starting with `-`.
    EachAfter(&'static str, Slot),
    /// The words of a command the operator typed, at the end, options included.
    AsTyped,
}

/// The settings a call runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settings {
    /// saw's own settings, given before the call's words.
    Hardened,
    /// The settings the repository and the operator hold, for a call that reads them.
    ReadsSettings,
    /// The operator's settings with those the operator's environment gives.
    OperatorEnvironment,
}

/// One git call saw makes.
#[derive(Debug)]
pub struct Shape {
    context: Context,
    globals: &'static [&'static str],
    subcommand: &'static str,
    words: &'static [Word],
    paths: bool,
    settings_file: bool,
    git_dir: bool,
    settings: Settings,
    feed: Feed,
    saw_settings: bool,
    commands_repository: bool,
    typed: bool,
    private_index: bool,
    signs: bool,
    signing: bool,
}

impl Shape {
    const fn new(context: Context, subcommand: &'static str, words: &'static [Word]) -> Shape {
        Shape { context, globals: &[], subcommand, words, paths: false, settings_file: false, git_dir: false, settings: Settings::Hardened, feed: Feed::Nothing, saw_settings: false, commands_repository: false, typed: false, private_index: false, signs: false, signing: false }
    }

    const fn after(self, globals: &'static [&'static str]) -> Shape {
        Shape { globals, ..self }
    }

    const fn taking_paths(self) -> Shape {
        Shape { paths: true, ..self }
    }

    const fn reading_a_settings_file(self) -> Shape {
        Shape { settings_file: true, ..self }
    }

    const fn in_a_git_dir(self) -> Shape {
        Shape { git_dir: true, ..self }
    }

    const fn reading_settings(self) -> Shape {
        Shape { settings: Settings::ReadsSettings, ..self }
    }

    const fn under_operator_environment(self) -> Shape {
        Shape { settings: Settings::OperatorEnvironment, ..self }
    }

    const fn fed(self, feed: Feed) -> Shape {
        Shape { feed, ..self }
    }

    /// Let the call take the operator's signing settings before its subcommand.
    const fn signing_as_the_operator(self) -> Shape {
        Shape { signing: true, ..self }
    }

    const fn on_a_private_index(self) -> Shape {
        Shape { private_index: true, ..self }
    }

    const fn given_saw_settings(self) -> Shape {
        Shape { saw_settings: true, ..self }
    }

    const fn naming_the_commands_repository(self) -> Shape {
        Shape { commands_repository: true, ..self }
    }

    const fn replaying_a_typed_command(self) -> Shape {
        Shape { typed: true, ..self }
    }

    const fn signing_its_commit(self) -> Shape {
        Shape { signs: true, ..self }
    }

    /// The context the call runs under.
    pub fn context(&self) -> Context {
        self.context
    }

    /// The git subcommand the call runs.
    pub fn subcommand(&self) -> &'static str {
        self.subcommand
    }

    /// The settings the call runs under.
    pub fn settings(&self) -> Settings {
        self.settings
    }

    /// Whether paths follow the call's `--`.
    pub fn takes_paths(&self) -> bool {
        self.paths
    }

    /// Whether the call reads one named settings file.
    pub fn reads_a_settings_file(&self) -> bool {
        self.settings_file
    }

    /// What the call reads on its input.
    pub fn feed(&self) -> Feed {
        self.feed
    }

    /// Whether the call writes only an index its environment names.
    pub fn needs_a_private_index(&self) -> bool {
        self.private_index
    }

    /// Whether the call takes the settings saw gives it through its environment.
    pub fn takes_saw_settings(&self) -> bool {
        self.saw_settings
    }

    /// Whether the call may name the repository the operator's command names, by that command's options.
    pub fn names_the_commands_repository(&self) -> bool {
        self.commands_repository
    }

    /// Whether the call replays a command the operator typed, its words and options given as typed.
    pub fn replays_a_typed_command(&self) -> bool {
        self.typed
    }

    /// Whether the call makes a commit signed with the settings its caller gives.
    pub fn signs_its_commit(&self) -> bool {
        self.signs
    }

    /// Whether the call may name another git folder.
    pub fn takes_a_git_dir(&self) -> bool {
        self.git_dir
    }

    /// The call with no values.
    pub fn call(&'static self) -> Call {
        Call { shape: self, values: Vec::new(), signing: Vec::new() }
    }

    /// The call with these values for its slots, in order.
    pub fn with(&'static self, values: &[&str]) -> Call {
        Call { shape: self, values: values.iter().map(|value| value.as_bytes().to_vec()).collect(), signing: Vec::new() }
    }

    /// The call with these bytes for its slots, in order.
    pub fn with_bytes(&'static self, values: &[&[u8]]) -> Call {
        Call { shape: self, values: values.iter().map(|value| value.to_vec()).collect(), signing: Vec::new() }
    }

    /// The words after the subcommand, in order.
    pub fn words(&self) -> &'static [Word] {
        self.words
    }

    /// Count the single values the words from `at` on take.
    fn values_from(&self, at: usize) -> usize {
        self.words[at..].iter().filter(|word| matches!(word, Word::Value(_) | Word::Joined(..))).count()
    }

    /// The kinds of the call's slots, in order.
    pub fn slots(&self) -> Vec<Slot> {
        self.words
            .iter()
            .filter_map(|word| match word {
                Word::Fixed(_) | Word::AsTyped => None,
                Word::Value(kind) | Word::Joined(_, kind) | Word::Each(kind) | Word::EachAfter(_, kind) => Some(*kind),
            })
            .collect()
    }

    /// Whether the shape is in the registry.
    pub fn is_registered(&self) -> bool {
        ALL.iter().any(|registered| std::ptr::eq(*registered, self))
    }
}

/// One registered git call with the values for its slots.
#[derive(Debug, Clone)]
pub struct Call {
    shape: &'static Shape,
    values: Vec<Vec<u8>>,
    signing: Vec<String>,
}

/// A call's arguments: git's own options, the subcommand and the subcommand's words, each word the bytes git takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arguments {
    pub globals: Vec<String>,
    pub subcommand: String,
    pub words: Vec<Vec<u8>>,
}

impl Arguments {
    /// Every argument in order as text, a byte that is not UTF-8 written as U+FFFD.
    pub fn all(&self) -> Vec<String> {
        let words = self.words.iter().map(|word| String::from_utf8_lossy(word).into_owned());
        self.globals.iter().chain(std::iter::once(&self.subcommand)).cloned().chain(words).collect()
    }
}

impl Call {
    /// The call made with the operator's signing settings, given as `-c key=value` pairs.
    pub fn signed_with(mut self, settings: &[String]) -> Call {
        self.signing = settings.to_vec();
        self
    }

    /// The call's shape.
    pub fn shape(&self) -> &'static Shape {
        self.shape
    }

    /// The first argument the call gives git.
    pub fn first_word(&self) -> &'static str {
        self.shape.globals.first().copied().unwrap_or(self.shape.subcommand)
    }

    /// The first few arguments, values written as given, for naming the call.
    pub fn shown(&self) -> String {
        let mut values = self.values.iter().map(|value| String::from_utf8_lossy(value).into_owned());
        let mut words: Vec<String> = self.shape.globals.iter().map(|global| global.to_string()).collect();
        words.push(self.shape.subcommand.to_string());
        for (at, word) in self.shape.words.iter().enumerate() {
            match word {
                Word::Fixed(fixed) => words.push(fixed.to_string()),
                Word::EachAfter(option, _) => {
                    let repeated = values.len().saturating_sub(self.shape.values_from(at + 1));
                    for value in values.by_ref().take(repeated) {
                        words.extend([option.to_string(), value]);
                    }
                }
                Word::Value(_) => words.extend(values.next()),
                Word::Joined(prefix, _) => words.extend(values.next().map(|value| format!("{prefix}{value}"))),
                Word::Each(_) | Word::AsTyped => words.extend(values.by_ref()),
            }
        }
        words.truncate(SHOWN_WORDS);
        words.join(" ")
    }

    /// Write the call's arguments, or say why it is not a registered call with fitting values.
    pub fn arguments(&self) -> Result<Arguments, String> {
        if !self.shape.is_registered() {
            return Err(NOT_REGISTERED.into());
        }
        let mut values = self.values.iter();
        let mut words = Vec::new();
        let unfilled = |kind: Slot| format!("the call takes {} the caller did not give", kind.name());
        let unfit = |kind: Slot, value: &[u8]| format!("`{}` is not {}", String::from_utf8_lossy(value), kind.name());
        let alone = |kind: Slot, value: &Vec<u8>| {
            if value.starts_with(b"-") || !kind.admits(value) { Err(unfit(kind, value)) } else { Ok(value.clone()) }
        };
        for (at, word) in self.shape.words.iter().enumerate() {
            match word {
                Word::Fixed(fixed) => words.push(fixed.as_bytes().to_vec()),
                Word::Value(kind) => words.push(alone(*kind, values.next().ok_or_else(|| unfilled(*kind))?)?),
                Word::EachAfter(option, kind) => {
                    let repeated = values.len().saturating_sub(self.shape.values_from(at + 1));
                    for value in values.by_ref().take(repeated) {
                        words.extend([option.as_bytes().to_vec(), alone(*kind, value)?]);
                    }
                }
                Word::Joined(prefix, kind) => {
                    let value = values.next().ok_or_else(|| unfilled(*kind))?;
                    if !kind.admits(value) {
                        return Err(unfit(*kind, value));
                    }
                    words.push([prefix.as_bytes(), value].concat());
                }
                Word::Each(kind) => {
                    for value in values.by_ref() {
                        words.push(alone(*kind, value)?);
                    }
                }
                Word::AsTyped => {
                    for value in values.by_ref() {
                        if value.contains(&0) {
                            return Err("a typed word holds a NUL byte".into());
                        }
                        words.push(value.clone());
                    }
                }
            }
        }
        if values.next().is_some() {
            return Err("the caller gave more values than the call has slots".into());
        }
        if !self.signing.is_empty() && !self.shape.signing {
            return Err("the call takes no signing settings".into());
        }
        if let Some(refused) = self.signing.chunks(2).find(|pair| !is_signing_pair(pair)) {
            return Err(format!("`{}` is not a signing setting", refused.join(" ")));
        }
        let globals = self.signing.iter().cloned().chain(self.shape.globals.iter().map(|global| global.to_string())).collect();
        Ok(Arguments { globals, subcommand: self.shape.subcommand.to_string(), words })
    }
}

/// Find the registered call whose arguments these are under a context, or refuse them.
pub fn registered_call(context: Context, args: &[String]) -> Result<Call, GitError> {
    let shown = args.iter().take(SHOWN_WORDS).cloned().collect::<Vec<_>>().join(" ");
    let mut why = NOT_REGISTERED.to_string();
    for shape in ALL.iter().filter(|shape| shape.context == context && !shape.settings_file && !shape.typed) {
        let Some(values) = slot_values(shape, args) else { continue };
        let call = Call { shape, values, signing: Vec::new() };
        match call.arguments() {
            Ok(written) if written.all() == args => return Ok(call),
            Ok(_) => {}
            Err(value_refused) => why = value_refused,
        }
    }
    Err(refusal(context, &shown, &why))
}

/// Read the values for a shape's slots from arguments in the shape's own order.
fn slot_values(shape: &Shape, args: &[String]) -> Option<Vec<Vec<u8>>> {
    let fixed_start = shape.globals.iter().copied().chain(std::iter::once(shape.subcommand));
    let mut given = args.iter();
    for fixed in fixed_start {
        if given.next()? != fixed {
            return None;
        }
    }
    let mut values = Vec::new();
    for word in shape.words {
        match word {
            Word::Fixed(fixed) => (given.next()? == fixed).then_some(())?,
            Word::Value(_) => values.push(given.next()?.as_bytes().to_vec()),
            Word::Joined(prefix, _) => values.push(given.next()?.strip_prefix(prefix)?.as_bytes().to_vec()),
            Word::Each(_) => values.extend(given.by_ref().map(|value| value.as_bytes().to_vec())),
            Word::EachAfter(option, _) => {
                while given.as_slice().first().is_some_and(|word| word == option) {
                    given.next();
                    values.push(given.next()?.as_bytes().to_vec());
                }
            }
            Word::AsTyped => return None,
        }
    }
    given.next().is_none().then_some(values)
}

/// Tell whether a pair is `-c` and a setting a commit signs with.
fn is_signing_pair(pair: &[String]) -> bool {
    let [flag, setting] = pair else { return false };
    let key = setting.split_once('=').map_or("", |(key, _)| key);
    flag == "-c" && crate::governed::signing::is_signing_setting(key)
}
