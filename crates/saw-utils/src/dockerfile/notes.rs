//! The problems met while reading a Dockerfile, each with the line it starts on.

/// Names a problem met while reading, with the line it starts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadNote {
    pub line: usize,
    pub problem: ReadProblem,
}

/// Names what could not be read as Docker's grammar writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadProblem {
    /// Marks a parser directive written a second time, which the reader skips.
    RepeatedDirective(String),
    /// Marks an `escape` directive naming a character other than backslash or backtick.
    UnknownEscapeCharacter(String),
    /// Marks a heredoc whose delimiter line never comes, its body read to the end of the file.
    UnterminatedHeredoc(String),
    /// Marks an exec form array holding something other than text.
    ExecFormHoldsNonText,
    /// Marks an instruction written without the arguments it needs.
    MissingArguments(String),
    /// Marks a word of `ENV` or `LABEL` with no `=` after an earlier word that held one.
    PairWithoutEquals(String),
    /// Marks a `FROM` whose words are neither `image` nor `image AS name`.
    UnreadableFrom,
    /// Marks an instruction other than `ARG` written before the first `FROM`.
    OutsideAnyStage(String),
    /// Marks a keyword Docker does not know.
    UnknownInstruction(String),
    /// Marks a `--mount` value that does not read as comma-separated options.
    UnreadableMount(String),
    /// Marks an `ONBUILD` that defers another `ONBUILD`, kept as text.
    ChainedOnBuild,
    /// Marks a variable or image whose expanded value, or the names it rests on, was cut short.
    ValueCutShort(String),
    /// Marks a `${…}` reference that is not closed or not written as Docker writes one.
    BadSubstitution(String),
}

impl ReadProblem {
    /// Tells whether the problem leaves instructions after it unread: a heredoc never closed takes
    /// the rest of the file as its body.
    pub fn leaves_instructions_unread(&self) -> bool {
        matches!(self, ReadProblem::UnterminatedHeredoc(_))
    }
}

impl ReadNote {
    /// Builds a note for a problem on a line.
    pub(crate) fn at(line: usize, problem: ReadProblem) -> ReadNote {
        ReadNote { line, problem }
    }
}
