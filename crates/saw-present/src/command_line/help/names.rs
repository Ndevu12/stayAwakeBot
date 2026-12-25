//! Names the help shows for an option's value and for a positional argument.

use crate::command_line::{Opt, Positional, Takes};

pub(super) fn value_name(option: &Opt) -> String {
    match option.metavar {
        Some(metavar) => metavar.to_string(),
        None if !option.choices.is_empty() => format!("{{{}}}", option.choices.join(",")),
        None => option.dest.to_uppercase(),
    }
}

pub(super) fn positional_name(positional: &Positional) -> String {
    match positional.metavar {
        Some(metavar) => metavar.to_string(),
        None if !positional.choices.is_empty() => format!("{{{}}}", positional.choices.join(",")),
        None => positional.dest.to_string(),
    }
}

pub(super) fn option_invocation(option: &Opt) -> String {
    let names = option.names.join(", ");
    if option.takes == Takes::Flag { names } else { format!("{names} {}", value_name(option)) }
}
