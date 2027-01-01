//! Reads the variables a Compose service sets, in a mapping or a list, and the line of the file that
//! names each one.

use saw_utils::data_value::Value;

/// One variable a service sets: its name, and its value as written, or none when it names none.
pub struct ServiceVariable {
    pub name: String,
    pub value: Option<String>,
}

/// Gives a scalar's text: text as written, a whole number in digits, none for anything else.
fn scalar_text(value: &Value) -> Option<String> {
    value.as_text_replacing_surrogates().or_else(|| matches!(value, Value::Integer(_)).then(|| value.whole_number()).flatten().map(|number| number.to_string()))
}

/// Gives the variables a Compose setting names: `NAME: value` in a mapping, or `NAME=value` and
/// `NAME` in a list, in the order written.
pub fn variables_of(setting: &Value) -> Vec<ServiceVariable> {
    if let Some(entries) = setting.as_map() {
        return entries.iter().filter_map(|(name, value)| Some(ServiceVariable { name: name.as_text_replacing_surrogates()?, value: scalar_text(&value) })).collect();
    }
    let items: Vec<Value> = setting.as_list().map(|items| items.iter().collect()).unwrap_or_default();
    items
        .iter()
        .filter_map(|item| item.as_text_replacing_surrogates())
        .map(|item| match item.split_once('=') {
            Some((name, value)) => ServiceVariable { name: name.trim().to_string(), value: Some(value.to_string()) },
            None => ServiceVariable { name: item.trim().to_string(), value: None },
        })
        .collect()
}

/// The lines of a file that name a variable, each given to the first finding that asks for its name.
pub struct NameLines<'t> {
    unclaimed: Vec<(u64, &'t str)>,
}

impl<'t> NameLines<'t> {
    /// Collects the lines of a text.
    pub fn of(text: &'t str) -> NameLines<'t> {
        NameLines { unclaimed: text.lines().enumerate().filter_map(|(index, line)| Some((u64::try_from(index + 1).ok()?, line))).collect() }
    }

    /// Gives the first unclaimed line that sets this name, as `NAME:`, `NAME=` or a bare list item,
    /// and claims it.
    pub fn claim(&mut self, name: &str) -> Option<u64> {
        let names_it = |line: &str| {
            let written = line.trim().trim_start_matches("- ").trim_start().trim_start_matches(['"', '\'']);
            written.strip_prefix(name).is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '=', '"', '\'']))
        };
        let at = self.unclaimed.iter().position(|(_, line)| names_it(line))?;
        Some(self.unclaimed.remove(at).0)
    }
}
