//! Reads the packages a `pyproject.toml` asks for, in the standard tables and in Poetry's.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::toml::loads;

use super::required_name;

/// Name each package a `pyproject.toml` asks for, None when it does not parse or leaves them to another file.
pub(super) fn declared_packages(text: &str) -> Option<Vec<SurrogateText>> {
    let data = loads(text).ok()?;
    let project = data.get("project");
    let elsewhere = project.as_ref().and_then(|project| project.get("dynamic")).is_some_and(|dynamic| requirements_in(&dynamic).iter().any(|field| field.ends_with("dependencies")));
    if elsewhere {
        return None;
    }
    let mut lists: Vec<Value> = project.iter().filter_map(|project| project.get("dependencies")).collect();
    lists.extend(project.iter().filter_map(|project| project.get("optional-dependencies")).flat_map(|extras| held(&extras)));
    lists.extend(data.get("dependency-groups").iter().flat_map(held));
    let mut names: Vec<SurrogateText> = lists.iter().flat_map(requirements_in).filter_map(|requirement| required_name(&requirement).map(SurrogateText::from)).collect();
    let poetry = data.get("tool").and_then(|tool| tool.get("poetry"));
    let groups = poetry.iter().filter_map(|poetry| poetry.get("group")).flat_map(|groups| held(&groups));
    for table in groups.chain(poetry.clone()) {
        names.extend(["dependencies", "dev-dependencies"].iter().filter_map(|key| table.get(key)).flat_map(|packages| asked_of_poetry(&packages)));
    }
    Some(names)
}

/// Give the values a table holds.
fn held(table: &Value) -> Vec<Value> {
    table.as_map().map(|entries| entries.iter().map(|(_, value)| value).collect()).unwrap_or_default()
}

/// Give the texts of a list, such as `django>=4`.
fn requirements_in(list: &Value) -> Vec<String> {
    list.as_list().map(|items| items.iter().filter_map(|item| item.as_text().map(str::to_string)).collect()).unwrap_or_default()
}

/// Name the packages of one of Poetry's tables, `python` itself left out.
fn asked_of_poetry(packages: &Value) -> Vec<SurrogateText> {
    let names = packages.as_map().map(|entries| entries.iter().filter_map(|(name, _)| name.to_surrogate_text()).collect::<Vec<_>>()).unwrap_or_default();
    names.into_iter().filter(|name| name.as_str() != Some("python")).collect()
}
