//! Tests that each link a path leads through is named once, whatever the links lead to.

use std::path::{Path, PathBuf};

use saw_platform::files::links_on_the_way;

/// Follow a path through links given as place and target.
fn met(path: &str, links: &[(&str, &str)]) -> Vec<PathBuf> {
    let target_of = |place: &Path| links.iter().find(|(link, _)| Path::new(link) == place).map(|(_, target)| PathBuf::from(target));
    links_on_the_way(Path::new(path), &target_of)
}

fn paths(expected: &[&str]) -> Vec<PathBuf> {
    expected.iter().map(PathBuf::from).collect()
}

#[test]
fn each_link_on_the_way_is_named_in_order() {
    let links = [("/r/deep", "sub/../middle/hook"), ("/r/middle", "/r/last"), ("/r/last", ".git/hooks"), ("/r/other", "x")];
    assert_eq!(met("/r/deep", &links), paths(&["/r/deep", "/r/middle", "/r/last"]));
    assert_eq!(met("/r/file", &links), paths(&[]));
}

#[test]
fn links_that_lead_back_to_themselves_are_each_named_once() {
    assert_eq!(met("/r/a", &[("/r/a", "b"), ("/r/b", "a")]), paths(&["/r/a", "/r/b"]));
}
