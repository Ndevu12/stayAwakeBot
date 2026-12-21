//! Tells whether HEAD holds what a hook event brought into the working tree.

/// Tell whether HEAD holds what a hook event brought, false for a file checkout and a squash merge.
pub fn head_holds_what_arrived(event: &str, args: &[String]) -> bool {
    match event {
        "post-checkout" => args.get(2).map(String::as_str) == Some("1"),
        "post-merge" => args.first().map(String::as_str) != Some("1"),
        _ => true,
    }
}
