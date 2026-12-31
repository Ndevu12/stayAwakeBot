//! The file names a Dockerfile or Containerfile is written under.

const BASE_NAMES: [&str; 2] = ["dockerfile", "containerfile"];

/// Gives whether a file name is `Dockerfile`, `Containerfile`, `Dockerfile.<name>` or
/// `<name>.Dockerfile`, in any case.
pub fn is_dockerfile_name(file_name: &str) -> bool {
    let lowered = file_name.to_ascii_lowercase();
    BASE_NAMES.iter().any(|base| {
        lowered == *base || lowered.strip_prefix(base).is_some_and(|rest| rest.starts_with('.')) || lowered.strip_suffix(base).is_some_and(|rest| rest.len() > 1 && rest.ends_with('.'))
    })
}
