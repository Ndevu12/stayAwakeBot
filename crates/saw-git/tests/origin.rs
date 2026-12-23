//! Tests for reading the GitHub repository an origin address names.

use saw_git::origin::slug_from_url;

#[test]
fn a_github_address_names_its_repository_in_every_form_git_takes() {
    for origin in [
        "https://github.com/acme/app",
        "https://github.com/acme/app.git",
        "https://github.com/acme/app.git/",
        "http://github.com/acme/app",
        "https://GitHub.com/acme/app",
        "https://www.github.com/acme/app",
        "https://someone@github.com/acme/app.git",
        "https://someone:words@github.com/acme/app.git",
        "git@github.com:acme/app.git",
        "github.com:acme/app",
        "git@github.com:/acme/app.git",
        "git@work.github.com:acme/app.git",
        "git@my_work.github.com:acme/app.git",
        "https://me%40acme.example:words@github.com/acme/app.git",
        "ssh://git@github.com/acme/app.git",
        "ssh://git@github.com:22/acme/app.git",
        "ssh://git@ssh.github.com:443/acme/app.git",
        "git://github.com/acme/app.git",
        " git@github.com:acme/app.git\n",
    ] {
        assert_eq!(slug_from_url(origin).as_deref(), Some("acme/app"), "{origin:?}");
    }
    assert_eq!(slug_from_url("https://github.com/acme/site.github.io").as_deref(), Some("acme/site.github.io"));
}

#[test]
fn an_address_elsewhere_or_a_folder_names_no_github_repository() {
    for origin in [
        "",
        "/srv/github.com/acme/app",
        "../github.com/acme/app.git",
        "github.com/acme/app",
        "file:///srv/github.com/acme/app",
        "file://github.com/acme/app",
        "https://mirror.example/github.com/acme/app",
        "https://mirror.example/?of=github.com/acme/app",
        "https://notgithub.com/acme/app",
        "https://github.com.example/acme/app",
        "https://github.com@mirror.example/acme/app",
        "https://github.com:words@mirror.example/app",
        "https://mirror.example?.github.com/acme/app",
        "https://mirror.example#.github.com/acme/app",
        "https://mirror.example\\.github.com/acme/app",
        "https://mirror.example?@github.com/acme/app",
        "https://mirror.example#@github.com/acme/app",
        "https://mirror.example/@github.com/acme/app",
        "ssh://mirror.example%2F@github.com/acme/app",
        "git://mirror.example%2f@github.com/acme/app",
        "git@mirror.example:x://github.com/acme/app",
        "[git@github.com:22]:acme/app.git",
        "git@[mirror.example]@github.com:acme/app.git",
        "[mirror.example]@github.com:acme/app.git",
        "ssh://git@[mirror.example]@github.com/acme/app.git",
        "ssh://[git@mirror.example:22]@github.com/acme/app.git",
        "git://[mirror.example]@github.com/acme/app.git",
        "https://gist.github.com/acme/0123abcd.git",
        "git@notgithub.com:acme/app.git",
        "git@mirror.example:github.com/acme/app.git",
        "git@mirror.example:github.com:acme/app.git",
        "ssh://git@mirror.example/github.com/acme/app.git",
        "git@gitlab.com:acme/app.git",
        "ext::https://github.com/acme/app",
    ] {
        assert_eq!(slug_from_url(origin), None, "{origin:?}");
    }
}

#[test]
fn a_github_address_that_names_no_single_repository_names_none() {
    for origin in ["https://github.com", "https://github.com/acme", "https://github.com/acme/", "https://github.com//app", "https://github.com/../app", "git@github.com:acme/..", "https://github.com/acme/app/issues", "https://github.com/acme/app?x=1", "git@github.com:acme"] {
        assert_eq!(slug_from_url(origin), None, "{origin:?}");
    }
}
