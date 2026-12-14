//! The autorun surface: launch agents and systemd units read from a fixture home, folders graded,
//! and the names each persistence folder held recorded.

use std::fs;
use std::path::{Path, PathBuf};

use saw_domains::host::autorun::entry::{DirectoryListing, LAUNCH_AGENT, SYSTEMD_USER};
use saw_domains::host::autorun::surface::{enumerate_entries, user_persistence_dirs, SurfacePlaces};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

const STRICT_AGENT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.example.agent</string>
<key>ProgramArguments</key><array><string>/usr/bin/env</string><integer>5</integer><true/></array>
<key>RunAtLoad</key><true/><key>StartInterval</key><integer>300</integer>
<key>WatchPaths</key><array><string>/tmp</string></array>
</dict></plist>"#;

const LENIENT_AGENT: &str = "  <plist><dict><key>Program</key><string>/opt/a &amp; b</string><key>KeepAlive</key><dict><key>x</key><true/></dict></dict></plist>";

fn home_with(isolated: &Isolated, files: &[(&str, &str)]) -> PathBuf {
    let home = isolated.sandbox().env().home();
    for (relative, text) in files {
        let path = home.join(relative);
        fs::create_dir_all(path.parent().expect("a parent")).expect("folders made");
        fs::write(&path, text).expect("fixture written");
    }
    home
}

fn enumerate(home: &Path) -> (Vec<saw_domains::host::autorun::entry::AutorunEntry>, Vec<SurrogateText>, DirectoryListing) {
    let no_hook_dirs = |_: &mut Vec<SurrogateText>| Vec::new();
    let exec_bit = |_: &Path| true;
    let no_binary = |_: &Path| None::<String>;
    let places = SurfacePlaces {
        persistence_dirs: user_persistence_dirs(home),
        git_hook_dirs: &no_hook_dirs,
        hooks_honour_exec_bit: &exec_bit,
        binary_plist: &no_binary,
        windows_entries: None,
    };
    let mut listing = DirectoryListing::new();
    let (entries, unread) = enumerate_entries(&places, &mut listing).expect("patterns answer");
    (entries, unread, listing)
}

#[test]
fn reads_a_well_formed_launch_agent_strictly() {
    let isolated = Isolated::new("surface-strict").expect("sandbox");
    let home = home_with(&isolated, &[("Library/LaunchAgents/com.example.agent.plist", STRICT_AGENT)]);
    let (entries, unread, listing) = enumerate(&home);
    assert!(unread.is_empty());
    assert_eq!(entries.len(), 1);
    let agent = &entries[0];
    assert_eq!(agent.location, LAUNCH_AGENT);
    assert_eq!(agent.argv, ["/usr/bin/env", "5", "True"]);
    assert_eq!(texts(&agent.persistence), ["run-at-load", "poll-interval=300s", "watch-triggered"]);
    assert_eq!(agent.shell_lines, ["/usr/bin/env 5 True"]);
    assert_eq!(listing.len(), 1);
}

#[test]
fn reads_a_malformed_launch_agent_tag_by_tag() {
    let isolated = Isolated::new("surface-lenient").expect("sandbox");
    let home = home_with(&isolated, &[("Library/LaunchAgents/a.plist", LENIENT_AGENT), ("Library/LaunchAgents/b.PLIST", "not a plist")]);
    let (entries, _, _) = enumerate(&home);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].argv, ["/opt/a & b"]);
    assert_eq!(texts(&entries[0].persistence), ["keep-alive"]);
    assert!(entries[1].argv.is_empty());
    assert_eq!(entries[1].shell_lines, ["not a plist"], "an unreadable plist is graded on its whole text");
}

#[test]
fn reads_systemd_units_and_timers() {
    let isolated = Isolated::new("surface-systemd").expect("sandbox");
    let unit = "[Service]\nExecStart=-@/usr/bin/run --a \\\n  --b\nExecStartPre=+/bin/true\n[Install]\nWantedBy=default.target\n";
    let timer = "[Timer]\nOnCalendar=  *-*-* 00:00:00 with a long tail that is cut short  \n";
    let home = home_with(&isolated, &[(".config/systemd/user/a.service", unit), (".config/systemd/user/b.timer", timer), (".config/systemd/user/c.conf", "x")]);
    let (entries, _, listing) = enumerate(&home);
    assert_eq!(entries.iter().map(|entry| entry.location.as_str()).collect::<Vec<_>>(), [SYSTEMD_USER, SYSTEMD_USER]);
    assert_eq!(entries[0].argv, ["/usr/bin/run", "--a", "\\"]);
    assert_eq!(entries[0].shell_lines, ["/usr/bin/run --a  --b", "/bin/true"]);
    assert_eq!(texts(&entries[0].persistence), ["enabled"]);
    assert!(!entries[0].argv_is_exact);
    assert_eq!(texts(&entries[1].persistence), ["timer:OnCalendar=*-*-* 00:00:00 with a long tail "]);
    assert_eq!(listing.values().next().map(|names| names.len()), Some(3));
}

#[cfg(unix)]
#[test]
fn names_a_folder_it_cannot_read_as_unread() {
    use std::os::unix::fs::PermissionsExt;
    let isolated = Isolated::new("surface-unread").expect("sandbox");
    let home = home_with(&isolated, &[(".config/systemd/user/a.service", "ExecStart=/bin/x\n")]);
    let folder = home.join(".config/systemd/user");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).expect("locked");
    let readable_anyway = fs::read_dir(&folder).is_ok();
    let (entries, unread, _) = enumerate(&home);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).expect("unlocked");
    if !readable_anyway {
        assert!(entries.is_empty());
        let shown = folder.display().to_string();
        assert_eq!(texts(&unread), [shown.clone(), shown], "named once per pass over the folders, as main names it");
    }
}

fn texts(items: &[SurrogateText]) -> Vec<String> {
    items.iter().map(SurrogateText::with_surrogates_replaced).collect()
}
