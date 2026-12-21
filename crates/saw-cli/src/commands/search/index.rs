//! The commands `saw search` looks through: each command, its one-line summary and the words it is
//! found by.

/// One command `saw search` can find.
pub struct Entry {
    pub command: &'static str,
    pub summary: &'static str,
    pub keywords: &'static str,
}

/// The commands `saw search` looks through, in the order main lists them.
pub const INDEX: [Entry; 11] = [
    Entry {
        command: "saw scan",
        summary: "hunt supply-chain worms (read-only); local by default, --remote for GitHub",
        keywords: "scan check find worm malware detect virus infect supply chain json sarif alert report remote local",
    },
    Entry {
        command: "saw fix",
        summary: "prepare a cleanup branch per infected repo; --pr to open a PR; on confirmed infection also removes the installed tree; amend replaces past commits and force-updates those branches",
        keywords: "fix remediate clean repair remove branch pr pull request open publish remote local sweep installed tree amend history force",
    },
    Entry {
        command: "saw discard",
        summary: "undo `saw fix`: --branch deletes the auto-clean branch, --pr closes its PR",
        keywords: "discard undo revert cleanup delete branch close pr abandon drop remove remote local",
    },
    Entry {
        command: "saw audit",
        summary: "credential + editor + runner-persistence + branch-protection hygiene audit",
        keywords: "audit hygiene credential token branch protection vscode cursor windsurf vscodium editor runner self-hosted persistence",
    },
    Entry { command: "saw harden", summary: "put saw's controls in place on this machine", keywords: "harden host deny control" },
    Entry {
        command: "saw guard",
        summary: "put saw's CI gate in a repository, and check it",
        keywords: "guard gate worm-guard saw-guard ci workflow setup check pin",
    },
    Entry {
        command: "saw auth",
        summary: "credential/capability status; register a self-owned Saw GitHub App",
        keywords: "auth login credential token scope workflow github app register doctor",
    },
    Entry {
        command: "saw doctor",
        summary: "self-check the install and credentials (incl. guard workflow capability)",
        keywords: "doctor diagnose verify install check health auth scope",
    },
    Entry {
        command: "saw intro",
        summary: "a branded tour of what saw is and how to get started",
        keywords: "intro welcome tour guide getting started banner logo about help onboarding",
    },
    Entry {
        command: "saw capabilities",
        summary: "what this saw supports, for tools that run it",
        keywords: "capabilities features schema version json extension editor integration supported platform",
    },
    Entry { command: "saw completion", summary: "emit a shell-completion script", keywords: "completion shell bash zsh fish autocomplete tab" },
];
