//! Each distinct answer about why an amend moved nothing, or what is still reachable after it did.

/// Declares the causes, each with the name a record writes for it.
macro_rules! causes {
    ($($cause:ident => $name:literal,)*) => {
        /// One distinct answer about why nothing moved, or what is still reachable now that it has.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Cause {
            $($cause,)*
        }

        impl Cause {
            /// Every cause, in the order main declares them and then the ones of this build.
            pub const ALL: &[Cause] = &[$(Cause::$cause,)*];

            /// Name the cause in a record.
            pub fn name(self) -> &'static str {
                match self {
                    $(Cause::$cause => $name,)*
                }
            }

            /// Find a cause by the name a record writes for it.
            pub fn named(name: &str) -> Option<Cause> {
                Cause::ALL.iter().copied().find(|cause| cause.name() == name)
            }
        }
    };
}

causes! {
    NotAGitRepository => "not-a-git-repository",
    WorkingTreeNotClean => "working-tree-not-clean",
    NoRemote => "no-remote",
    NoCredential => "no-credential",
    ScanDidNotFinish => "scan-did-not-finish",
    NoConfirmedPayload => "no-confirmed-payload",
    PayloadOnlyUncommitted => "payload-only-uncommitted",
    ManyConfirmedCommits => "many-confirmed-commits",
    ConfirmedCommitUnresolved => "confirmed-commit-unresolved",
    CommitOnNoBranch => "commit-on-no-branch",
    RemoteBranchUnreadable => "remote-branch-unreadable",
    CommitShapeNotModelled => "commit-shape-not-modelled",
    PayloadInASubmodule => "payload-in-a-submodule",
    ReplacementNotWritten => "replacement-not-written",
    ReplacementDidNotApply => "replacement-did-not-apply",
    PayloadPredatesThisCommit => "payload-predates-this-commit",
    PayloadChangedAfterThisCommit => "payload-changed-after-this-commit",
    PayloadStillReachable => "payload-still-reachable",
    CommitRecordsMoreThanAReplacementCarries => "commit-records-more-than-a-replacement-carries",
    MergeWouldNotResolve => "merge-would-not-resolve",
    ReconstructionUnavailable => "reconstruction-unavailable",
    ReplayFailed => "replay-failed",
    PushRefused => "push-refused",
    PushRefusedPrivateEmail => "push-refused-private-email",
    CommittedUnderNoreply => "committed-under-noreply",
    NotPermittedToRewrite => "not-permitted-to-rewrite",
    RemoteRefsUnreadable => "remote-refs-unreadable",
    ReplacementsUnsigned => "replacements-unsigned",
    AuthorsWrittenAnotherWay => "authors-written-another-way",
    PushRefusedAuthorAddressPrivate => "push-refused-author-address-private",
    NoCommitterIdentity => "no-committer-identity",
    ReplacementLosesMoreThanThePayload => "replacement-loses-more-than-the-payload",
    CaptureFailed => "capture-failed",
    ReplayChangedUnrelatedCommits => "replay-changed-unrelated-commits",
    LeftPartWay => "left-part-way",
    BranchProtected => "branch-protected",
    ProtectionUnknown => "protection-unknown",
    PushNotConfirmed => "push-not-confirmed",
    RemoteDidNotMove => "remote-did-not-move",
    LocalMissingRemoteCommits => "local-missing-remote-commits",
    TagsAtReplacedCommit => "tags-at-replaced-commit",
    TagsNotEstablished => "tags-not-established",
    ForksExist => "forks-exist",
    ForksNotEstablished => "forks-not-established",
    PreviousObjectsUncollected => "previous-objects-uncollected",
    PayloadNeedsManualRecovery => "payload-needs-manual-recovery",
    FileRestoredFromAParent => "file-restored-from-a-parent",
    FileRestoredToACleanVersion => "file-restored-to-a-clean-version",
    FileReplacedWithSuppliedContent => "file-replaced-with-supplied-content",
    SuppliedContentRejected => "supplied-content-rejected",
    SuppliedContentUnwritable => "supplied-content-unwritable",
    HistoryTooLargeToEnumerate => "history-too-large-to-enumerate",
    HistoryIncomplete => "history-incomplete",
    HistoryUnreadable => "history-unreadable",
    MergesLeftUnchecked => "merges-left-unchecked",
    BranchNamesNoCommit => "branch-names-no-commit",
    SavedWorkCleanedHere => "saved-work-cleaned-here",
    PayloadReachableFromOtherRefs => "payload-reachable-from-other-refs",
    RemovalNotConfirmed => "removal-not-confirmed",
    RemoteCopyNotRefreshed => "remote-copy-not-refreshed",
    ArrivalsUndecided => "arrivals-undecided",
    ArrivalsKept => "arrivals-kept",
    ArrivalsInFirstCommit => "arrivals-in-first-commit",
    ArrivalsUnread => "arrivals-unread",
    ArrivalsNotRecorded => "arrivals-not-recorded",
    ArrivalsRecordUnreadable => "arrivals-record-unreadable",
    ArrivalsDeliveryGone => "arrivals-delivery-gone",
    ArrivalsAnswersNotSaved => "arrivals-answers-not-saved",
    ArrivedCopiesRemain => "arrived-copies-remain",
    HistoryPartlyRead => "history-partly-read",
    LargeFilesNotReadInFull => "large-files-not-read-in-full",
    PastCommitsReadInPart => "past-commits-read-in-part",
    SubmodulesNotRead => "submodules-not-read",
    SameContentRemains => "same-content-remains",
}

impl Cause {
    /// Tell whether this cause leaves a person nothing to do, any other cause, one added later
    /// included, needs review.
    pub fn needs_no_action(self) -> bool {
        matches!(
            self,
            Cause::PreviousObjectsUncollected
                | Cause::NoConfirmedPayload
                | Cause::PayloadOnlyUncommitted
                | Cause::SavedWorkCleanedHere
                | Cause::ArrivalsKept
                | Cause::LargeFilesNotReadInFull
                | Cause::SubmodulesNotRead
                | Cause::CommittedUnderNoreply
                | Cause::ReplacementsUnsigned
                | Cause::AuthorsWrittenAnotherWay
        )
    }
}
