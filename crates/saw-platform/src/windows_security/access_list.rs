//! What a folder's permissions list lets each account do, read from its entries.

/// An entry that lets an account do something.
pub const ALLOWED: u8 = 0;
/// An entry that keeps an account from doing something.
pub const DENIED: u8 = 1;
/// An entry that applies only to what the folder's new entries inherit.
pub const INHERIT_ONLY: u8 = 0x08;

const FILE_ADD_FILE: u32 = 0x0002;
const FILE_ADD_SUBDIRECTORY: u32 = 0x0004;
const FILE_DELETE_CHILD: u32 = 0x0040;
const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// The rights a denial takes away: adding a file or folder, deleting an entry, deleting the folder.
pub const WRITE_BITS: u32 = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD | DELETE;
/// The rights that change a folder: what it holds, who may change it and who owns it.
pub const CHANGES_A_FOLDER: u32 = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE;

/// One entry of a permissions list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessEntry {
    /// Whether it allows or denies, or another kind of entry.
    pub kind: u8,
    pub flags: u8,
    pub rights: u32,
    /// The account it names, none when its sid could not be read as text.
    pub account: Option<String>,
}

/// Tell whether two sids name the same account, letters in either case.
pub fn same_account(one: &str, other: &str) -> bool {
    one.to_uppercase() == other.to_uppercase()
}

/// Tell whether a list keeps an account from adding or removing anything. An entry that could not be
/// read is passed over.
pub fn denies_writes(entries: &[Option<AccessEntry>], account: &str) -> bool {
    !account.is_empty()
        && entries.iter().flatten().any(|entry| {
            entry.kind == DENIED && entry.rights & WRITE_BITS != 0 && entry.account.as_deref().is_some_and(|named| same_account(named, account))
        })
}

/// Tell whether anyone but the trusted accounts may change a folder. True when the list, or any
/// entry in it, could not be read, and at any entry that neither allows nor denies.
pub fn others_may_write(entries: Option<&[Option<AccessEntry>]>, trusted: &[&str]) -> bool {
    let Some(entries) = entries else { return true };
    entries.iter().any(|entry| {
        let Some(entry) = entry else { return true };
        if entry.flags & INHERIT_ONLY != 0 || entry.kind == DENIED {
            return false;
        }
        if entry.kind != ALLOWED {
            return true;
        }
        entry.rights & CHANGES_A_FOLDER != 0 && !trusted.iter().any(|account| entry.account.as_deref().is_some_and(|named| same_account(named, account)))
    })
}
