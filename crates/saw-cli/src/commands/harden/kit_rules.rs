//! The staging-kit check's knowledge of the known kits, handed to the act that removes one.

use std::collections::BTreeSet;

use saw_act::remove_kit::StagingKitTest;
use std::path::Path;

use saw_domains::host::staging_kit::{holds_a_kit, is_a_kit, kits};
use saw_utils::data_value::Value;

/// The staging-kit check, reading the packaged kits.
pub struct KitCheck;

impl StagingKitTest for KitCheck {
    fn manifests(&self) -> Result<BTreeSet<String>, String> {
        kits().map(|kits| kits.iter().map(|kit| kit.manifest.clone()).collect()).map_err(|error| error.to_string())
    }

    fn is_a_kit(&self, manifest: &str, held: &Value) -> Result<bool, String> {
        is_a_kit(manifest, held).map_err(|error| error.to_string())
    }

    fn holds_a_kit(&self, folder: &Path) -> Result<bool, String> {
        holds_a_kit(folder).map_err(|error| error.to_string())
    }
}
