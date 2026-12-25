//! The global install tree the package audit reads, and the audit built to read only it.

use saw_detect::dependencies::installed::{InstalledError, InstalledPackage, InstalledTree, Installation, NpmInstalledTree, ScanPlace, TamperedFile};
use saw_detect::matchers::content::Corroborators;
use saw_detect::matchers::dependency_audit::StoreFactory;
use saw_detect::matchers::installed_package_audit::InstalledPackageAuditMatcher;
use saw_detect::signatures::Signatures;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// npm's own reader of installed packages, which the global tree reads with.
static NPM: NpmInstalledTree = NpmInstalledTree;

/// The globally installed packages under one prefix.
pub struct GlobalNpmInstalledTree;

impl InstalledTree for GlobalNpmInstalledTree {
    fn ecosystem(&self) -> &'static str {
        NPM.ecosystem()
    }

    fn ghost_reconcilable(&self) -> bool {
        false
    }

    fn installed_dir(&self) -> Option<&'static str> {
        NPM.installed_dir()
    }

    fn read(&self, place: &ScanPlace) -> Result<Vec<InstalledPackage>, InstalledError> {
        NPM.read(place)
    }

    fn installations(&self, place: &ScanPlace) -> Result<Vec<Installation>, InstalledError> {
        NPM.installations(place)
    }

    fn install_folder(&self, path: &SurrogateText) -> SurrogateText {
        NPM.install_folder(path)
    }

    fn tampered(&self, place: &ScanPlace) -> Result<Vec<TamperedFile>, InstalledError> {
        NPM.tampered(place)
    }

    fn source_files<'a>(&'a self, place: &'a ScanPlace, package: &InstalledPackage, truncated: &'a mut bool) -> Box<dyn Iterator<Item = SurrogateText> + 'a> {
        NPM.source_files(place, package, truncated)
    }
}

/// The package audit this check runs over the global tree.
pub fn global_tree_audit(corroborators: Corroborators, signatures: &Signatures, store_factory: StoreFactory, home: SurrogateText) -> InstalledPackageAuditMatcher {
    let every = signatures.every_signature().into_iter().cloned().collect();
    InstalledPackageAuditMatcher::new(corroborators, every, store_factory, home)
        .with_trees(vec![Box::new(GlobalNpmInstalledTree)])
        .with_resolvers(Vec::new())
}
