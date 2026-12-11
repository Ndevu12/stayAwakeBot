"""saw-detect reads an install linked from another project against that project's lockfiles exactly as main's
installed-package audit does, folders whose names are not UTF-8 included."""
import json
import unittest

from tests.support.installed_package_audit_cases import (InstalledPackageAuditCase, install_packages, npm_lock,
                                                         owner_project, read_findings, write_file)


class LinkedInstallsAreAuditedAsMain(InstalledPackageAuditCase):

    def test_an_install_linked_from_another_project_is_read_against_its_lockfiles(self):
        def lock(folder, packages, yarn):
            if packages is None:
                return
            if yarn:
                write_file(folder / "yarn.lock", "".join(f'{n}@^{v}:\n  version "{v}"\n' for n, v in packages.items()))
            else:
                npm_lock(folder, packages)

        def linked(name, owner_lock=None, work_lock=None, installed=None, link="tree", yarn=False):
            installed = installed or {"undici": "7.30.0"}
            owner = owner_project(self.folder(f"{name}-owner"))
            lock(owner, owner_lock, yarn)
            install_packages(owner, installed)
            work = self.folder(f"{name}-work")
            lock(work, work_lock, yarn)
            if link == "tree":
                (work / "node_modules").symlink_to(owner / "node_modules", target_is_directory=True)
            else:
                for package in installed:
                    (work / "node_modules" / package).parent.mkdir(parents=True, exist_ok=True)
                    (work / "node_modules" / package).symlink_to(owner / "node_modules" / package, target_is_directory=True)
            return work
        self.case("own lockfile", linked("same", {"undici": "7.30.0"}, {"undici": "7.30.1"}))
        self.case("another version", linked("swapped", {"undici": "7.30.0"}, {"undici": "9.9.9"}, {"undici": "9.9.9"}))
        home_owner = owner_project(self.home / "dev" / "app")
        npm_lock(home_owner, {"undici": "7.30.0"})
        install_packages(home_owner, {"undici": "9.9.9"})
        work = self.folder("home-work")
        (work / "node_modules").symlink_to(home_owner / "node_modules", target_is_directory=True)
        npm_lock(work, {})
        self.case("home folder", work)
        self.case("yarn", linked("yarn", {"undici": "7.30.0", "rolldown": "1.1.5"}, {"undici": "7.30.1", "rolldown": "1.2.15"},
                                 {"undici": "7.30.0", "rolldown": "1.1.5"}, yarn=True))
        self.case("malicious", linked("malicious", {"evil": "9.9.9"}, None, {"evil": "9.9.9"}))
        work = linked("package-link", {"evil": "9.9.9", "@scope/pkg": "1.0.0"}, {"@scope/pkg": "2.0.0"},
                      {"evil": "9.9.9", "@scope/pkg": "1.0.0"}, link="packages")
        install_packages(work, {"extra": "9.9.9"})
        self.case("package links", work)
        self.case("no lockfile in the owner", linked("no-owner-lock", None, {"undici": "7.30.1"}))
        self.case("no lockfile in the owner, listed here", linked("no-owner-lock-listed", None, {"undici": "7.30.0"}))
        owner = owner_project(self.folder("nested-owner"))
        write_file(owner / "yarn.lock", 'undici@^7.30.0:\n  version "7.30.0"\n')
        npm_lock(owner / "apps", {"is-odd": "1.0.0"})
        install_packages(owner / "apps" / "web", {"undici": "7.30.0", "is-odd": "1.0.0", "stray": "1.0.0"})
        work = self.folder("nested-work")
        write_file(work / "yarn.lock", 'undici@^7.30.1:\n  version "7.30.1"\n')
        (work / "apps" / "web").mkdir(parents=True)
        (work / "apps" / "web" / "node_modules").symlink_to(owner / "apps" / "web" / "node_modules", target_is_directory=True)
        self.case("nested link", work)
        inside = self.folder("inside")
        npm_lock(inside, {})
        write_file(inside / "store" / "extra" / "package.json", json.dumps({"name": "extra", "version": "1.0.0"}))
        (inside / "node_modules").symlink_to(inside / "store", target_is_directory=True)
        self.case("link inside the folder", inside)
        self.assert_probe_matches()

    def test_a_linked_install_under_a_folder_whose_name_is_not_utf8_is_read_against_its_lockfiles(self):
        owner = owner_project(self.folder("odd-owner"))
        apps = owner / "ap\udcffps"
        npm_lock(apps, {"is-odd": "1.0.0"})
        install_packages(apps / "web", {"is-odd": "1.0.0", "stray": "1.0.0"})
        work = self.folder("odd-work")
        npm_lock(work, {})
        (work / "ap\udcffps" / "web").mkdir(parents=True)
        (work / "ap\udcffps" / "web" / "node_modules").symlink_to(apps / "web" / "node_modules", target_is_directory=True)
        self.case("linked under a folder not UTF-8", work)
        self.assert_probe_matches()
        ghosts = [finding["evidence"] for main in self.expected for finding in read_findings(main) if finding["signature_id"] == "ghost-package"]
        self.assertTrue(ghosts and all(evidence.startswith("stray@") for evidence in ghosts), ghosts)


if __name__ == "__main__":
    unittest.main()
