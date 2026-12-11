"""saw-detect audits npm trees exactly as main's installed-package audit does, reading each package against the
lockfiles in and above its folder."""
import json
import os
import unittest

from tests.support.installed_package_audit_cases import (GHOST, MAL, SEEDED, TAMPER, InstalledPackageAuditCase,
                                                         install_packages, npm_lock, write_file)


class NpmTreesAreAuditedAsMain(InstalledPackageAuditCase):

    def test_npm_trees_are_audited_as_main_audits_them(self):
        app = self.folder("identity")
        npm_lock(app, {"good": "1.0.0"})
        install_packages(app, {"good": "1.0.0", "evil": "9.9.9", "extra": "6.6.6", "@scope/pkg": "2.0.0", "@scope/bad": "1.0.0",
                       "unversioned": None, "empty-version": "", "seeded-pkg": "1.2.3"})
        install_packages(app, {"odd-name": {"name": "a\ud800b", "version": "1.0.0"}})
        self.case("identity", app)
        self.case("seeded", app, served=[SEEDED, GHOST], every=[SEEDED, GHOST, MAL])
        self.case("no ghost signature", app, served=[MAL, TAMPER])
        self.case("no corpus signature", app, served=[GHOST])
        self.case("real signatures", app, *self.real)
        self.case("not a checkout", app, reads_checkout=False)
        fifo = self.folder("fifo")
        npm_lock(fifo, {})
        (fifo / "node_modules" / "evil").mkdir(parents=True)
        os.mkfifo(fifo / "node_modules" / "evil" / "package.json")
        install_packages(fifo, {"ok": "1.0.0"})
        self.case("fifo", fifo)
        bare = self.folder("bare")
        write_file(bare / "package-lock.json", '{"lockfileVersion":3,"packages":{}}')
        self.case("no installed tree", bare)
        within = self.folder("within")
        install_packages(within / "apps" / "web", {"extra": "1.0.0"})
        install_packages(within / "other", {"elsewhere": "1.0.0"})
        self.case("within", within, within="apps")
        self.assert_probe_matches()

    def test_a_package_is_read_against_the_lockfiles_in_and_above_its_folder(self):
        nested = self.folder("nested")
        npm_lock(nested, {"is-odd": "3.0.1"})
        npm_lock(nested / "tools", {"dropped": "1.0.0", "left-pad": "1.3.0", "listed": "1.0.0", "blank": "", "multi": "10.0.0"})
        write_file(nested / "tools" / "yarn.lock", 'multi@^1:\n  version "1.5.0"\nmulti@^3:\n  version "3.1.0"\nmulti@^0:\n  version "0.2.0"\n')
        write_file(nested / "yarn.lock", 'multi@^2:\n  version "2.0.0"\nmulti@^7:\n  version "7.0.0"\n')
        install_packages(nested, {"is-odd": "9.9.9", "dropped": "1.0.0", "unknown": None})
        install_packages(nested / "tools", {"listed": None, "blank": "2.0.0", "multi": "9.0.0"})
        install_packages(nested / "tools", {"left-pad": "1.3.0", "right-pad": "2.0.0"})
        self.case("nested lockfiles", nested)
        workspace = self.folder("workspace")
        write_file(workspace / "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "app"}, "packages/web/node_modules/left-pad": {"version": "1.3.0"}}}))
        install_packages(workspace / "packages" / "web", {"left-pad": "1.3.0", "is-odd": "1.0.0"})
        self.case("workspace", workspace)
        pnpm = self.folder("pnpm")
        write_file(pnpm / "pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  is-odd@3.0.1:\n    resolution: {integrity: sha512-x}\n"
               "  parent@1.0.0:\n    resolution: {integrity: sha512-y}\n    bundledDependencies: [child]\n"
               "  '@scope/holder@2.0.0':\n    resolution: {integrity: sha512-z}\n    bundledDependencies: [kid]\n"
               "  other@1.0.0:\n    resolution: {integrity: sha512-w}\n    bundledDependencies: [child]\n")
        write_file(pnpm / "elsewhere" / "pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  solo@1.0.0:\n"
               "    resolution: {integrity: sha512-v}\n    bundledDependencies: [inner]\n")
        store = pnpm / "node_modules" / ".pnpm"
        install_packages(store / "is-odd@9.9.9", {"is-odd": "9.9.9"})
        install_packages(store / "parent@1.0.0", {"parent": "1.0.0"})
        install_packages(store / "parent@1.0.0" / "node_modules" / "parent", {"child": "4.0.0", "stray": "1.0.0"})
        install_packages(store / "@scope+holder@2.0.0_peer", {"@scope/holder": "2.0.0"})
        install_packages(store / "@scope+holder@2.0.0_peer" / "node_modules" / "@scope" / "holder", {"kid": "1.0.0"})
        install_packages(store / "other@1.0.0x", {"other": "1.0.0"})
        install_packages(store / "other@1.0.0x" / "node_modules" / "other", {"child": "4.0.0"})
        install_packages(store / "solo@1.0.0", {"solo": "1.0.0"})
        install_packages(store / "solo@1.0.0" / "node_modules" / "solo", {"inner": "1.0.0"})
        install_packages(pnpm / "plain", {"parent": "1.0.0"})
        install_packages(pnpm / "plain" / "node_modules" / "parent", {"child": "4.0.0"})
        (pnpm / "node_modules" / "is-odd").symlink_to(store / "is-odd@9.9.9" / "node_modules" / "is-odd")
        self.case("pnpm", pnpm)
        alias = self.folder("alias")
        write_file(alias / "yarn.lock", '# yarn lockfile v1\n\n"my-lodash@npm:lodash@^3.10.1":\n  version "3.10.1"\n\n'
                                    '"lodash@^4.17.21":\n  version "4.17.21"\n\n')
        install_packages(alias, {"my-lodash": {"name": "lodash", "version": "3.10.1"}, "lodash": "4.17.21"})
        self.case("alias", alias)
        self.assert_probe_matches()


if __name__ == "__main__":
    unittest.main()
