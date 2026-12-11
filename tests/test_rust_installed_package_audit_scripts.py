"""saw-detect finds install-time scripts and loader fingerprints in entry and other files, with the deep option on
and off, exactly as main's installed-package audit does."""
import unittest

from tests.support import samples
from tests.support.installed_package_audit_cases import (AGENT, DROPPER, GHOST, HOOK, MAL, MARKER, REMOTE_FETCH,
                                                         InstalledPackageAuditCase, install_packages, npm_lock,
                                                         write_file, write_venv)


class ScriptsAndLoadersAreFoundAsMain(InstalledPackageAuditCase):

    def test_install_scripts_and_loader_fingerprints_are_found_as_main_finds_them(self):
        npm_signatures = [s for group in self.signatures.values() for s in group if s.get("matcher") == "npm-manifest"]
        hooks = self.folder("hooks")
        scripts = {"fetch": REMOTE_FETCH, "dropper": DROPPER, "agent": AGENT, "legit": "node-gyp rebuild",
                   "yolo": "node train.js --yolo", "build": "bun run build", "long": "x" * 90 + " " + REMOTE_FETCH}
        npm_lock(hooks, {name: "1.0.0" for name in scripts})
        for name, command in scripts.items():
            install_packages(hooks, {name: {"name": name, "version": "1.0.0", "scripts": {"test": REMOTE_FETCH, "postinstall": command}}})
        install_packages(hooks, {"surrogate": {"name": "surrogate", "scripts": {"install": "\ud800 " + REMOTE_FETCH}}})
        sigs = [MAL, GHOST, HOOK]
        self.case("hooks", hooks, served=sigs, every=sigs + npm_signatures)
        self.case("hooks without every signature", hooks, served=sigs)
        self.case("hooks, real signatures", hooks, *self.real)
        entries = self.folder("entries")
        loaders = {"evil": ("index.js", f"var {samples.seed()} = {samples.DECODER}(0);\nString.{samples.FROM_CHAR_CODE}(127);\n"),
                   "nested": ("lib/main.js", f"{samples.GLOBAL}['!'] = 1; var {samples.seed('a')} = {samples.DECODER}(0);\n"),
                   "legit": ("index.js", "module.exports = require('./x')\n"),
                   "escape": ("../../../../../../etc/hosts", None)}
        npm_lock(entries, {name: "1.0.0" for name in loaders})
        for name, (main_file, content) in loaders.items():
            install_packages(entries, {name: {"name": name, "version": "1.0.0", "main": main_file}})
            if content is not None:
                write_file(entries / "node_modules" / name / main_file, content)
        write_venv(entries, {"requests": "2.31.0"})
        self.case("entries, real signatures", entries, *self.real)
        self.case("entries without every signature", entries, served=self.real[0])
        self.case("entries, no exec sink", entries, *self.real, exec_sink=False)
        for where in ("entry", "nonentry", "none"):
            deep = self.folder(f"deep-{where}")
            npm_lock(deep, {"leftpad": "1.0.0"})
            install_packages(deep, {"leftpad": {"name": "leftpad", "version": "1.0.0", "main": "index.js"}})
            package = deep / "node_modules" / "leftpad"
            write_file(package / "index.js", f"const x = {MARKER};\n" if where == "entry" else "module.exports=1;\n")
            write_file(package / "lib" / "payload.js", f"const x = {MARKER};\n" if where == "nonentry" else "ok;\n")
            self.case(f"deep {where}", deep, *self.real)
            self.case(f"deep {where}, no exec sink", deep, *self.real, exec_sink=False)
        for rel, big in (("lib/x.ts", False), (".internal/loader.js", False), ("bundle.js", True)):
            deep = self.folder(f"buried-{rel.replace('/', '-')}")
            npm_lock(deep, {"p": "1.0.0"})
            install_packages(deep, {"p": {"name": "p", "version": "1.0.0", "main": "index.js"}})
            write_file(deep / "node_modules" / "p" / "index.js", "module.exports=1;\n")
            body = f"const x = {MARKER};\n"
            write_file(deep / "node_modules" / "p" / rel, ("a=1;\n" * 500000 + body + "b=2;\n" * 500000) if big else body)
            self.case(f"buried {rel}", deep, *self.real, both_depths=False)
        budget = self.folder("budget")
        npm_lock(budget, {"p": "1.0.0"})
        install_packages(budget, {"p": {"name": "p", "version": "1.0.0", "main": "index.js"}})
        write_file(budget / "node_modules" / "p" / "index.js", "module.exports=1;\n")
        for index in range(4):
            write_file(budget / "node_modules" / "p" / f"m{index}.js", "const ok = 1;\n")
        write_file(budget / "node_modules" / "p" / "node_modules" / "child" / "child.js", f"const x = {MARKER};\n")
        write_file(budget / "outside.js", f"const x = {MARKER};\n")
        (budget / "node_modules" / "p" / "linked.js").symlink_to(budget / "outside.js")
        self.case("budget spent", budget, *self.real, budget=1)
        self.case("budget left", budget, *self.real, budget=10)
        self.case("budget spent on the last file read", budget, *self.real, budget=42)
        self.case("budget whole", budget, *self.real)
        capped = self.folder("capped")
        npm_lock(capped, {"p": "1.0.0"})
        install_packages(capped, {"p": "1.0.0"})
        for index in range(2001):
            write_file(capped / "node_modules" / "p" / f"f{index}.js", "ok;\n")
        self.case("source files past the cap", capped, *self.real)
        self.assert_probe_matches()


if __name__ == "__main__":
    unittest.main()
