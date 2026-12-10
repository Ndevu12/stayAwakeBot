"""Writes folders of manifests and lockfiles for the lockfile readers' differential test: every
format each reader takes, with broken and hostile variants of each."""
import json
from pathlib import Path

BS = chr(92)
LONG_DIGITS = "9" * 4400
DEEP = 5_000
# A JSON lockfile nested deeper than Python 3.11's decoder reads; later Pythons read it.
DEEP_JSON_LOCKFILE = "nested-json/package-lock.json"


def surrogate_escape(point: int) -> str:
    """Write a JSON or YAML escape of one UTF-16 unit. Takes it. Returns the escape."""
    return BS + "u" + format(point, "04x")


def _cases() -> dict[str, dict[str, bytes | str]]:
    lone = surrogate_escape(0xD800)
    trail = surrogate_escape(0xDC00)
    return {
        "npm-manifest": {
            "package.json": json.dumps({"dependencies": {"pkg-a": "1.2.3", "pkg-b": "^1.0.0", "pkg-c": "=v2.0.0", "pkg-d": " = 3.0.0-rc.1 ",
                                                         "pkg-e": "v" + chr(0x661) + ".2.3", "pkg-f": 5, "pkg-g": "1.2.3\n",
                                                         "pkg-h": "1.2", "@scope/pkg-i": "4.5.6+build.7", "pkg-j": "npm:x@1.0.0"},
                                        "devDependencies": {"pkg-k": "0.0.1"}, "optionalDependencies": ["pkg-l"],
                                        "peerDependencies": {"pkg-m": "1.0.0-alpha.1"}}),
            "nested/package.json": '{"dependencies": {"pkg-' + lone + '": "1.0.0", "pkg-n": "1.0.0' + trail + '"},}',
            "comments/package.json": '// lead\n{"dependencies": {/* x */ "pkg-o": "7.8.9",},}',
            "bom/package.json": chr(0xFEFF) + '{"dependencies": {"pkg-p": "1.1.1"}}',
            "broken/package.json": '{"dependencies": {"pkg-q": "1.0.0"',
            "list/package.json": "[1, 2]",
            "dupes/package.json": '{"dependencies": {"pkg-r": "1.0.0", "pkg-r": "2.0.0"}}',
        },
        "npm-locks": {
            "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
                "": {"name": "root", "version": "1.0.0"}, "node_modules/pkg-a": {"version": "1.0.0"},
                "node_modules/pkg-a/node_modules/@scope/pkg-b": {"version": "2.0.0"},
                "node_modules/alias": {"name": "pkg-real", "version": "3.0.0"}, "node_modules/pkg-c": {"version": 3},
                "node_modules/pkg-d": {"name": 5, "version": "1.0.0"}, "node_modules/pkg-e": {"name": "", "version": "1.0.0"},
                "node_modules/": {"version": "9.9.9"}, "lib/x": {"version": "1.0.0"}, "node_modules/pkg-f": "x"},
                "dependencies": {"pkg-g": {"version": "1.0.0", "dependencies": {"pkg-h": {"version": "2.0.0", "dependencies": {
                    "pkg-i": {"version": 1}}}}}, "pkg-j": [], "pkg-k": {"dependencies": {"pkg-l": {"version": "4.0.0"}}}}}),
            "shrink/npm-shrinkwrap.json": '{"packages": {"node_modules/pkg-' + lone + '": {"version": "1.0.0"}, '
                                          '"node_modules/x": {"name": "pkg-' + trail + '", "version": "2.0.0' + lone + '"}}}',
            "deep/package-lock.json": json.dumps({"dependencies": _nested_tree(130)}),
            "bigint/package-lock.json": '{"packages": {"node_modules/pkg-a": {"version": "1.0.0", "size": ' + LONG_DIGITS + '}}}',
            DEEP_JSON_LOCKFILE: "[" * DEEP + "]" * DEEP,
            "invalid-utf8/package-lock.json": b'{"packages": {"node_modules/pkg-\xff\xfe": {"version": "1.0.\xc3"}}}',
            "yarn.lock": ('# yarn lockfile v1\n\n"pkg-a@^1.0.0", pkg-a@^1.1.0:\n  version "1.2.0"\n  resolved "x"\n\n'
                          '"@scope/pkg-b@npm:^2.0.0":\n  version: 2.1.0\n\nalias@npm:pkg-real@^3:\n  version "3.0.1"\n\n'
                          'pkg-c:\n  version "0.1.0"\n\n@:\n  version "1.0.0"\n\n,pkg-d@1:\n  version   "4.0.0"\n  versionx "5"\n'
                          'pkg-e@1:\r\n  version "6.0.0"\r\npkg-f@1:' + chr(0x2028) + '  version "7.0.0"\n\tpkg-g@1:\n  version "8.0.0"\n'),
            "pnpm-lock.yaml": ("lockfileVersion: '9.0'\npackages:\n  /pkg-a@1.0.0:\n    resolution: {integrity: x}\n"
                               "  /@scope/pkg-b/2.0.0_peer@1.0.0:\n    dev: false\n  pkg-c@3.0.0(react@18.0.0):\n    bundledDependencies: [x, y, x, 5]\n"
                               "  alias@npm:pkg-real@4.0.0:\n    bundledDependencies: [z]\n  not-a-version: {}\n  5: {}\n"
                               '  "/pkg-' + lone + '@1.0.0":\n    bundledDependencies: ["' + trail + '"]\n'
                               "snapshots:\n  pkg-c@3.0.0(react@18.0.0):\n    dependencies: {}\n  pkg-d@1.2.3-beta.1+x: {}\n"),
            "two-docs/pnpm-lock.yaml": ("---\nlockfileVersion: '9.0'\npackages:\n  /pkg-x@1.0.0:\n    bundledDependencies: [a]\n"
                                        "---\npackages:\n  /pkg-x@1.0.0:\n    bundledDependencies: [b, a]\n  /pkg-y@2.0.0: {}\n---\n- list\n"),
            "bad-yaml/pnpm-lock.yaml": "packages:\n  /pkg-a@1.0.0: [\n",
            "bad-date/pnpm-lock.yaml": "packages:\n  /pkg-a@1.0.0: {}\nwhen: 2001-02-30\n",
            "bad-month/pnpm-lock.yaml": "packages:\n  /pkg-a@1.0.0: {}\nwhen: 2001-13-01\n",
            "bad-year/pnpm-lock.yaml": "packages:\n  /pkg-a@1.0.0: {}\nwhen: 0000-01-01\n",
            "bad-hour/pnpm-lock.yaml": "packages:\n  /pkg-a@1.0.0: {}\nwhen: 2001-01-01 25:00:00\n",
            "deep-yaml/pnpm-lock.yaml": "[" * 600 + "]" * 600,
            "packages-list/pnpm-lock.yaml": "packages: [a, b]\nsnapshots: 5\n",
        },
        "pypi": {
            "requirements.txt": ("# comment\nPkg_A.B==1.0.0\npkg-b == 2.0 ; python_version < '3'\npkg-c>=1.0\n-r other.txt\n"
                                 "--hash=sha256:x\npkg-d[extra,two]==3.0.0 --hash=sha256:abc\npkg-e==4.0#tail\npkg-f==1.0,<2\n"
                                 "  pkg-g==5.0  \npkg-h==" + chr(0x661) + "\npkg-i" + chr(0x3000) + "==6.0\r\nPKG---J==7.0\n"
                                 "pkg-k==1!2.0+local.1\n" + chr(0x2028) + "pkg-l==8.0\x85pkg-m==9.0\n"),
            "requirements-dev.txt": "pkg-n==1.0\n",
            "requirements.prod.txt": "pkg-o==2.0\n",
            "not-requirements.txt": "pkg-p==3.0\n",
            "requirements.in": "pkg-q==4.0\n",
            "poetry.lock": '[[package]]\nname = "Pkg_R"\nversion = "1.0.0"\n\n[[package]]\nname = "pkg-s"\nversion = 2\n[package.extras]\nx = 1\n',
            "uv/uv.lock": 'version = 1\n[[package]]\nname = "pkg-t"\nversion = "3.0"\nsource = { registry = "x" }\n',
            "Pipfile.lock": json.dumps({"default": {"Pkg.U": {"version": "==1.0.0"}, "pkg-v": {"version": "*"},
                                                    "pkg-w": {"version": "=== 2.0 "}, "pkg-x": {"version": "=="}, "pkg-y": "x",
                                                    "pkg-z": {"version": 5}},
                                        "develop": {"pkg-" + chr(0x130): {"version": "==3.0"}}}),
            "surrogates/Pipfile.lock": '{"default": {"pkg-' + lone + 'A": {"version": "==1.0' + trail + '"}}}',
            "broken/poetry.lock": '[[package]]\nname = "x"\nversion = \n',
            "int/poetry.lock": "package = 5\n",
            "bool/uv.lock": "package = true\n",
            "float/poetry.lock": "package = 1.5\n",
            "date/poetry.lock": "package = 1979-05-27\n",
            "datetime/poetry.lock": "package = 1979-05-27T07:32:00Z\n",
            "time/poetry.lock": "package = 07:32:00\n",
            "text/poetry.lock": "package = 'abc'\n",
            "table/poetry.lock": "[package]\nname = 'x'\nversion = '1'\n",
            "inline/uv.lock": "package = [{name = 'pkg-aa', version = '1.0'}, 'x', {name = 'pkg-ab'}]\n",
            "bigint/poetry.lock": "x = " + LONG_DIGITS + "\n[[package]]\nname = 'pkg-ac'\nversion = '1'\n",
            "deep/uv.lock": "x = " + "[" * 600 + "]" * 600 + "\n",
            "keys/poetry.lock": ".".join(["k"] * 1001) + " = 1\n",
        },
        "cargo": {
            "Cargo.lock": '# auto\nversion = 3\n\n[[package]]\nname = "pkg-a"\nversion = "1.0.0"\nsource = "x"\n\n[[package]]\nname = "pkg-b"\nversion = "0.1.0-rc.1"\n',
            "Cargo.toml": '[package]\nname = "x"\n',
            "crlf/Cargo.lock": '[[package]]\r\nname = "pkg-c"\r\nversion = "2.0.0"\r\n',
            "broken/Cargo.lock": "[[package]\nname = 'x'\n",
            "int/Cargo.lock": "package = 0\n",
            "nonzero/Cargo.lock": "package = -7\n",
            "escapes/Cargo.lock": '[[package]]\nname = "pkg-' + BS + 'u00e9"\nversion = "1.0"\n',
        },
        "go": {
            "go.sum": "github.com/a/b v1.2.3 h1:x=\ngithub.com/a/b v1.2.3/go.mod h1:y=\nexample.com/c" + chr(0x3000) + "v0.1.0 h1:z\n"
                      "short v\nnov 1.0.0\nx/y vx.y\ngolang.org/z v" + chr(0x661) + ".0\n",
            "go.mod": ("module example.com/x\n\ngo 1.21\n\nrequire (\n\tgithub.com/a/b/v2 v2.1.0 // indirect\n\tgolang.org/x/net v0.17.0\n"
                       "\t// only a comment\n\tbad\n)\nrequire example.com/d v1.0.0\nrequire(\nrequire example.com/e  v2.0.0+incompatible\n"
                       "replace x => y v1.0.0\nrequire ( // c\nexample.com/f v3.0.0\n)\n"),
        },
        "ruby": {
            "Gemfile.lock": ("GEM\n  remote: https://rubygems.org/\n  specs:\n    pkg-a (7.0.4)\n    pkg-b (1.13.6-x86_64-linux)\n"
                             "      pkg-c (~> 1.4)\n    pkg_d.e (2.0.0.beta1)\n    pkg-f (x1)\n     pkg-g (1.0)\n    pkg-h (1.0) \n"
                             "    pkg-i (1.0)\r\n\nPLATFORMS\n  ruby\n"),
            "Gemfile": "source 'x'\n",
        },
        "composer": {
            "composer.lock": json.dumps({"packages": [{"name": "vendor/pkg-a", "version": "v1.2.3"}, {"name": "vendor/pkg-b", "version": "2.0"},
                                                      {"name": "vendor/pkg-c", "version": "vx"}, {"name": 5, "version": "1"}, "x",
                                                      {"name": "vendor/pkg-d", "version": "v" + chr(0xB2)}],
                                         "packages-dev": [{"name": "vendor/pkg-e", "version": "dev-main"}]}),
            "int/composer.lock": '{"packages": 7}',
            "bool/composer.lock": '{"packages": [], "packages-dev": true}',
            "float/composer.lock": '{"packages": 0.5}',
            "zero/composer.lock": '{"packages": 0, "packages-dev": false}',
            "map/composer.lock": '{"packages": {"name": "x", "version": "1"}}',
            "text/composer.lock": '{"packages": "abc"}',
            "null/composer.lock": '{"packages": null}',
            "surrogates/composer.lock": '{"packages": [{"name": "vendor/' + lone + '", "version": "v1.0' + trail + '"}]}',
        },
        "nuget": {
            "packages.lock.json": json.dumps({"version": 1, "dependencies": {"net8.0": {"Pkg.A": {"type": "Direct", "resolved": "1.0.0"},
                                                                                         "Pkg.B": {"resolved": 2}, "Pkg.C": "x"},
                                                                              "net6.0": [], "net7.0": {"Pkg.D": {"resolved": "3.0.0-beta"}}}}),
            "app.csproj": "<Project/>",
            "list/packages.lock.json": '{"dependencies": [1]}',
        },
        "maven": {
            "pom.xml": ("<project><dependencies>\n<dependency><groupId> org.a </groupId><artifactId>pkg-a</artifactId><version>1.0.0</version></dependency>\n"
                        "<DEPENDENCY><GROUPID>org.b</GROUPID><ARTIFACTID>pkg-b</ARTIFACTID><VERSION>2.0</VERSION></DEPENDENCY>\n"
                        "<dependency scope='test'><groupId>org.c</groupId><artifactId>pkg-c</artifactId><version>${v}</version></dependency>\n"
                        "<dependency><groupId>org.d</groupId><artifactId>pkg-d</artifactId><version>[1.0,2.0)</version></dependency>\n"
                        "<dependency><groupId>org.e</groupId><artifactId>pkg-e</artifactId></dependency>\n"
                        "<dependency><groupId>org.f</groupId><dependency><artifactId>pkg-f</artifactId><version>3</version></dependency>\n"
                        "<dependencyManagement/><dependency><groupId>org.g</groupId><artifactId>pkg-g</artifactId><version> </version></dependency>\n"
                        "</dependencies></project>\n"),
            "gradle.lockfile": "# comment\norg.a:pkg-a:1.0.0=compileClasspath\norg.b:pkg-b:2.0\n  org.c:pkg-c:3.0=x \nbad:line\nempty=\n",
            "buildscript-gradle.lockfile": "org.d:pkg-d:4.0=classpath\n",
            "gradle/dependency-locks/compile.lockfile": "org.e:pkg-e:5.0\n",
            "other/compile.lockfile": "org.f:pkg-f:6.0\n",
            "build.gradle": "plugins {}\n",
        },
        "pub": {
            "pubspec.lock": ("# Generated\npackages:\n  pkg_a:\n    dependency: direct\n    description:\n      name: pkg_a\n    source: hosted\n"
                             '    version: "1.2.3"\n  pkg_b:\n    source: git\n    version: "2.0.0"\n  pkg_c:\n    source: hosted\n'
                             "  pkg_d: \n    version: 3.0.0\n    source: hosted\nsdks:\n  dart: '>=3.0.0'\n  pkg_e:\n    source: hosted\n"
                             '    version: "9"\npackages:\n  pkg_f:\n    source: "hosted"\n    version: "4.0.0+1"\n'),
            "pubspec.yaml": "name: x\n",
        },
        "unaudited": {
            "package.json": "{}", "vendor/Cargo.toml": "", "lib/go.mod": "", "node_modules/x/Gemfile": "",
            "src/App.csproj": "", "fixtures/pom.xml": "", "a/b/build.gradle.kts": "", "examples/pubspec.yaml": "",
            "setup.cfg": "", "composer.json": "",
        },
    }


def _nested_tree(depth: int) -> dict:
    tree: dict = {}
    for level in range(depth, 0, -1):
        tree = {f"pkg-{level}": {"version": f"{level}.0.0", "dependencies": tree}}
    return tree


def write_lockfile_cases(root: Path) -> list[Path]:
    """Write every case folder. Takes the folder to write under. Returns the case folders."""
    folders = []
    for name, files in _cases().items():
        folder = root / name
        for rel, content in files.items():
            path = folder / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content, encoding="utf-8", newline="")
        folders.append(folder)
    return folders
