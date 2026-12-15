"""saw-platform finds the GitHub sign-in exactly as main's `resolve_token` does: the token variables,
then the GitHub App's installation token, then the GitHub CLI, with the same lines on standard error
and the same calls to GitHub's API. The GitHub CLI is a stand-in program in a test folder, GitHub's API
answers from a table, and only the RSA step of the App's JWT is stood in for, on both sides. The
stand-in CLIs are shell scripts, and the cases run off Windows."""
import contextlib
import email.message
import io
import json
import os
import shutil
import stat
import subprocess
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from stayawake.lib import auth, github_app
from stayawake.lib.signing import jwt
from tests.support.rust_probe import ProbeCase

API = "https://api.github.com"
NOW = 1_700_000_000
NOT_FOUND = '{"message": "Not Found"}'
ANSWER_CHANGING = ("GH_SECURITY_TOKEN", "GITHUB_TOKEN", "GH_APP_ID", "GH_APP_PRIVATE_KEY", "GH_APP_PRIVATE_KEY_PATH",
                   "GH_APP_INSTALLATION_ID", "HOME", "XDG_CONFIG_HOME", "PATH", "PATHEXT")

GH_SIGNED_IN = 'printf "  gho_standin\\n\\n"\n'
GH_WITHOUT_HOSTNAME = 'if [ "$#" -eq 4 ]; then echo "unknown flag: --hostname" >&2; exit 1; fi\necho gho_old\n'
GH_SIGNED_OUT = 'echo "You are not logged into any GitHub hosts." >&2\nexit 1\n'
GH_SAYS_NOTHING = "exit 0\n"
GH_BLANK_THEN_TOKEN = 'if [ "$#" -eq 4 ]; then printf " \\t\\n"; exit 0; fi\necho gho_second\n'
MINTED = '{"token": "ghs_minted", "expires_at": "2030-01-01T00:00:00Z", "permissions": {"contents": "read"}}'


def _token_answer(body, status=201):
    return {"status": status, "body": body}


# Each case: its variables (paths under the home written `{home}`), the stand-in CLI's script or None,
# the files written under the home, and the API's answers.
CASES = {
    "security token first, trimmed": ({"GH_SECURITY_TOKEN": "  sec\t", "GITHUB_TOKEN": "gt"}, GH_SIGNED_IN, {}, {}),
    "blank security token skipped": ({"GH_SECURITY_TOKEN": "  ", "GITHUB_TOKEN": "gt"}, GH_SIGNED_IN, {}, {}),
    "empty variable falls to the CLI": ({"GITHUB_TOKEN": ""}, GH_SIGNED_IN, {}, {}),
    "CLI too old for a host": ({}, GH_WITHOUT_HOSTNAME, {}, {}),
    "CLI signed out": ({}, GH_SIGNED_OUT, {}, {}),
    "CLI says nothing": ({}, GH_SAYS_NOTHING, {}, {}),
    "CLI blank for the host": ({}, GH_BLANK_THEN_TOKEN, {}, {}),
    "CLI cannot start": ({}, "#!/nonexistent/interpreter\n", {}, {}),
    "no CLI": ({}, None, {}, {}),
    "App with every variable": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer(MINTED)}),
    "App finds its only installation": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY"}, GH_SIGNED_IN, {},
        {"GET /app/installations?per_page=100": _token_answer('[{"id": 99}]', 200),
         "POST /app/installations/99/access_tokens": _token_answer(MINTED)}),
    "App with no installation": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY"}, GH_SIGNED_IN, {},
        {"GET /app/installations?per_page=100": _token_answer("[]", 200)}),
    "App with two installations": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY"}, GH_SIGNED_IN, {},
        {"GET /app/installations?per_page=100": _token_answer('[{"id": 1}, {"id": 2}]', 200)}),
    "App refused its installations": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY"}, GH_SIGNED_OUT, {},
        {"GET /app/installations?per_page=100": _token_answer('{"message": "Bad credentials"}', 401)}),
    "App installation not an object": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY"}, GH_SIGNED_IN, {},
        {"GET /app/installations?per_page=100": _token_answer("[5]", 200)}),
    "App mint refused": ({"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {}, {}),
    "App mint rate limited": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer('{"message": "slow down"}', 500)}),
    "App mint with no token": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer('{"token": ""}')}),
    "App mint answers a list": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer('["ghs_x"]')}),
    "App mint not JSON": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer("not json")}),
    "App token a number": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer('{"token": 123}')}),
    "App expiry a number": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer('{"token": "ghs_x", "expires_at": 5}')}),
    "App expiry not a date": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer('{"token": "ghs_x", "expires_at": "soon"}')}),
    "App key cannot sign": ({"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "BROKEN", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {}, {}),
    "App key blank": ({"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": " \n", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {}, {}),
    "App id not ASCII": (
        {"GH_APP_ID": "é-\U0001f600", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer(MINTED)}),
    "App id alone": ({"GH_APP_ID": "7"}, GH_SIGNED_IN, {}, {}),
    "App key file": (
        {"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY_PATH": "{home}/key.pem", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN,
        {"key.pem": b"KEY\r\nLINE\rEND\n"}, {"POST /app/installations/42/access_tokens": _token_answer(MINTED)}),
    "App key file missing": ({"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY_PATH": "{home}/none.pem"}, GH_SIGNED_IN, {}, {}),
    "App key file not UTF-8": (
        {"GH_APP_PRIVATE_KEY_PATH": "{home}/key.pem"}, GH_SIGNED_IN, {"key.pem": b"KEY\xff"}, {}),
    "App key file empty": ({"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY_PATH": "{home}/key.pem"}, GH_SIGNED_IN, {"key.pem": b""}, {}),
    "App file": (
        {}, GH_SIGNED_IN,
        {".config/saw/github-app.json": b'{"app_id": 12, "private_key_pem": "KEY", "installation_id": 5}'},
        {"POST /app/installations/5/access_tokens": _token_answer(MINTED)}),
    "App file under its own config home": (
        {"XDG_CONFIG_HOME": "{home}/elsewhere"}, GH_SIGNED_IN,
        {"elsewhere/saw/github-app.json": b'{"app_id": "12", "private_key_pem": "KEY", "installation_id": "5"}'},
        {"POST /app/installations/5/access_tokens": _token_answer(MINTED)}),
    "App file in its earlier place": (
        {}, GH_SIGNED_IN,
        {".config/stayawake/github-app.json": b'{"app_id": "12", "private_key_pem": "KEY", "installation_id": "5"}'},
        {"POST /app/installations/5/access_tokens": _token_answer(MINTED)}),
    "App file in both places": (
        {}, GH_SIGNED_IN,
        {".config/stayawake/github-app.json": b'{"app_id": "1", "private_key_pem": "OLD"}',
         ".config/saw/github-app.json": b'{"app_id": "2", "private_key_pem": "KEY", "installation_id": "5"}'},
        {"POST /app/installations/5/access_tokens": _token_answer(MINTED)}),
    "App file without a key": ({}, GH_SIGNED_IN, {".config/saw/github-app.json": b'{"app_id": "12"}'}, {}),
    "App file not JSON": ({}, GH_SIGNED_IN, {".config/saw/github-app.json": b"{app_id"}, {}),
    "App file not UTF-8": ({}, GH_SIGNED_IN, {".config/saw/github-app.json": b'\xff{"app_id": "1"}'}, {}),
    "App file a list": ({}, GH_SIGNED_IN, {".config/saw/github-app.json": b'["app_id"]'}, {}),
    "App file key a number": (
        {"GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {".config/saw/github-app.json": b'{"app_id": "12", "private_key_pem": 9}'}, {}),
    "App file installation a number": (
        {}, GH_SIGNED_IN, {".config/saw/github-app.json": b'{"app_id": "12", "private_key_pem": "KEY", "installation_id": 1.5}'},
        {"POST /app/installations/1.5/access_tokens": _token_answer(MINTED)}),
    "App file a folder": ({}, GH_SIGNED_IN, {".config/saw/github-app.json/inside": b"{}"}, {}),
    "variable wins over the App": (
        {"GITHUB_TOKEN": "gt", "GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": "KEY", "GH_APP_INSTALLATION_ID": "42"}, GH_SIGNED_IN, {},
        {"POST /app/installations/42/access_tokens": _token_answer(MINTED)}),
}

HINT_ACTIONS = ["auditing branch protection", "", "x", "ßeta", "ǆ digraph", "this operation"]


def _base_environment():
    return {name: value for name, value in os.environ.items() if name not in ANSWER_CHANGING}


def _with_home(variables, home):
    return {name: value.replace("{home}", str(home)) for name, value in variables.items()}


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _answering(answers, calls):
    """Stand in for urllib's urlopen with the case's answers. Takes them and the list calls are
    recorded in. Returns the stand-in."""
    def urlopen(request, timeout=None, context=None):
        path = request.full_url[len(API):]
        method = request.get_method()
        calls.append([method, path, request.get_header("Authorization")])
        answer = answers.get(f"{method} {path}", {"status": 404, "body": NOT_FOUND})
        if 200 <= answer["status"] < 300:
            return _Response(answer["body"].encode())
        raise urllib.error.HTTPError(request.full_url, answer["status"], "refused", email.message.Message(),
                                     io.BytesIO(answer["body"].encode()))
    return urlopen


def _key_components(pem):
    if "BROKEN" in (pem or "").strip():
        raise jwt.JwtSignError("the stand-in cannot sign with this key")
    return 1, 1, 1


def main_resolved(env, answers, signing=True):
    """Run main's `resolve_token` under an environment and API answers, its RSA step stood in for
    unless `signing` is off. Takes them. Returns what the probe answers for it."""
    calls, stderr = [], io.StringIO()
    github_app._cache.clear()
    github_app._owner_installation.clear()
    with contextlib.ExitStack() as stack:
        if signing:
            stack.enter_context(mock.patch.object(jwt, "_rsa_components", _key_components))
            stack.enter_context(mock.patch.object(jwt, "_sign", return_value=b"stand-in signature"))
        stack.enter_context(mock.patch.dict(os.environ, env, clear=True))
        stack.enter_context(mock.patch.object(urllib.request, "urlopen", _answering(answers, calls)))
        stack.enter_context(mock.patch.object(github_app.time, "time", return_value=float(NOW)))
        stack.enter_context(contextlib.redirect_stderr(stderr))
        token, source = auth.resolve_token()
    return {"token": token if token is None else str(token), "source": source,
            "reported": stderr.getvalue().splitlines(), "calls": calls}


def _files_under(home):
    """List every file under a home with its bytes and, off Windows, its owner permissions."""
    found = {}
    for path in sorted(home.rglob("*")):
        if path.is_file() and path.parent.name != "bin":
            mode = stat.S_IMODE(path.stat().st_mode) if os.name != "nt" else None
            found[path.relative_to(home).as_posix()] = [path.read_bytes().hex(), mode]
    return found


@unittest.skipIf(os.name == "nt", "the stand-in GitHub CLIs are shell scripts")
class SignInMatchesMain(ProbeCase):
    package = "saw-platform"
    example = "sign_in_probe"

    def _home(self, side, name, gh_script, files):
        home = self.work / side / name.replace(" ", "-")
        bin_folder = home / "bin"
        bin_folder.mkdir(parents=True)
        if gh_script is not None:
            gh = bin_folder / "gh"
            gh.write_text(gh_script if gh_script.startswith("#!") else "#!/bin/sh\n" + gh_script)
            gh.chmod(0o755)
        for relative, content in files.items():
            (home / relative).parent.mkdir(parents=True, exist_ok=True)
            (home / relative).write_bytes(content)
        return home

    def _env(self, home, variables):
        return {**_base_environment(), "HOME": str(home), "PATH": str(home / "bin"), **_with_home(variables, home)}

    def test_sign_in_matches_main(self):
        requests, expected, homes = [], [], []
        for name, (variables, gh_script, files, answers) in CASES.items():
            main_home = self._home("main", name, gh_script, files)
            expected.append([main_resolved(self._env(main_home, variables), answers), _files_under(main_home)])
            rust_home = self._home("rust", name, gh_script, files)
            requests.append({"ask": "resolve", "env": self._env(rust_home, variables), "answers": answers, "now": NOW})
            homes.append(rust_home)
        answers = self.probe(requests)
        for name, want, got, home in zip(CASES, expected, answers, homes):
            with self.subTest(name):
                self.assertEqual([got, _files_under(home)], want)

    def test_tokens_never_reach_the_reported_lines(self):
        for name, (variables, gh_script, files, answers) in CASES.items():
            home = self._home("main", name, gh_script, files)
            found = main_resolved(self._env(home, variables), answers)
            if found["token"]:
                with self.subTest(name):
                    self.assertFalse(any(found["token"] in line for line in found["reported"]))

    def test_no_credential_hint_matches_main(self):
        requests, expected = [], []
        for installed in (True, False):
            home = self._home("hint", f"installed-{installed}", GH_SIGNED_IN if installed else None, {})
            env = self._env(home, {})
            for action in HINT_ACTIONS:
                with mock.patch.dict(os.environ, env, clear=True):
                    expected.append({"hint": auth.no_credential_hint(action), "installed": auth.gh_installed()})
                requests.append({"ask": "hint", "env": env, "action": action})
        self.assertEqual(self.probe(requests), expected)


OPENSSL = shutil.which("openssl")


@unittest.skipIf(os.name == "nt" or OPENSSL is None, "the stand-in GitHub CLIs are shell scripts, and keys are made with openssl")
class OpensslSignsAsMain(ProbeCase):
    """The App's JWT signed through openssl is main's own signed JWT, byte for byte, for the same key
    and clock, whether the key comes from the variable, the key file or the App's file."""
    package = "saw-platform"
    example = "sign_in_probe"

    def _key(self, name, *options):
        path = self.work / name
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(path)],
                       check=True, capture_output=True, env=dict(os.environ))
        if options:
            subprocess.run([OPENSSL, "pkey", "-in", str(path), "-out", str(path), *options], check=True, capture_output=True,
                           env=dict(os.environ))
        return path.read_text(encoding="ascii")

    def test_the_signed_jwt_is_mains_byte_for_byte(self):
        pkcs8, pkcs1 = self._key("pkcs8.pem"), self._key("pkcs1.pem", "-traditional")
        minted = {"POST /app/installations/42/access_tokens": _token_answer(MINTED)}
        app_file = json.dumps({"app_id": "12", "private_key_pem": pkcs8, "installation_id": "42"}).encode()
        cases = {
            "key in the variable": ({"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY": pkcs8, "GH_APP_INSTALLATION_ID": "42"}, {}),
            "key file": ({"GH_APP_ID": "7", "GH_APP_PRIVATE_KEY_PATH": "{home}/key.pem", "GH_APP_INSTALLATION_ID": "42"},
                         {"key.pem": pkcs1.replace("\n", "\r\n").encode()}),
            "App file": ({}, {".config/saw/github-app.json": app_file}),
        }
        requests, expected = [], []
        for name, (variables, files) in cases.items():
            homes = [SignInMatchesMain._home(self, side, name, GH_SIGNED_IN, files) for side in ("main", "rust")]
            envs = [{**SignInMatchesMain._env(self, home, variables), "PATH": f"{home / 'bin'}{os.pathsep}{Path(OPENSSL).parent}"}
                    for home in homes]
            expected.append(main_resolved(envs[0], minted, signing=False))
            requests.append({"ask": "resolve", "env": envs[1], "answers": minted, "now": NOW, "signer": "openssl"})
        for name, want, got in zip(cases, expected, self.probe(requests)):
            with self.subTest(name):
                self.assertEqual(got, want)
                self.assertTrue(got["calls"] and got["calls"][0][2].startswith("Bearer ey"), got)


if __name__ == "__main__":
    unittest.main()
