"""Configuration files for the matcher differential test: credentials committed as `${VAR:default}` fallbacks, and
defaults that are dummies or no secret, every secret-shaped value put together from pieces when the test runs."""
from pathlib import Path

from tests.support import samples

REAL = samples.joined("Zq7vR2", "pLx9wK4m")
OTHER = samples.joined("s3cr", "Et-Pr0d-v4lue")


def _placeholders() -> str:
    lines = [f"db:\n  password: ${{DB_PASSWORD:{REAL}}}", "  token: ${API_TOKEN:changeme}",
             "  key: ${SECRET_KEY:${OTHER_KEY}}", "  api: ${API_KEY:12345678} ${API_KEY:  short  }",
             f"  user: ${{USER_NAME:{REAL}}} ${{signing.key:{REAL}}} ${{db.password:{OTHER}}}",
             "  t: ${TOKEN:<your-token>} ${TOKEN:xxxxxxxxx} ${TOKEN:TRUE} ${TOKEN:localhost} ${TOKEN:Test-value-1}",
             f"  é: ${{Private-Key:{REAL}}} ${{PRIVATE_KEY:{REAL}}} ${{Signing_Key: {OTHER} }}",
             f"  split: ${{TOKEN:{REAL}\n  rest}}", "  nothing: ${", f"  pass: ${{PASSWD:{REAL}}}${{pass:{OTHER}}}",
             "  digits: ${API_KEY:\u00b9\u00b2\u00b3\u2074\u2075\u2076\u2077\u2078} ${API_KEY:\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668}"]
    return "\n".join(lines) + "\n"


def write_config_secret_cases(root: Path) -> Path:
    """Write configuration files and others. Takes the folder. Returns it."""
    text = _placeholders()
    for rel in ("app/application.yml", "app/settings.YAML", "app/.env", "app/db.properties", "app/x.toml", "app/a.cfg",
                "app/b.ini", "app/c.conf", "app/d.json", "app/notes.txt", "conf.d/file", "app/prod.env.example", "noext"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    (root / "app" / "empty.yml").write_text("", encoding="utf-8")
    (root / "app" / "crlf.yml").write_text(text.replace("\n", "\r\n"), encoding="utf-8", newline="")
    return root
