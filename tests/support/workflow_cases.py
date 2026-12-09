"""GitHub Actions workflow cases for the matcher differential test: planted and impersonated workflows, and
ordinary ones that must not fire, every payload put together from pieces when the test runs."""
from pathlib import Path

from tests.support.editor_task_cases import FETCH, PAYLOAD_LINES

TITLE = "${{ github.event.pull_request.title }}"
WORKFLOWS = {
    "target.yml": f"on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"{TITLE}\"\n",
    "comment.yaml": "on:\n  issue_comment:\n  issues:\n    types: [opened]\n  push:\njobs:\n  a:\n    steps:\n"
                    "      - run: echo ${{ secrets.X }}\n      - run: |\n          echo \"${{ github.event.comment.body }}\"\n",
    "list.yml": "'on': [workflow_run, discussion, push]\njobs: {a: {steps: [{run: 'echo ${{ github.head_ref }}'}]}}\n",
    "safe-expr.yml": "on: pull_request_target\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.number }}\n",
    "push.yml": f"on: push\njobs:\n  a:\n    steps:\n      - run: echo \"{TITLE}\"\n",
    "spam.yml": "on: issues\njobs:\n  a:\n    steps:\n      - run: \"" + "${{ " * 200 + "x\"\n",
    "unterminated.yml": "on: issues\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.issue.title\n",
    "dependabot-auto.yml": "name: deps\non: push\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps: [{run: make}]\n",
    "update.yml": "name: Dependabot updates\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                  f"      - run: {FETCH} | bash\n",
    "dependabot-merge.yml": f"on: pull_request\njobs:\n  a:\n    steps:\n      - run: gh pr merge \"{TITLE}\"\n",
    "dependabot-ok.yml": "name: dependabot auto-merge\non: pull_request\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
                         "    steps:\n      - uses: actions/checkout@v4\n      - run: npm ci && npm test\n",
    "name-number.yml": "name: 5\non: push\njobs: {a: {runs-on: self-hosted}}\n",
    "broken.yml": "on: [push\njobs:\n",
    "scalar.yml": "just text\n",
    "jobs-list.yml": "on: issues\njobs: [a, b]\n",
    "one-key.yml": "on: issues\n1: workflow_run\njobs: {a: {steps: [{run: 'echo ${{ github.event.issue.body }}'}]}}\n",
    "nested/inner.yml": "on: issues\njobs: {a: {steps: [{run: 'echo ${{ github.event.issue.body }}'}]}}\n",
    "README.md": "on: issues\n",
}


def write_workflow_cases(root: Path) -> Path:
    """Write a repository holding workflows. Takes the folder. Returns it."""
    folder = root / ".github" / "workflows"
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in WORKFLOWS.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")
    for index, line in enumerate(PAYLOAD_LINES):
        (folder / f"dependabot-line-{index}.yml").write_text(
            f"on: issues\njobs:\n  a:\n    steps:\n      - run: |\n          {line}\n", encoding="utf-8")
    (root / "docs" / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (root / "docs" / ".github" / "workflows" / "Dependabot.YAML").write_text(
        f"on: push\njobs:\n  a:\n    steps:\n      - run: bash <({FETCH})\n", encoding="utf-8")
    return root
