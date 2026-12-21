"""Build a readable, byte-faithful view of the pinned CIS shell snippets."""
import argparse
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SHA = "161e9acc3b07fd4d358d8af9f2a6a734d2a3789f"


def git_bytes(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def render(rule, phase):
    if not re.fullmatch(r"\d+(?:\.\d+)+", rule):
        raise ValueError("Invalid CIS ID")
    prefix = f"cis-original/{phase}/{rule}/"
    paths = [p for p in git_bytes("ls-tree", "-r", "--name-only", SHA, prefix).decode().splitlines()
             if p.endswith(".sh")]
    if not paths:
        raise ValueError(f"No original CIS {phase} code for {rule}")
    lines = [
        f"# CIS {rule} — {phase}",
        "",
        f"Source commit `{SHA}`. Each Bash block below is copied from Git without reformatting.",
        "The step order follows the numbered filenames. These files are for reading.",
        "",
    ]
    for path in paths:
        source = git_bytes("show", f"{SHA}:{path}").decode()
        if "```" in source:
            raise ValueError(f"Cannot safely render Markdown fence in {path}")
        lines.extend((f"## {Path(path).name}", "", f"Original path `{path}`", "",
                      "```bash", source.rstrip("\n"), "```", ""))
    return "\n".join(lines).encode(), paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rule")
    parser.add_argument("--phase", choices=("audit", "remediation"), default="audit")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        content, paths = render(args.rule, args.phase)
    except (ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    output = args.output or ROOT / "reports" / "goss" / "source" / f"{args.rule}-{args.phase}.md"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(content)
    print(output)
    print(f"{len(paths)} original Bash steps from {SHA[:7]}")


if __name__ == "__main__":
    main()
