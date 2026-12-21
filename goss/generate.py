"""Generate a readable Goss command file from the reviewed CIS Git commit."""
import argparse
from pathlib import Path
from io import BytesIO
import subprocess
import sys
import tarfile
import tempfile
import os
import re

from cis import select, suite, write_suite

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SHA = "161e9acc3b07fd4d358d8af9f2a6a734d2a3789f"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rule", default="")
    parser.add_argument("--member", default="")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--commit", default=SOURCE_SHA)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("Commit must be a full Git SHA")
    if args.output is None:
        name = f"{args.rule}.yaml" if args.rule else f"{args.member}.yaml" if args.member else "goss.yaml"
        args.output = ROOT / "goss" / "generated" / name
    if not args.output.is_absolute():
        args.output = Path.cwd() / args.output
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="cis-goss-source-") as directory:
        archive = subprocess.run(
            ["git", "-C", str(ROOT), "archive", "--format=tar", args.commit,
             "audit", "defaults/controls.csv", "expected"],
            check=True, stdout=subprocess.PIPE,
        )
        with tarfile.open(fileobj=BytesIO(archive.stdout)) as source:
            source.extractall(directory, filter="data")
        previous = Path.cwd()
        try:
            os.chdir(directory)
            rows = select(args.rule, args.member)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            write_suite(args.output, rows, suite(rows))
        finally:
            os.chdir(previous)
    print(f"{len(rows)} CIS commands from {args.commit[:7]}: {args.output}")


if __name__ == "__main__":
    sys.exit(main())
