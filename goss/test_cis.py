"""Offline tests. Use python3 -B -m unittest discover -s goss -p test_cis.py."""
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import unittest

from cis import select, suite, grade, collect


class ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        import re
        play = (root / "ansible/playbooks/goss.yml").read_text()
        sha = re.search(r'source_sha: "([0-9a-f]{40})"', play)[1]
        temp = TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        data = subprocess.check_output(["git", "archive", sha, "audit", "defaults/controls.csv", "expected"], cwd=root)
        subprocess.run(["tar", "xf", "-"], input=data, cwd=temp.name, check=True)
        cls.addClassCleanup(os.chdir, os.getcwd())
        os.chdir(temp.name)

    def test_coverage(self):
        rows = select()
        commands = suite(rows)["command"]
        self.assertEqual(len(commands), 28)
        self.assertEqual(Counter(r["type"] for r in rows), {"Automated": 20, "Manual": 8})
        for name in ("member1", "member2", "member3", "member4"):
            self.assertEqual(len(select(member=name)), 7)
        for key in ("1.1.1.2", "1.1.1.3", "1.5.2"):
            self.assertIn(f"bash audit/{key}.sh ", commands[key]["exec"])
        for old in ("1.1.2.2.4", "1.2.1.2", "1.5.7"):
            self.assertNotIn(old, commands)

    def test_filter(self):
        self.assertEqual(len(select(rule="7.1.1")), 1)
        for params in ({"rule": "1;ls"}, {"member": "member0"}, {"rule": "7.1.1", "member": "member3"}):
            with self.assertRaises(ValueError):
                select(**params)

    def test_grade(self):
        for key, rc, expected in (("7.1.1", 0, "PASS"), ("7.1.1", 1, "FAIL"), ("7.1.1", 2, "ERROR"),
                                  ("2.1.4", 0, "PENDING"), ("2.1.4", 1, "ERROR")):
            row = select(rule=key)[0]
            item = {"matcher-result": {"actual": rc}, "successful": rc == 0, "property": "exit-status"}
            trace = {"adapter_rc": rc, "rule": key}
            self.assertEqual(grade(row, item, trace)[0], expected)
            self.assertEqual(grade(row, item, {})[0], "ERROR")
            self.assertEqual(grade(row, dict(item, skipped=True), trace)[0], "ERROR")
            self.assertEqual(grade(row, dict(item, err="timeout"), trace)[0], "ERROR")

    def test_bad_goss_output(self):
        rows = select(rule="7.1.1")
        item = {"resource-id": "7.1.1"}
        for items in ([], [item, item], [{"resource-id": "1.2.3"}]):
            with self.assertRaises(ValueError):
                collect(rows, {"results": items})
        self.assertEqual(collect(rows, {"results": [item]})[0]["status"], "ERROR")


class CycleTests(unittest.TestCase):
    def test_candidate_gate(self):
        from remediate import candidates
        rows = [{"id": key, "type": kind, "status": status} for key, kind, status in [
            ("7.1.1", "Automated", "PASS"), ("7.1.3", "Automated", "FAIL"), ("2.1.4", "Manual", "PENDING")]]
        self.assertEqual(candidates(rows), ["7.1.3"])
        rows[1]["status"] = "ERROR"
        with self.assertRaises(ValueError):
            candidates(rows)
        rows[1]["status"] = "PASS"
        self.assertEqual(candidates(rows), [])
        rows[2]["status"] = "FAIL"
        with self.assertRaises(ValueError):
            candidates(rows)

    def setUp(self):
        import json
        import hashlib
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.before = self.root / "cis-goss-20261221T010000Z-a"
        self.after = self.root / "cis-goss-20261221T020000Z-b"
        for folder, action, a, b in [(self.before, "remediate", "FAIL", "PASS"),
                                     (self.after, "reaudit", "PASS", "FAIL")]:
            folder.mkdir()
            data = ("id,type,status,title,expected,output\n"
                    f"7.1.3,Automated,{a},group,644,mode\n"
                    f"7.1.1,Automated,{b},passwd,644,mode\n"
                    "2.1.4,Manual,PENDING,manual,review,evidence\n")
            (folder / "results.csv").write_text(data)
            meta = dict(host="v3", machine="m", config="cfg", uid=0, source_commit="abc",
                        started_at=folder.name, ids=["7.1.3", "7.1.1", "2.1.4"], action=action,
                        results_sha256=hashlib.sha256(data.encode()).hexdigest(),
                        counts={"PASS": 1, "FAIL": 1, "PENDING": 1})
            (folder / "metadata.json").write_text(json.dumps(meta))
        (self.before / "remediation.csv").write_text(
            "id,before,status,reason\n7.1.3,FAIL,FIXED,changed\n7.1.1,PASS,SKIPPED,compliant\n")

    def test_transitions_and_replay(self):
        from compare import compare
        from contextlib import redirect_stdout
        from io import StringIO
        with redirect_stdout(StringIO()):
            rows = compare(self.root, after=self.after.name)
            self.assertEqual(compare(self.root), rows)
        self.assertEqual([r["change"] for r in rows], ["FAIL -> PASS", "PASS -> FAIL", "PENDING -> PENDING"])
        self.assertEqual([r["remediation"] for r in rows], ["FIXED", "SKIPPED", "-"])

    def test_mismatch_rejected(self):
        from compare import select_pair
        import json
        path = self.before / "metadata.json"
        original = json.loads(path.read_text())
        for key in ("machine", "config", "source_commit", "ids", "results_sha256"):
            path.write_text(json.dumps({**original, key: "different"}))
            with self.assertRaises(ValueError):
                select_pair(self.root, self.before.name, self.after.name)
        with self.assertRaises(ValueError):
            select_pair(self.root, "../other", self.after.name)

    def test_idempotent_and_manual_need_no_native_run(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from remediate import finish
        import csv
        with TemporaryDirectory() as directory:
            previous = os.getcwd()
            try:
                os.chdir(directory)
                rows = [dict(id="7.1.3", type="Automated", status="PASS"),
                        dict(id="2.1.4", type="Manual", status="PENDING")]
                with redirect_stdout(StringIO()):
                    self.assertEqual(finish(None, rows, []), 0)
                with open("remediation.csv", newline="") as stream:
                    fixes = list(csv.DictReader(stream))
                self.assertEqual([(r["id"], r["status"]) for r in fixes], [("7.1.3", "SKIPPED")])
                self.assertFalse(Path("fixes").exists())
            finally:
                os.chdir(previous)
