#!/usr/bin/env python3
"""Generate XCCDF 1.2 and 28 SCE audit checks from the pinned CIS source."""

import csv, html, json, pathlib, sys


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: generate_sce.py <work_dir>", file=sys.stderr)
        return 2

    work = pathlib.Path(sys.argv[1])
    checks = work / "checks"
    checks.mkdir(parents=True, exist_ok=True)

    controls = []
    with (work / "reference/controls.csv").open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            cid = row["id"].strip()
            lines = (work / "audit" / f"{cid}.sh").read_text(encoding="utf-8").splitlines()
            title = lines[1].lstrip("# ").strip() if len(lines) > 1 else cid
            exp = json.loads((work / "expected" / f"{cid}.json").read_text(encoding="utf-8"))
            controls.append({
                "id": cid, "member": row["member"].strip(),
                "type": row["benchmark_type"].strip(),
                "page": row["benchmark_printed_page"].strip(),
                "title": title, "criterion": exp.get("criterion", ""),
            })

    rid = lambda cid: "xccdf_org.cis.ubuntu2404_rule_" + cid.replace(".", "_")

    for c in controls:
        cid = c["id"]
        if c["type"] == "Manual":
            code = (
                "#!/bin/bash\n"
                'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
                f'out="$(bash "{work}/audit/{cid}.sh" 2>&1)"; rc=$?\n'
                "printf '%s\\n' \"$out\"\n"
                '[ "$rc" -eq 0 ] && exit "${XCCDF_RESULT_NOT_CHECKED:-106}"\n'
                'exit "${XCCDF_RESULT_ERROR:-103}"\n'
            )
        else:
            code = (
                "#!/bin/bash\n"
                'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
                f'out="$(bash "{work}/audit/{cid}.sh" 2>&1)"; rc=$?\n'
                "printf '%s\\n' \"$out\"\n"
                'case "$rc" in\n'
                '    0) exit "${XCCDF_RESULT_PASS:-101}" ;;\n'
                '    1) exit "${XCCDF_RESULT_FAIL:-102}" ;;\n'
                '    4) exit "${XCCDF_RESULT_NOT_APPLICABLE:-105}" ;;\n'
                '    *) exit "${XCCDF_RESULT_ERROR:-103}" ;;\n'
                "esac\n"
            )
        p = checks / f"{cid}.sh"
        p.write_text(code, encoding="utf-8")
        p.chmod(0o755)

    profiles = [("all", "All 28 Controls", [c["id"] for c in controls])] + [
        (m, f"{m} Controls", [c["id"] for c in controls if c["member"] == m])
        for m in ("member1", "member2", "member3", "member4")
    ]
    xml = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.cis.ubuntu2404_benchmark_cis">',
        '  <status date="2026-12-22">draft</status>',
        '  <title>CIS Ubuntu 24.04 LTS v2.0.0 — Victim v3 (OpenSCAP SCE)</title>',
        '  <version>2.0.0</version>',
    ]
    for pid, ptitle, pids in profiles:
        xml.append(f'  <Profile id="xccdf_org.cis.ubuntu2404_profile_{pid}">')
        xml.append(f'    <title>{html.escape(ptitle)}</title>')
        xml.extend(f'    <select idref="{rid(cid)}" selected="true"/>' for cid in pids)
        xml.append('  </Profile>')

    for m in ("member1", "member2", "member3", "member4"):
        xml.append(f'  <Group id="xccdf_org.cis.ubuntu2404_group_{m}"><title>{m}</title>')
        for c in [x for x in controls if x["member"] == m]:
            cid = c["id"]
            desc = "[" + c["type"] + "] p." + c["page"] + " - " + c["criterion"]
            xml += [
                f'    <Rule id="{rid(cid)}" selected="false" severity="medium">',
                f'      <title>{html.escape(cid)} | {html.escape(c["title"])}</title>',
                f'      <description>{html.escape(desc)}</description>',
                f'      <ident system="https://www.cisecurity.org/benchmark/ubuntu_linux">{html.escape(cid)}</ident>',
                '      <check system="http://open-scap.org/page/SCE">',
                f'        <check-content-ref href="checks/{cid}.sh"/>',
                '      </check>',
                '    </Rule>',
            ]
        xml.append('  </Group>')
    xml.append('</Benchmark>')
    (work / "cis-xccdf.xml").write_text("\n".join(xml) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
