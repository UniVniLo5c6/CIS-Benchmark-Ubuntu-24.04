# Expected output contracts

Each Automated control has one `<ID>.json`. `criterion` is the repo's readable
condition; `pass_stdout_patterns` are regular expressions that must all match
the raw audit stdout when the audit script exits 0. The script's exit code
still determines FAIL (1), ERROR (2 or other) and applicability review (4).
An exit 0 with a missing required output pattern is FAIL. The raw stdout and
stderr remain in `evidence/` and `stderr/`; they are never rewritten to fit a
pattern. Remediation runs only after a conclusive FAIL and then invokes the
same audit script again. A second `reaudit` creates a separate run.

These patterns describe the **repository adaptation**. They are not claimed to
be verbatim text from the CIS Benchmark. The printed page is a locator into
the supplied CIS Ubuntu 24.04 v2.0.0 PDF. Review the Audit, Remediation,
Example and applicability text against that PDF before claiming CIS fidelity.
Manual controls have no machine pass contract; a reviewer decides from the
collected evidence, with name and rationale recorded in `reviews.csv`.

Do not compare stdout as a fixed byte string: valid configurations can differ
in paths, ordering or values. `FIXED` means remediation ran and the immediate
post-check passed; `ALREADY_COMPLIANT` means the pre-check already passed;
`SKIPPED` means no change was made. Compliance after a fix is reported by a
separate audit or reaudit result of PASS.
