#!/usr/bin/env bash
# Manual 6.2.3.30, extra evidence for the reviewer after augenrules --check.
set -eu
[[ $1 == 6.2.3.30 ]] || exit 2
echo '--- Actual runtime rules ---'
auditctl -l
echo '--- Kernel audit settings ---'
auditctl -s
echo '--- Persistent rules ---'
cat /etc/audit/audit.rules
