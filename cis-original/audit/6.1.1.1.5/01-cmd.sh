#!/usr/bin/env bash
systemd-analyze cat-config systemd/journald.conf | tac | \
grep -Psi -- '\b(SystemMaxUse|SystemKeepFree|RuntimeMaxUse|RuntimeKeepFree|MaxFileSec)='
