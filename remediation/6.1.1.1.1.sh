#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

set -euo pipefail

systemctl unmask systemd-journald.service
systemctl start systemd-journald.service

systemctl is-active systemd-journald.service
