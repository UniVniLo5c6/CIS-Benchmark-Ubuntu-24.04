#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

set -euo pipefail

systemctl unmask rsyslog.service
systemctl enable rsyslog.service
systemctl start rsyslog.service

systemctl is-enabled rsyslog.service
systemctl is-active rsyslog.service
