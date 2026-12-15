#!/usr/bin/env bash
# Original remediation retained; launched through the guarded assessment wrapper.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/remediation_guard.sh"

set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

package="rsyslog"

apt-get install -y "$package"

dpkg-query -W -f='${Status}\n' "$package"
