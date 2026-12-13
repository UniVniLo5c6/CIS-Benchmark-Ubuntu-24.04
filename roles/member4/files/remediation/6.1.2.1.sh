#!/usr/bin/env bash

set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

package="rsyslog"

apt-get install -y "$package"

dpkg-query -W -f='${Status}\n' "$package"
