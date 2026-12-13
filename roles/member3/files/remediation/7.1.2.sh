#!/usr/bin/env bash

set -euo pipefail

target="/etc/passwd-"

[[ -f "$target" ]] || exit 2

chmod u-x,go-wx "$target"
chown root:root "$target"
