#!/usr/bin/env bash

set -euo pipefail

systemctl unmask systemd-journald.service
systemctl start systemd-journald.service

systemctl is-active systemd-journald.service
