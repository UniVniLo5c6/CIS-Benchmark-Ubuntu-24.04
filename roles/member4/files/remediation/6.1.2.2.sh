#!/usr/bin/env bash

set -euo pipefail

systemctl unmask rsyslog.service
systemctl enable rsyslog.service
systemctl start rsyslog.service

systemctl is-enabled rsyslog.service
systemctl is-active rsyslog.service
