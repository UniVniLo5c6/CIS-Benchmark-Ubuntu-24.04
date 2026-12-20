#!/usr/bin/env bash
# Ensure rsyslog service is enabled and active
exec bash "$(dirname "$0")/../lib/audit.sh" 6.1.2.2
