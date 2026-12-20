#!/usr/bin/env bash
# Ensure rsyslog forwarding uses gtls
exec bash "$(dirname "$0")/../lib/audit.sh" 6.1.2.9
