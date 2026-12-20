#!/usr/bin/env bash
# Ensure journald service is active
exec bash "$(dirname "$0")/../lib/audit.sh" 6.1.1.1.1
