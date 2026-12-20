#!/usr/bin/env bash
# Ensure access to /etc/passwd- is configured
exec bash "$(dirname "$0")/../lib/audit.sh" 7.1.2
