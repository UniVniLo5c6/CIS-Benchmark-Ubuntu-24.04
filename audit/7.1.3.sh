#!/usr/bin/env bash
# Ensure access to /etc/group is configured
exec bash "$(dirname "$0")/../lib/audit.sh" 7.1.3
