#!/usr/bin/env bash
# Ensure default user shell timeout is configured
exec bash "$(dirname "$0")/../lib/audit.sh" 5.4.3.2
