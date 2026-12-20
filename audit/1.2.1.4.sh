#!/usr/bin/env bash
# Ensure access to /etc/apt/trusted.gpg.d directory is configured
exec bash "$(dirname "$0")/../lib/audit.sh" 1.2.1.4
