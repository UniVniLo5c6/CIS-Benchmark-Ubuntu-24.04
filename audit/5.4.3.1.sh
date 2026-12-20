#!/usr/bin/env bash
# Ensure nologin is not listed in /etc/shells
exec bash "$(dirname "$0")/../lib/audit.sh" 5.4.3.1
