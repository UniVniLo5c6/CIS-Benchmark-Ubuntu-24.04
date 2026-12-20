#!/usr/bin/env bash
# Ensure fs.protected_symlinks is configured
exec bash "$(dirname "$0")/../lib/audit.sh" 1.5.2
