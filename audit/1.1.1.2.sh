#!/usr/bin/env bash
# Ensure freevxfs kernel module is not available
exec bash "$(dirname "$0")/../lib/audit.sh" 1.1.1.2
