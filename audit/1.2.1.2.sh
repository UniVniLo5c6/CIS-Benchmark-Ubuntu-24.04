#!/usr/bin/env bash
# Ensure weak dependencies are configured
exec bash "$(dirname "$0")/../lib/audit.sh" 1.2.1.2
