#!/usr/bin/env bash
# Journald rotation reviewed
exec bash "$(dirname "$0")/../lib/audit.sh" 6.1.1.1.5
