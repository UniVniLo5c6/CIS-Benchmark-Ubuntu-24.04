#!/usr/bin/env bash
# Journald access reviewed
exec bash "$(dirname "$0")/../lib/audit.sh" 6.1.1.1.4
