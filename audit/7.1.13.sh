#!/usr/bin/env bash
# SUID and SGID files reviewed
exec bash "$(dirname "$0")/../lib/audit.sh" 7.1.13
