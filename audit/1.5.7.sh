#!/usr/bin/env bash
# Ensure Automatic Error Reporting is configured
exec bash "$(dirname "$0")/../lib/audit.sh" 1.5.7
