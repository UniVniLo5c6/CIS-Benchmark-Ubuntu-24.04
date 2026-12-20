#!/usr/bin/env bash
# Ensure noexec option set on /dev/shm partition
exec bash "$(dirname "$0")/../lib/audit.sh" 1.1.2.2.4
