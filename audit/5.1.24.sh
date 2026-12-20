#!/usr/bin/env bash
# Ensure sshd ListenAddress is configured
exec bash "$(dirname "$0")/../lib/audit.sh" 5.1.24
