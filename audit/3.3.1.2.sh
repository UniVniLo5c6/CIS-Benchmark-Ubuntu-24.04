#!/usr/bin/env bash
# Ensure net.ipv4.conf.all.forwarding is configured
exec bash "$(dirname "$0")/../lib/audit.sh" 3.3.1.2
