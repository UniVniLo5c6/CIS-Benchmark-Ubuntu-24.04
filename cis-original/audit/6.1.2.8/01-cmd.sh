#!/usr/bin/env bash
dpkg-query -s rsyslog-gnutls &>/dev/null && echo "rsyslog-gnutls is installed"
