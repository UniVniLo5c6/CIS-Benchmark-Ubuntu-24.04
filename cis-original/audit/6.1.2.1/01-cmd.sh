#!/usr/bin/env bash
dpkg-query -s rsyslog &>/dev/null && echo "rsyslog is installed"
