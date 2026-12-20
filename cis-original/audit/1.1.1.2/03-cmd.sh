#!/usr/bin/env bash
modprobe --showconfig | grep -P -- '\b(install|blacklist)\h+freevxfs\b'
