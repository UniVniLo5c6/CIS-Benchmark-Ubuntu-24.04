#!/usr/bin/env bash
modprobe --showconfig | grep -P -- '\b(install|blacklist)\h+cramfs\b'
