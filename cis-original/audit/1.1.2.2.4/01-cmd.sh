#!/usr/bin/env bash
findmnt -kn /dev/shm | grep -v 'noexec'
