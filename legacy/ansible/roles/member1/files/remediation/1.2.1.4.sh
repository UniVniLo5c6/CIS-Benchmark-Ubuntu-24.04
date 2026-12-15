#!/usr/bin/env bash

set -e

chown root:root /etc/apt/trusted.gpg.d

chmod u=rwx,g=rx,o=rx /etc/apt/trusted.gpg.d
