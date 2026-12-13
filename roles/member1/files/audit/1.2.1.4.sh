#!/usr/bin/env bash

stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' \
    /etc/apt/trusted.gpg.d
