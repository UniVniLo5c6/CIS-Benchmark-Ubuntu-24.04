#!/usr/bin/env bash
grep -Ps '^\h*([^#\n\r]+)?\/nologin\b' /etc/shells
