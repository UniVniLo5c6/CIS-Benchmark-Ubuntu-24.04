#!/usr/bin/env bash
modprobe --showconfig | grep -Pi -- '^\h*(blacklist|install)\h+'
