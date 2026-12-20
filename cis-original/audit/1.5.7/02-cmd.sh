#!/usr/bin/env bash
systemctl is-active apport.service | grep '^active'
