if systemctl list-unit-files systemd-coredump.socket 2>/dev/null | grep -q systemd-coredump.socket; then
    systemctl reload-or-restart systemd-coredump.socket
fi
