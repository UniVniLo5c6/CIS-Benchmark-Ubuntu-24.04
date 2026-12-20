# shellcheck shell=bash
# Only sourced by explicit privileged remediation/confirmation, never during audit.
cis_probe_services() {
    local code handshake tls_target
    cis_require getent curl openssl timeout || return 2
    getent ahostsv4 "${CIS_DNS_PROBE:-example.com}" >/dev/null || { cis_error 'DNS probe failed'; return 2; }
    code=$(curl --noproxy '*' -sSL --max-redirs 3 --max-time 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/) || return 2
    [[ $code == 200 ]] || { cis_error "Nginx HTTP status=$code"; return 2; }
    if command -v docker >/dev/null && docker inspect cis-wordpress-v3 >/dev/null 2>&1; then
        timeout 10 docker exec cis-wordpress-v3 php -r '
            $s = @fsockopen("cis-mariadb-v3", 3306, $err, $msg, 4);
            exit($s ? 0 : 1);' || { cis_error 'WordPress cannot reach MariaDB'; return 2; }
    fi
    local f
    for f in ca.crt victim.crt victim.key; do [[ -r /etc/rsyslog-tls/$f ]] || { cis_error "missing TLS file: $f"; return 2; }; done
    tls_target=${CIS_TLS_TARGET:-${CIS_CONTROLLER_IP:-}}
    [[ -n $tls_target && -n ${CIS_TLS_PEER:-} ]] || { cis_error 'configure TLS target and peer'; return 2; }
    handshake=$(timeout 15 openssl s_client -connect "$tls_target:${CIS_TLS_PORT:-6514}" \
        -CAfile /etc/rsyslog-tls/ca.crt -cert /etc/rsyslog-tls/victim.crt -key /etc/rsyslog-tls/victim.key \
        -verify_hostname "$CIS_TLS_PEER" -verify_return_error -brief </dev/null 2>&1) || { cis_error "mTLS probe failed: $handshake"; return 2; }
    grep -q 'Verification: OK' <<< "$handshake" || return 2
}

cis_network_preflight() {
    local connection src client_port local_ip local_port addresses
    cis_require ip systemctl systemd-run sshd ss python3 || return 2
    [[ $EUID == 0 && -z ${CIS_TEST_ROOT:-} ]] || return 2
    python3 -c 'import ipaddress,sys
a,b=map(ipaddress.IPv4Address,sys.argv[1:]);assert a!=b' "${CIS_CONTROLLER_IP:-}" "${CIS_VICTIM_IP:-}" || return 2
    connection=${CIS_ORIGINAL_SSH_CONNECTION:-}
    read -r src client_port local_ip local_port <<< "$connection"
    [[ $src == "$CIS_CONTROLLER_IP" && $local_ip == "$CIS_VICTIM_IP" ]] || { cis_error 'must originate from the configured Controller SSH session'; return 2; }
    addresses=$(ip -o -4 address show) || return 2
    awk '{print $4}' <<< "$addresses" | cut -d/ -f1 | grep -Fxq "$CIS_VICTIM_IP" || return 2
    sshd -t || return 2
    cis_probe_services
}
