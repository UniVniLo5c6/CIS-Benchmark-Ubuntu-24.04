#!/usr/bin/env bash
# Run on a local machine with AWS credentials. Only touches Controller-v3 SSH ingress.
set -euo pipefail

region=${AWS_REGION:-us-east-1}
expected_ip=${CIS_OVPN_IP:-103.232.121.60}
allow_new_ip=false
check_only=false
for arg in "$@"; do
    case "$arg" in
        --check) check_only=true ;;
        --allow-new-ip) allow_new_ip=true ;;
        *) echo "Usage: cis-refresh [--check] [--allow-new-ip]" >&2; exit 2 ;;
    esac
done

for tool in aws curl python3; do
    command -v "$tool" >/dev/null || { echo "Missing command: $tool" >&2; exit 2; }
done
aws sts get-caller-identity --query Account --output text >/dev/null
ip=$(curl -4fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')
python3 - "$ip" <<'PY'
import ipaddress, sys
address = ipaddress.ip_address(sys.argv[1])
if address.version != 4 or not address.is_global:
    raise SystemExit('Expected a public IPv4 address')
PY

instance=$(aws ec2 describe-instances --region "$region" \
    --filters 'Name=tag:Name,Values=cis-controller-v3' \
              'Name=instance-state-name,Values=pending,running,stopping,stopped' \
    --query 'Reservations[].Instances[].InstanceId' --output text)
if [[ ! $instance =~ ^i-[a-f0-9]+$ ]]; then
    echo "Expected exactly one cis-controller-v3 instance; got: $instance" >&2
    exit 2
fi
sg=$(aws ec2 describe-instances --region "$region" --instance-ids "$instance" \
    --query 'Reservations[0].Instances[0].SecurityGroups[?GroupName==`cis-controller-v3-sg`].GroupId' --output text)
[[ $sg =~ ^sg-[a-f0-9]+$ ]] || { echo "Expected exactly one cis-controller-v3-sg on controller" >&2; exit 2; }
controller_ip=$(aws ec2 describe-instances --region "$region" --instance-ids "$instance" \
    --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
printf 'Controller-v3 public IP: %s\n' "$controller_ip"
if [[ $controller_ip == None ]]; then
    echo 'Controller has no public IP; start it before connecting.' >&2
fi

cidrs=$(aws ec2 describe-security-groups --region "$region" --group-ids "$sg" \
    --query 'SecurityGroups[0].IpPermissions[?FromPort==`22` && ToPort==`22` && IpProtocol==`tcp`].IpRanges[].CidrIp' \
    --output text)
printf 'Current IP: %s | Controller: %s | SG: %s\n' "$ip" "$instance" "$sg"
printf 'SSH IPv4 rules: %s\n' "${cidrs:-none}"
if [[ " $cidrs " == *" $ip/32 "* ]]; then
    echo 'READY: current IP already allowed for SSH'
    exit 0
fi
if [[ $check_only == true ]]; then
    echo 'MISSING: current IP is not allowed for SSH'
    exit 1
fi
if [[ $ip != "$expected_ip" && $allow_new_ip != true ]]; then
    echo "IP differs from expected OVPN address $expected_ip; connect OVPN or use --allow-new-ip" >&2
    exit 2
fi
aws ec2 authorize-security-group-ingress --region "$region" --group-id "$sg" \
    --protocol tcp --port 22 --cidr "$ip/32" >/dev/null
echo "ADDED: SSH 22 from $ip/32 to $sg"
echo 'Existing SSH rules were retained; review obsolete rules separately.'
