[ ! -d "/etc/sysctl.d/" ] && mkdir -p /etc/sysctl.d/ 
printf '%s\n' "" "net.ipv4.conf.all.accept_redirects = 0" \
>> /etc/sysctl.d/60-ipv4_sysctl.conf 
