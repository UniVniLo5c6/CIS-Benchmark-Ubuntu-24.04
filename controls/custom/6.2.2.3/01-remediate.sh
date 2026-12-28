mkdir -p '/etc/audit'
if grep -Psiq '^\h*disk_full_action\h*=' '/etc/audit/auditd.conf' 2>/dev/null; then
  sed -ri 's/^\s*disk_full_action\s*=.*/disk_full_action = halt/' '/etc/audit/auditd.conf'
else
  printf '\n%s\n' 'disk_full_action = halt' >> '/etc/audit/auditd.conf'
fi
if grep -Psiq '^\h*disk_error_action\h*=' '/etc/audit/auditd.conf' 2>/dev/null; then
  sed -ri 's/^\s*disk_error_action\s*=.*/disk_error_action = halt/' '/etc/audit/auditd.conf'
else
  printf '\n%s\n' 'disk_error_action = halt' >> '/etc/audit/auditd.conf'
fi
