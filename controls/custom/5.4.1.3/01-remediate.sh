if grep -Psiq '^\h*PASS_WARN_AGE\b' /etc/login.defs; then
  sed -ri 's/^\s*PASS_WARN_AGE\s+.*/PASS_WARN_AGE   7/' /etc/login.defs
else
  printf '\nPASS_WARN_AGE   7\n' >> /etc/login.defs
fi
