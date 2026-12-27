#!/usr/bin/env bash 
 
{ 
   [ ! -d /etc/systemd/coredump.conf.d/ ] && mkdir -p \
   /etc/systemd/coredump.conf.d/ 
   l_file="/etc/systemd/coredump.conf.d/60-coredump.conf" 
   if grep -Psq -- '^\h*\[Coredump\]' "$l_file"; then 
      sed -ri '/^\s*\[Coredump\]/a Storage=none' "$l_file" 
   else 
      printf '%s\n' "" "[Coredump]" "Storage=none" >> "$l_file" 
   fi 
} 
