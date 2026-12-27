#!/usr/bin/env bash 
 
{ 
   l_block="Coredump" l_option="Storage" l_value="none" 
   while IFS= read -r -d $'\0' l_file; do 
      awk '/\['"$l_block"'\]/{a=1;next}/\[/{a=0}a' "$l_file" 2>/dev/null | \
      grep -Poi '\h*'"$l_option"'\h*=\h*\H+\b' | \
      grep -Pivq '^\h*'"$l_option"'\h*=\h*'"$l_value"'\b' && \
      sed -ri '/^\s*[Ss]torage\s*=/s/^/# /' "$l_file" 
   done < <(find /etc/systemd/coredump.conf.d/ -type f -name '*.conf' -print0) 
} 
exit 0
