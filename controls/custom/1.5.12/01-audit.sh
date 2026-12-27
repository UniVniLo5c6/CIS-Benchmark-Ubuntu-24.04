#!/usr/bin/env bash 
 
{ 
   l_analyze_cmd="$(readlink -e /bin/systemd-analyze || \
   readlink -e /usr/bin/systemd-analyze)" 
   l_conf_file="systemd/coredump.conf" l_block="Coredump" 
   l_option="Storage" l_option_value="" a_output=() 
   while IFS= read -r l_file; do 
      l_file="${l_file//# /}" 
      l_opt="$(awk '/\['"$l_block"'\]/{a=1;next}/\[/{a=0}a' "$l_file" \
      2>/dev/null | grep -Poi '^\h*'"$l_option"'\h*=\h*\H+\b' | tail -n 1)" 
         l_option_value="$(cut -d= -f2 <<< "$l_opt" | xargs)" 
      [ -n "$l_option_value" ] && \
      a_output+=(" - \"$l_option\" is set to: \"$l_option_value\"" \
      "    in: \"$l_file\"") 
   done < <("$l_analyze_cmd" cat-config "$l_conf_file" | tac | \
   grep -Pio '^\h*#\h*\/[^#\n\r\h]+\.conf\b') 
   if [ "${#a_output[@]}" -le "0" ]; then 
      l_file="$(readlink -e /etc/"$l_conf_file" || \
   readlink -e /usr/lib/"$l_conf_file")" 
      l_opt="$(awk '/\['"$l_block"'\]/{a=1;next}/\[/{a=0}a' "$l_file" \
      2>/dev/null | grep -Poim 1 '^(\h*#)?\h*'"$l_option"'\h*=\h*\H+\b')" 
      l_option_value="$(cut -d= -f2 <<< "${l_opt//# /}" | xargs)" 
      [ -n "$l_option_value" ] && \
      a_output+=(" - The default value: \"${l_opt//#/}\"" \
      "    is being used in the configuration") 
   fi 
   [ "${#a_output[@]}" -gt "0" ] && printf '%s\n' "" "${a_output[@]}" "" 
} 
