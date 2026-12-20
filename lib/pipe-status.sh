# Preserve the final pipeline status on a private descriptor, outside the evidence streams.
unset BASH_ENV
trap 'printf "%s\n" "${PIPESTATUS[@]}" >&"$CIS_PIPE_FD"' EXIT
