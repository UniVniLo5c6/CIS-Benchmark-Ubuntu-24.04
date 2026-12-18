#!/usr/bin/env bash
# Build a self-contained snapshot of a committed revision, including Git identity.
set -euo pipefail
umask 077

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if (( $# < 1 || $# > 2 )); then
    echo 'Usage: bash deployment/package-release.sh OUTPUT_DIRECTORY [COMMIT_OR_REF]' >&2
    exit 2
fi
for tool in git tar sha256sum mktemp; do
    command -v "$tool" >/dev/null || { echo "Missing command: $tool" >&2; exit 2; }
done
revision=$(git -C "$project_root" rev-parse --verify --end-of-options "${2:-HEAD}^{commit}")
mkdir -p -- "$1"
output_dir="$(cd "$1" && pwd)"
archive="$output_dir/cis-assessment-$revision.tar.gz"
if [[ -e $archive || -e $archive.sha256 ]]; then
    echo 'Release already exists; choose another output directory.' >&2
    exit 2
fi

release_tmp=$(mktemp -d)
trap 'rm -rf -- "$release_tmp"' EXIT
git init --quiet "$release_tmp/source"
git -C "$release_tmp/source" -c core.hooksPath=/dev/null fetch --quiet --depth=1 "$project_root" "$revision"
git -C "$release_tmp/source" -c core.hooksPath=/dev/null checkout --quiet --detach FETCH_HEAD
tar -C "$release_tmp" -czf "$archive" source
(
    cd "$output_dir"
    sha256sum "${archive##*/}" > "${archive##*/}.sha256"
)
printf 'Committed source: %s\nArchive: %s\nChecksum: %s.sha256\n' "$revision" "$archive" "$archive"
printf 'Local configuration, reports and uncommitted changes are excluded.\n'
