#!/usr/bin/env bash
# The version is written in six places. The updater compares the manifest, which
# comes from README.md, with the plugin header: if they differ, sites are offered
# the same update over and over, or none at all.
#
#   .github/check-versions.sh [expected-version]
set -euo pipefail
cd "$(dirname "$0")/.."
main=jpkcom-hide-login.php
version=${1:-$(sed -n 's/^Version: *//p' "$main" | head -1)}
bad=0
expect() {
  if [ "$2" != "$version" ]; then
    echo "::error::$1 says '$2', expected '$version'"
    bad=1
  fi
}
expect "$main, Version"      "$(sed -n 's/^Version: *//p' "$main" | head -1)"
expect "$main, Stable tag"   "$(sed -n 's/^Stable tag: *//p' "$main" | head -1)"
expect "$main, constant"     "$(sed -n "s/.*'JPKCOM_HIDE_LOGIN_VERSION', '\([^']*\)'.*/\1/p" "$main" | head -1)"
expect "README.md, Version"    "$(sed -n 's/^\*\*Version:\*\* *\([^ ]*\).*/\1/p' README.md | head -1)"
expect "README.md, Stable tag" "$(sed -n 's/^\*\*Stable tag:\*\* *\([^ ]*\).*/\1/p' README.md | head -1)"
expect "README.md, changelog"  "$(sed -n '/^## Changelog/,$ s/^### \([0-9][0-9.]*\).*/\1/p' README.md | head -1)"
[ "$bad" = 0 ] && echo "OK - version $version everywhere."
exit "$bad"
