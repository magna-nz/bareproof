#!/usr/bin/env bash
# check-release.sh <tag>
# Fails unless the tag is on main and matches <Version> in Directory.Build.props. Prints the version.
set -euo pipefail
cd "$(dirname "$0")/../.."
tag=$1
version=$(sed -n 's/.*<Version>\(.*\)<\/Version>.*/\1/p' Directory.Build.props)
if [ "$tag" != "v$version" ]; then
  echo "::error::Tag $tag does not match version $version in Directory.Build.props. Change the version in a pull request first." >&2
  exit 1
fi
if ! git merge-base --is-ancestor "$(git rev-parse HEAD)" origin/main; then
  echo "::error::Tag $tag is not on main." >&2
  exit 1
fi
echo "$version"
