#!/usr/bin/env bash
# Validates the findings against vulnatrix.json of the last release: a
# published finding may be retired, but not disappear. Pre-releases do not
# count. Needs the GitHub CLI; before the first release only validates.
set -euo pipefail

# An error of gh stops here; only an empty list means that there is no release.
tag=$(gh release list --exclude-drafts --exclude-pre-releases --limit 100 \
	--json tagName,isLatest --jq '.[] | select(.isLatest) | .tagName')
if [[ -z $tag ]]; then
	echo "validate-previous: no release yet, nothing to compare with"
	exec go run ./cmd/vulnatrix validate
fi
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
gh release download "$tag" --pattern vulnatrix.json --dir "$dir"
echo "validate-previous: comparing with $tag"
go run ./cmd/vulnatrix validate --previous "$dir/vulnatrix.json"
