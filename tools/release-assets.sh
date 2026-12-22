#!/usr/bin/env bash
# Builds the release files of the checked-out commit into a directory.
#
#   tools/release-assets.sh v1.0.0 bin/release/assets
#
# generatedAt is the time of the commit and the binaries hold no paths and no
# build ID of the machine, so anyone can build the same bytes from the tag with
# the same Go release. A finding that is not approved stops the build, except
# for v0.0.0-ci, the trial build of the CI.
set -euo pipefail

tag=${1:?tag}
assets=${2:?directory}
version=${tag#v}
if [[ -n $(git status --porcelain) ]]; then
	echo "release-assets: the working tree differs from the commit" >&2
	exit 1
fi
mkdir -p "$assets"
if [[ -n $(ls -A "$assets") ]]; then
	echo "release-assets: $assets is not empty" >&2
	exit 1
fi
assets=$(cd "$assets" && pwd)
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
# The settings of the machine must not reach the binaries.
export GOFLAGS='' GOAMD64=v1 GOARM64=v8.0 CGO_ENABLED=0

build() { # output
	go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X main.version=$version" -o "$1" ./cmd/vulnatrix
}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build "$work/vulnatrix"

release=(--release)
if [[ $tag == v0.0.0-ci ]]; then release=(); fi
"$work/vulnatrix" build --out "$assets/vulnatrix.json" --dataset-version "$version" "${release[@]}"
# DefectDojo and Ghostwriter need a severity, so they have no release file.
for format in sarif sysreptor pwndoc; do
	(cd "$work" && ./vulnatrix export --format "$format" --in "$assets/vulnatrix.json")
done
mv "$work"/dist/* "$assets/"

for os in linux darwin windows; do
	for arch in amd64 arm64; do
		name=vulnatrix-$os-$arch
		if [[ $os == windows ]]; then name+=.exe; fi
		GOOS=$os GOARCH=$arch build "$assets/$name"
	done
done

# The licenses of Go and of the modules in the binaries ask for their text.
golicense=$(go env GOROOT)/LICENSE
if [[ ! -f $golicense ]]; then golicense=/usr/share/licenses/go/LICENSE; fi # Arch Linux
{
	echo "The vulnatrix binaries contain the following third-party software."
	printf '\n==== Go standard library and runtime, %s ====\n\n' "$(go env GOVERSION | cut -d- -f1)"
	cat "$golicense"
	for os in linux darwin windows; do
		GOOS=$os go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/vulnatrix
	done | sort -u | while read -r path mod dir; do
		printf '\n==== %s %s ====\n\n' "$path" "$mod"
		cat "$dir"/LICENSE*
		if [[ -f $dir/NOTICE ]]; then printf '\n'; cat "$dir/NOTICE"; fi
	done
} >"$assets/THIRD-PARTY-LICENSES"
cp CHANGELOG.md LICENSE CONTENT-LICENSE "$assets/"
