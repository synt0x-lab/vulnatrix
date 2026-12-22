#!/usr/bin/env bash
# Gets the target tools for run.sh: published images where they exist, else an
# image built from the pinned source.
set -euo pipefail
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
clone() { # repository commit directory
  git init -q "$dir/$3"
  git -C "$dir/$3" fetch -q --depth 1 "https://github.com/$1" "$2"
  git -C "$dir/$3" -c advice.detachedHead=false checkout -q FETCH_HEAD
}
clone GhostManager/Ghostwriter 1828e87c4e8e56a7db6f33f2484eb6fd2b5aa5f9 ghostwriter # v7.3.9
clone pwndoc/pwndoc 87074d626915b8123189771302f94152c917453c pwndoc                 # v1.7.0
clone pwndoc-ng/pwndoc-ng 3e52fa674edee02fc679afebea62164d081b57be pwndoc-ng        # master, 2026-12-02
cat >"$dir/ghostwriter.Dockerfile" <<'D'
FROM python:3.11-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends git libpq-dev gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY requirements /requirements
RUN pip install --no-cache-dir -r /requirements/base.txt
COPY . /app
WORKDIR /app
D
pids=()
for image in syslifters/sysreptor:2026.123 defectdojo/defectdojo-django:3.6.200 postgres:17-alpine mongo:4.2.15; do
  docker pull -q "$image" & pids+=($!)
done
docker build -q -t vulnatrix-contract-ghostwriter:7.3.9 -f "$dir/ghostwriter.Dockerfile" "$dir/ghostwriter" & pids+=($!)
docker build -q -t vulnatrix-contract-pwndoc:1.7.0 "$dir/pwndoc/backend" & pids+=($!)
docker build -q -t vulnatrix-contract-pwndoc-ng:3e52fa6 "$dir/pwndoc-ng/backend" & pids+=($!)
for p in "${pids[@]}"; do wait "$p"; done
