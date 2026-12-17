#!/usr/bin/env bash
# Install the full CodeQL pack dependency closure for the language packs named
# on the command line. `codeql pack download` only fetches the named packs and
# NOT their transitive dependencies, so the audit engine's capability check
# (which resolves the complete closure) fails on a fresh install. This script
# iterates the dependency graph until every pinned dependency is present.
set -eu
CQL="${1:-/opt/codeql/codeql}"
ROOT="${2:-/opt/codeql/packages}"
shift 2 || true

if [ $# -eq 0 ]; then
  echo "usage: $0 /opt/codeql/codeql /opt/codeql/packages codeql/java-all@9.2.0 ..." >&2
  exit 2
fi
mkdir -p "$ROOT"

have() { [ -d "$ROOT/$1" ] && [ -n "$(ls -A "$ROOT/$1" 2>/dev/null)" ]; }

for round in $(seq 1 40); do
  missing=""
  while IFS= read -r f; do
    awk '
      /^dependencies:/ {indeps=1; next}
      indeps && /^[^ ]/ {indeps=0}
      indeps && /^  [^ ].*:/ {
        line=$0
        sub(/^  /,"",line)
        name=line; sub(/:.*$/,"",name)
        ver=line; sub(/^[^:]*:[ ]*/,"",ver); gsub(/"/,"",ver); gsub(/[ ]+$/,"",ver)
        if (ver ~ /^[0-9]/) print name "@" ver
      }
    ' "$f"
  done < <(find "$ROOT" -name qlpack.yml -not -path "*/.codeql/*") > /tmp/codeql-packs-deps.txt
  while IFS= read -r spec; do
    name="${spec%@*}"; ver="${spec#*@}"
    if ! have "$name/$ver"; then
      missing="$missing $spec"
    fi
  done < <(sort -u /tmp/codeql-packs-deps.txt)
  if [ -z "$missing" ]; then
    echo "codeql pack closure complete after $round round(s)"
    break
  fi
  echo "codeql pack round $round: downloading$missing"
  # shellcheck disable=SC2086
  "$CQL" pack download --dir "$ROOT" --search-path="$ROOT" $(echo $missing | tr ' ' '\n' | sort -u) >/dev/null
done
find "$ROOT/codeql" -mindepth 2 -maxdepth 2 -type d | sort
