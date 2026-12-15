#!/usr/bin/env bash
# Copies the collector and the files it reads into a checkout of the public mirror (Sagentix, 2026-10-17;
# collector/RELEASING.md). Usage, from the repository root:
#   bash collector/scripts/sync-public-repo.sh <path to a checkout of Sagentix-Advisors-Inc/sagentix-collector>
#   bash collector/scripts/sync-public-repo.sh --dry-run [<empty dir>]   # no gate, no checkout: writes and checks only
# It changes files only; review the diff, then commit and push in the mirror yourself.
#
# Since W4-03 (2026-11-26) it copies an allowlist (ALLOW below) instead of copying collector/ whole and deleting the
# private folders afterwards: a folder added to the private tree stays private until someone adds it here. The checks
# at the end stay as a second line of defence.
set -euo pipefail
src="$(cd "$(dirname "$0")/../.." && pwd)"
dry=""
if [ "${1:-}" = "--dry-run" ]; then
  dry=1; dst="${2:-$(mktemp -d "${TMPDIR:-/tmp}/collector-mirror-dry.XXXXXX")}"; mkdir -p "$dst"
else
  dst="${1:?path to the public mirror checkout}"
  [ -d "$dst/.git" ] || { echo "$dst is not a git checkout" >&2; exit 1; }
fi

if [ -n "$dry" ]; then
  echo "dry run: the security gate is not consulted and no mirror checkout is touched; writing to $dst"
else
  # The security gate first (collector-security.yml, Sagentix 2026-10-17): only a committed, pushed collector
  # that passed the gate on GitHub may reach the mirror.
  shipped=(collector apps/sos-app/src/data/checks apps/sos-app/src/data/fedramp_rules.json .github/workflows/collector-security.yml .github/workflows/collector-release.yml .github/workflows/collector-qa.yml)
  if [ -n "$(git -C "$src" status --porcelain -- "${shipped[@]}")" ]; then
    echo "refusing: uncommitted changes in the collector; commit and push them so the security gate can scan them" >&2; exit 1
  fi
  last="$(git -C "$src" log -1 --format=%H -- "${shipped[@]}")"
  # A push of several commits is scanned once, at its head; a pass there counts when that head descends from $last
  # and nothing shipped changed between them, because the scan read the same files.
  passed=""
  for sha in $(cd "$src" && gh run list --workflow collector-security.yml --status success --limit 30 --json headSha --jq '.[].headSha'); do
    if git -C "$src" merge-base --is-ancestor "$last" "$sha" 2>/dev/null && git -C "$src" diff --quiet "$last" "$sha" -- "${shipped[@]}"; then
      passed="$sha"; break
    fi
  done
  if [ -z "$passed" ]; then
    echo "refusing: collector-security has not passed on ${last:0:8}, the last commit that changed the collector (push it, wait for the run)" >&2; exit 1
  fi
  echo "security gate passed on ${passed:0:8}, which ships the collector as of ${last:0:8}"
fi

# The collector files the mirror carries, relative to collector/. Everything else under collector/ stays private:
# docs/ (coverage analyses naming the control each check evidences, 2026-10-26) and the opa-policies link to the
# OPA policies (2026-10-17), among anything added later.
ALLOW=(src test runner scripts deploy security/accepted-findings.json .gitignore package.json package-lock.json
  collector.config.schema.json LICENSE NOTICE THIRD_PARTY_NOTICES.md)
for f in "$src"/collector/tsconfig*.json; do ALLOW+=("$(basename "$f")"); done
# Generated: Markdown without the mapping columns and paragraphs (public-docs.mjs).
DOCS=(README.md runner/README.md RELEASING.md)

stage="$(mktemp -d "${TMPDIR:-/tmp}/collector-stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
for f in "${ALLOW[@]}"; do
  [ -e "$src/collector/$f" ] || { echo "refusing: $f is on the allowlist but missing from collector/" >&2; exit 1; }
  mkdir -p "$stage/collector/$(dirname "$f")"
  rsync -a --exclude node_modules --exclude __pycache__ --exclude build --exclude .DS_Store "$src/collector/$f" "$stage/collector/$(dirname "$f")/"
done
for doc in "${DOCS[@]}"; do
  mkdir -p "$stage/collector/$(dirname "$doc")"
  node "$src/collector/scripts/public-docs.mjs" "$src/collector/$doc" "$stage/collector/$doc"
done
# A link could point anywhere in the private tree; the allowlist holds files only.
if [ -n "$(find "$stage" -type l)" ]; then find "$stage" -type l >&2; echo "refusing: symbolic links above" >&2; exit 1; fi
# --delete inside collector/ only: a file that left the allowlist leaves the mirror too.
mkdir -p "$dst/collector"
rsync -a --delete --exclude .git "$stage/collector/" "$dst/collector/"

# The catalogues without Sagentix's control mappings (public-catalogue.mjs checks its own output too).
rm -rf "$dst/apps/sos-app/src/data/checks"
node "$src/collector/scripts/public-catalogue.mjs" "$src/apps/sos-app/src/data/checks" "$dst/apps/sos-app/src/data/checks"
mkdir -p "$dst/apps/sos-app/src/data" "$dst/.github/workflows"
cp "$src/apps/sos-app/src/data/fedramp_rules.json" "$dst/apps/sos-app/src/data/"
cp "$src/.github/workflows/collector-release.yml" "$src/.github/workflows/collector-security.yml" "$src/.github/workflows/collector-qa.yml" "$dst/.github/workflows/"
rsync -a "$src/collector/public-repo/" "$dst/"
cp "$src/collector/LICENSE" "$src/collector/NOTICE" "$dst/"

# Nothing private may leave (defence in depth behind the allowlist).
fail=""
refuse() { echo "refusing: $1" >&2; fail=1; }
# Only allowlisted paths under collector/.
while IFS= read -r f; do
  rel="${f#"$dst"/collector/}"; ok=""
  for a in "${ALLOW[@]}" "${DOCS[@]}"; do case "$rel" in "$a"|"$a"/*) ok=1; break;; esac; done
  [ -n "$ok" ] || refuse "collector/$rel is not on the allowlist"
done < <(find "$dst/collector" -type f -o -type l)
[ -z "$(find "$dst" -path "$dst/.git" -prune -o -type l -print)" ] || refuse "symbolic links in the mirror"
[ ! -e "$dst/iac" ] || refuse "an iac/ folder in the mirror"
[ ! -e "$dst/collector/docs" ] || refuse "collector/docs (coverage analyses) in the mirror"
[ ! -e "$dst/collector/opa-policies" ] || refuse "OPA policies in the mirror"
if grep -rlE '"(hub|ksis|coverage|hubBasis|ksiBasis)":' "$dst/apps/sos-app/src/data/checks"; then refuse "control mapping keys in the catalogues above"; fi
# The scrubbers name what they scrub; nothing else may name a basis field.
gate_files=(--exclude=sync-public-repo.sh --exclude=public-catalogue.mjs --exclude=public-docs.mjs --exclude=public-catalogue.test.ts)
if grep -rlE 'hubBasis|ksiBasis' "$dst" --exclude-dir=.git "${gate_files[@]}"; then refuse "mapping basis fields in the files above"; fi
if grep -rnE 'iac/polic' "$dst" --exclude-dir=.git "${gate_files[@]}"; then refuse "paths to the private OPA policies above"; fi
# No code, data or workflow file may assume the private tree's iac/ folder (Markdown is checked for policies above).
if grep -rnE '(^|[^A-Za-z0-9_.-])iac/' "$dst" --exclude-dir=.git --exclude='*.md' "${gate_files[@]}"; then refuse "iac/ paths in the files above"; fi
if grep -rnE "Sagentix-KB|Sagentix_KB|compliance-platform|ENGAGEMENTS/|MAS_CONTROLLER|^MII[A-Za-z0-9+/]{60,}" "$dst" --exclude-dir=.git --exclude-dir=node_modules "${gate_files[@]}"; then
  refuse "private references above"
fi
# Licensed content (ADR 0007 in apps/sos-app/docs/adr/): no CSA CCM or CAIQ name here, and no fingerprint of the licensed
# pack or its canary (ids, 8-word runs, titles, compared as SHA-256 hashes by a checker that stays in the private tree).
# Never refuse a bare "CCM": FedRAMP 20x names its Collaborative Continuous Monitoring family CCM.
if grep -rniE 'Cloud Controls Matrix|Consensus Assessments Initiative|CAIQ|cloudsecurityalliance|CCMv4' "$dst" --exclude-dir=.git "${gate_files[@]}"; then
  refuse "CSA CCM or CAIQ names above"
fi
node "$src/apps/sos-app/scripts/licensed_fingerprints.mjs" scan "$dst" || refuse "licensed fingerprints above"
[ -z "$fail" ] || exit 1
echo "mirror content checked: allowlist only, no mappings, no policies, no private references, no licensed content"
if [ -n "$dry" ]; then find "$dst" -path "$dst/.git" -prune -o -type f -print | wc -l | xargs echo "dry run: files written:"
else git -C "$dst" status --short | tail -n 20; fi
