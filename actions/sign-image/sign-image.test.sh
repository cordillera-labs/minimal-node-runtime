#!/usr/bin/env bash
# Network-free tests for sign-image.sh, with docker stubbed. The stub keeps a
# state file of what "exists" in the registry: verify succeeds for a kind in
# that file, and sign/attest add the kind unless MOCK_BROKEN is set.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/bin"
cat > "$dir/bin/docker" <<'MOCK'
#!/usr/bin/env bash
echo "docker $*" >> "$MOCK_LOG"
args=" $* "
kind=signature
[[ "$args" == *" --type vuln "* ]] && kind=vuln
[[ "$args" == *" --type cyclonedx "* ]] && kind=sbom
case "$args" in
    *" verify "*|*" verify-attestation "*) grep -qx "$kind" "$MOCK_STATE" ;;
    *" sign "*|*" attest "*) [[ -n "${MOCK_BROKEN:-}" ]] || echo "$kind" >> "$MOCK_STATE" ;;
    *) exit 3 ;;
esac
MOCK
chmod +x "$dir/bin/docker"
digest="sha256:$(printf 'a%.0s' {1..64})"
echo '{"scanner":{}}' > "$dir/vuln.json"
echo '{"bomFormat":"CycloneDX"}' > "$dir/sbom.json"
mkdir -p "$dir/home/.docker" "$dir/job-docker"
export PATH="$dir/bin:$PATH" MOCK_LOG="$dir/log" MOCK_STATE="$dir/state" RUNNER_TEMP="$dir" HOME="$dir/home"
unset DOCKER_CONFIG
export GITHUB_REPOSITORY=o/r GITHUB_SERVER_URL=https://github.com GITHUB_REF=refs/heads/main
export COSIGN_IMAGE="cosign@$digest" SIGNER_WORKFLOW=.github/workflows/publish.yml SIGNER_REF=refs/heads/main
export IMAGE="ghcr.io/o/r@$digest" VULN_PREDICATE='' SBOM='' MOCK_BROKEN=''

# run LABEL EXPECTED_STATUS PRESENT... — PRESENT seeds what already exists.
run() {
    local label=$1 expected=$2 status=0
    shift 2
    : > "$MOCK_LOG"
    printf '%s\n' "$@" > "$MOCK_STATE"
    bash "$here/sign-image.sh" > "$dir/out" 2>&1 || status=$?
    if [[ "$expected" == ok && $status -ne 0 ]] || [[ "$expected" == fail && $status -eq 0 ]]; then
        echo "FAIL $label: exit $status" >&2; cat "$dir/out" "$MOCK_LOG" >&2; exit 1
    fi
}
count() { grep -c -- "$1" "$MOCK_LOG" || true; }
expect_count() { # expect_count LABEL PATTERN N
    local n; n=$(count "$2")
    [[ "$n" == "$3" ]] || { echo "FAIL $1: '$2' seen $n times, want $3:" >&2; cat "$MOCK_LOG" >&2; exit 1; }
}

run "signs when nothing exists" ok
expect_count "signs when nothing exists" ' sign --yes ' 1
expect_count "signs when nothing exists" ' attest ' 0
grep -qF -- "--certificate-identity-regexp ^https://github\.com/o/r/\.github/workflows/publish\.yml@refs/heads/main\$" "$MOCK_LOG" \
    || { echo "FAIL identity regex:" >&2; cat "$MOCK_LOG" >&2; exit 1; }
grep -qF -- "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "$MOCK_LOG" \
    || { echo "FAIL issuer" >&2; exit 1; }

grep -qF -- "-v $dir/home/.docker:/docker-config:ro" "$MOCK_LOG" \
    || { echo "FAIL default docker config mount:" >&2; cat "$MOCK_LOG" >&2; exit 1; }

DOCKER_CONFIG="$dir/job-docker" run "a job-scoped docker config" ok
grep -qF -- "-v $dir/job-docker:/docker-config:ro" "$MOCK_LOG" \
    || { echo "FAIL DOCKER_CONFIG mount:" >&2; cat "$MOCK_LOG" >&2; exit 1; }
! grep -qF -- "$dir/home/.docker" "$MOCK_LOG" || { echo "FAIL home config mounted beside DOCKER_CONFIG" >&2; exit 1; }

VULN_PREDICATE="$dir/vuln.json" SBOM="$dir/sbom.json" run "keeps what exists" ok signature vuln sbom
expect_count "keeps what exists" ' sign --yes ' 0
expect_count "keeps what exists" ' attest ' 0
expect_count "keeps what exists" ' verify' 6

VULN_PREDICATE="$dir/vuln.json" SBOM="$dir/sbom.json" run "creates only what is missing" ok signature sbom
expect_count "creates only what is missing" ' sign --yes ' 0
expect_count "creates only what is missing" ' attest --yes --type vuln --predicate /work/vuln.json ' 1
expect_count "creates only what is missing" ' --type cyclonedx --predicate ' 0

MOCK_BROKEN=1 run "fails when the result does not verify" fail
expect_count "fails when the result does not verify" ' sign --yes ' 1

# Faults caught before docker runs at all.
rejected() { # rejected LABEL — the run must fail and never reach docker
    run "$1" fail
    [[ ! -s "$MOCK_LOG" ]] || { echo "FAIL $1 reached docker:" >&2; cat "$MOCK_LOG" >&2; exit 1; }
}
IMAGE="ghcr.io/o/r:latest" rejected "tag instead of digest"
IMAGE="ghcr.io/o/r:latest@$digest" rejected "tag plus digest"
GITHUB_REF=refs/heads/feature rejected "another ref may not sign"
SIGNER_WORKFLOW=publish.yml rejected "workflow outside .github/workflows"
SIGNER_REF=main rejected "bare ref name"
COSIGN_IMAGE=cosign:latest rejected "unpinned cosign"
VULN_PREDICATE="$dir/missing.json" rejected "missing predicate"
SBOM="$dir/missing.json" rejected "missing sbom"
DOCKER_CONFIG="$dir/nowhere" rejected "no docker config"
echo "[sign-image] checks passed"
