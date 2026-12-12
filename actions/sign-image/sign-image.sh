#!/usr/bin/env bash
# Signs a pushed image digest keylessly with cosign, and attaches an optional
# vulnerability report and an optional CycloneDX SBOM as cosign attestations.
# Each item that already verifies is kept; only missing ones are created, so a
# re-run of a partial publish completes it. Every requested item is verified
# as a consumer would before the script exits 0.
#
# Keyless means Sigstore Fulcio and the public Rekor log: the certificate names
# the repository, the signing workflow file, the ref and the commit.
#
# Environment:
#   IMAGE            <registry>/<repository>@sha256:<64 hex>
#   SIGNER_WORKFLOW  .github/workflows/<file>.yml that runs the signing job
#                    (for a reusable workflow, the called file, not the caller)
#   SIGNER_REF       the only ref allowed to sign, for example refs/heads/main
#   VULN_PREDICATE   optional path to a cosign `vuln` predicate (JSON)
#   SBOM             optional path to a CycloneDX SBOM (JSON)
#   COSIGN_IMAGE     cosign image pinned by digest
#   GITHUB_REPOSITORY, GITHUB_SERVER_URL, GITHUB_REF  (set by Actions)
# Needs a docker login to the registry, in $DOCKER_CONFIG when set and in
# $HOME/.docker otherwise, and, to create
# anything, the job's `id-token: write`.
set -euo pipefail

fail() { echo "::error::sign-image: $*" >&2; exit 1; }

[[ "${IMAGE:-}" =~ ^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$ ]] \
    || fail "image must be <registry>/<repository>@sha256:<digest>, got '${IMAGE:-}'"
[[ "${SIGNER_WORKFLOW:-}" =~ ^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$ ]] \
    || fail "signer-workflow must be .github/workflows/<file>.yml, got '${SIGNER_WORKFLOW:-}'"
[[ "${SIGNER_REF:-}" =~ ^refs/(heads|tags)/[A-Za-z0-9._/-]+$ ]] \
    || fail "signer-ref must be refs/heads/<name> or refs/tags/<name>, got '${SIGNER_REF:-}'"
[[ "${COSIGN_IMAGE:-}" =~ @sha256:[0-9a-f]{64}$ ]] || fail "the cosign image must be pinned by digest"
[[ "${GITHUB_REPOSITORY:-}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || fail "GITHUB_REPOSITORY is not set"
# A signature from any other ref would land in the public log and still fail
# every consumer's identity check, so do not create one.
[[ "${GITHUB_REF:-}" == "$SIGNER_REF" ]] \
    || fail "this run is on '${GITHUB_REF:-}', and only $SIGNER_REF may sign"

kinds=(signature)
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/sign-image.XXXXXX")"
trap 'rm -rf "$work"' EXIT
if [[ -n "${VULN_PREDICATE:-}" ]]; then
    [[ -f "$VULN_PREDICATE" ]] || fail "vuln-predicate '$VULN_PREDICATE' is not a file"
    cp "$VULN_PREDICATE" "$work/vuln.json"
    kinds+=(vuln)
fi
if [[ -n "${SBOM:-}" ]]; then
    [[ -f "$SBOM" ]] || fail "sbom '$SBOM' is not a file"
    cp "$SBOM" "$work/sbom.json"
    kinds+=(sbom)
fi
chmod -R a+rX "$work"

# Backslash-escape the regex metacharacters that a URL can hold.
regex_escape() {
    local text=$1 escaped='' char i
    for ((i = 0; i < ${#text}; i++)); do
        char=${text:i:1}
        case "$char" in [.\*^\$\(\)+?\{\}\|\[\]\\]) escaped+="\\$char" ;; *) escaped+=$char ;; esac
    done
    printf '%s' "$escaped"
}
server="${GITHUB_SERVER_URL:-https://github.com}"
identity="^$(regex_escape "$server/$GITHUB_REPOSITORY/$SIGNER_WORKFLOW@$SIGNER_REF")$"
issuer=https://token.actions.githubusercontent.com

# The caller's registry login: a job that keeps its token off the runner's home
# directory sets DOCKER_CONFIG to a job-scoped directory.
docker_config="${DOCKER_CONFIG:-$HOME/.docker}"
[[ -d "$docker_config" ]] || fail "no docker config at $docker_config: log in to the registry first"

cosign() {
    docker run --rm --user "$(id -u):$(id -g)" \
        -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN -e GITHUB_ACTIONS \
        -e HOME=/tmp -e DOCKER_CONFIG=/docker-config -v "$docker_config:/docker-config:ro" \
        -v "$work:/work:ro" "$COSIGN_IMAGE" "$@"
}

verify() {
    local verify_args=(--certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer")
    case "$1" in
        signature) cosign verify "${verify_args[@]}" "$IMAGE" ;;
        vuln) cosign verify-attestation --type vuln "${verify_args[@]}" "$IMAGE" ;;
        sbom) cosign verify-attestation --type cyclonedx "${verify_args[@]}" "$IMAGE" ;;
    esac > /dev/null 2>&1
}

create() {
    case "$1" in
        signature) cosign sign --yes "$IMAGE" ;;
        vuln) cosign attest --yes --type vuln --predicate /work/vuln.json "$IMAGE" ;;
        sbom) cosign attest --yes --type cyclonedx --predicate /work/sbom.json "$IMAGE" ;;
    esac
}

summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
echo "### Signed $IMAGE" >> "$summary"
for kind in "${kinds[@]}"; do
    if verify "$kind"; then
        echo "- $kind: already present, kept" >> "$summary"
    else
        create "$kind"
        echo "- $kind: created" >> "$summary"
    fi
done

for kind in "${kinds[@]}"; do
    verify "$kind" || fail "$kind does not verify for identity $identity"
done
echo "sign-image: verified ${kinds[*]} for $IMAGE"
