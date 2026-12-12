# Shared CI actions for app images

Composite actions under `actions/` give any application repository the same
build, scan and publish gate for a container image (the shared part stops at publication; deploy triggers and rollout are each repository's own) that runs on this runtime.
They exist so a scanner pin, a fix to the dependency audit, or a policy change
is made once. This repository is public: the actions hold no project names,
paths, hostnames or secrets, and take everything as inputs.

| Action | What it does |
| --- | --- |
| `audit-deps` | `pnpm audit` over every tracked `pnpm-lock.yaml`; fails at or above a threshold. Exit 1 is a finding, 69 a fault; a fault never passes. |
| `build-image` | Builds the Dockerfile for `linux/amd64` and fails if the image holds `.env`, `.env.*` or `.npmrc`. |
| `scan-image` | Hash-pinned Trivy scan for High and Critical findings, plus an optional minimum-Node-version check (Trivy cannot see Node-core CVEs in a standalone binary). For scheduled scans, `issue-title` and `issue-token` keep one GitHub issue in step with the result: a failure opens it or comments, a pass closes it. |
| `publish-image` | Pushes `sha-<commit>` and a moving tag to GHCR and outputs the digest. |
| `sign-image` | Signs a pushed digest keylessly with cosign, and optionally attests a vulnerability report and a CycloneDX SBOM. Keeps what already verifies, creates what is missing, then verifies all of it as a consumer would. |

## Using them

Pin every use by full commit SHA, with the release in a comment, and let
Dependabot's `github-actions` ecosystem propose bumps:

```yaml
- uses: cordillera-labs/minimal-node-runtime/actions/scan-image@<full-sha> # <date or tag>
  with:
    image-ref: my-app:ci
    min-node-version: 22.22.2
```

The calling repository keeps the job structure, `permissions`, `runs-on`,
environments and concurrency. That is deliberate: the actions never hold a
token, so a caller decides which job may write packages. Deployment is not
shared: it is platform-specific, and platforms already gate a rollout on the
image's own `HEALTHCHECK`.

## What stays private

- Calling repositories are not recorded here. GitHub's "Used by" graph lists
  public dependents only.
- The actions take no secrets. `publish-image` receives a token as an input
  from the caller's own job, and `scan-image` takes one only when its issue
  reporting is on (only that step sees it).
- The only outbound data is package names and versions to the npm registry
  (what `pnpm install` already sends), the public Trivy vulnerability DB, and,
  from `sign-image`, the signing certificate and the signed digest to Sigstore.
  Source never leaves the runner.
- Everything committed here, including commit messages, PRs and Actions logs,
  is public. Keep project names, internal runner labels and fixtures drawn from
  real lockfiles out of this repository.

## Trivy pin

`actions/scan-image/trivy-image-scan.sh` downloads Trivy from the immutable
GitHub release and checks the tarball against a sha256 recorded in the script,
rather than using `aquasecurity/trivy-action` (whose installer fetches through
`get.trivy.dev`). To upgrade, take a release at least 7 days old, verify its
sigstore bundle as the script header describes, and update both pinned lines.

## Signing

`sign-image` signs keylessly, through Sigstore Fulcio and the public Rekor log,
so it needs no key and works in a private repository on any GitHub plan.
GitHub's own `actions/attest-build-provenance` and `actions/attest` need GitHub
Enterprise Cloud in a private repository.

Keyless has one cost: the certificate in Rekor is public and permanent. It names
the calling repository, the signing workflow file, the ref and the commit. A
private caller publishes those names, but no source.

The caller names the workflow file that runs the signing job and the one ref
allowed to sign:

```yaml
permissions:
  id-token: write
  packages: write
steps:
  # ... build, scan, publish-image (which leaves the docker login in place) ...
  - uses: cordillera-labs/minimal-node-runtime/actions/sign-image@<full-sha> # <date or tag>
    with:
      image: ghcr.io/my-org/my-app@${{ steps.publish.outputs.digest }}
      signer-workflow: .github/workflows/publish.yml
      signer-ref: refs/heads/main
      sbom: ${{ runner.temp }}/sbom.cdx.json
```

The action reads the registry login from `DOCKER_CONFIG` when the job sets it,
so a job can keep its write token in a job-scoped directory rather than in the
runner's `~/.docker`. A run on any other ref fails before it signs. A signature from that ref would
fail every consumer's check anyway, and Rekor keeps it.

A consumer verifies against the same file and ref:

```sh
cosign verify "$image" \
  --certificate-identity-regexp '^https://github\.com/my-org/my-app/\.github/workflows/publish\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Add `verify-attestation --type vuln` or `--type cyclonedx` for the
attestations. The cosign image comes from this repository's `toolchain.env`,
unless the caller passes `cosign-image`.
