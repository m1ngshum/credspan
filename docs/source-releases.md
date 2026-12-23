# Public source previews

The first preview was **v0.1.0-preview.1**. Distribute one source archive and its manifest through GitHub Releases. Use `v0.MINOR.PATCH-preview.N` tags and mark every preview as a pre-release. The source archive is architecture-neutral. Its runtime and deployment limits are still those in [compatibility](compatibility.md) and [security](../SECURITY.md). Any later stable version or prebuilt image needs its own scope and qualification.

GitHub Releases keeps versioned notes, the immutable tag, and the reviewed files together. GHCR would be the natural place to evaluate container distribution if adopters need a prebuilt image. Docker Hub would add a second registry to maintain and verify, so defer it until there is a distinct need. This process distributes no API or wallet images, npm packages, deployment bundle, or compiled binaries.

## Prepare and review

1. Use a clean reviewed commit on protected `main` with passing CI for its exact SHA. Dispatch [Prepare public source preview](../.github/workflows/source-preview.yml) from `main` with the planned version. The workflow verifies the exact main CI run and packages only committed source. It has read-only permissions, no signing secrets, and no tag or publishing step.
2. Download `source-preview-candidate` from the successful dispatch. It expires in seven days. Record the run, version, commit, tree, archive length and SHA-256 from `source-preview.json`. Verify the archive bytes and embedded commit identifier using the commands below. Review the contents against the commit. Retain the actual downloaded files through publication. If they are lost, prepare and review a new candidate.
3. Review the current [security policy](../SECURITY.md), dependency and compatibility notes, and redistribution notices in the archive. The archive includes the project license, upstream notices and patches. The dependency manifests and lockfile identify source dependencies. There is no packaged runtime to inventory or scan, so image SBOMs, runtime scans, image signatures and architecture qualification are outside this source artifact. Review applicable source and dependency findings before approving the preview. GitHub's immutable release attestation covers the tag, commit, and uploaded assets once published.
4. Prepare versioned notes using the [preview notes draft](source-preview-notes.md). Use the reviewed diff and Conventional Commits as inputs. State compatibility and recovery limits, and keep private planning details and sensitive security evidence out of public notes. Review the notes together with the exact archive and manifest.

From inside the downloaded artifact directory, set `version` and `commit` to the reviewed values and `trusted_checkout` to the path of a canonical Git checkout containing that commit:

```sh
(
set -eu
archive="credspan-${version}.tar.gz"
test "$(jq -r .version source-preview.json)" = "$version"
test "$(jq -r .commit source-preview.json)" = "$commit"
test "$(jq -r .tree source-preview.json)" = "$(git -C "$trusted_checkout" rev-parse "$commit^{tree}")"
test "$(jq -r .archive source-preview.json)" = "$archive"
test "$(shasum -a 256 "$archive" | cut -d ' ' -f 1)" = "$(jq -r .sha256 source-preview.json)"
test "$(wc -c < "$archive" | tr -d '[:space:]')" = "$(jq -r .bytes source-preview.json)"
scratch=$(mktemp -d)
trap 'rm -r "$scratch"' EXIT
gzip -dc "$archive" > "$scratch/downloaded.tar"
test "$(git get-tar-commit-id < "$scratch/downloaded.tar")" = "$commit"
git -C "$trusted_checkout" -c tar.umask=0002 archive --format=tar \
  --prefix="credspan-${version}/" "$commit" > "$scratch/expected.tar"
cmp "$scratch/downloaded.tar" "$scratch/expected.tar"
)
```

Stop if any check fails. For a local packaging dry run, run `node ops/source-preview.mjs "$version" "$commit" "$output"` from the checkout at the exact commit, using a new output directory. Local packaging verifies source identity but does not check hosted CI or generate a release attestation. The source archive is for inspection. Clone the canonical Git tag for the developer setup because the build and checks require Git metadata.

## Qualify and optionally attest the reviewed source

[Source qualification](../.github/workflows/release-artifacts.yml) stays **manually disabled**. Activation, a run and public attestation each require separate authorization. It has no release or tag permission. Do not enable it to work around a hold. Keep the read-only preparation workflow separate.

1. From the retained files record SHA-256 for the archive, manifest and final public notes, in that order. Use only public inputs. After activation approval the repository owner can dispatch from current protected public `main` with `version`, `commit` and those three hex digests as `archive`, `manifest` and `notes`. Leave `attest` off and `approval` blank for qualification. Reruns are refused. The latest exact push CI and required `ci` job must pass. Only a successful empty matching-refs response counts as unused, so even a longer existing tag with this prefix stops the run.
2. Review the successful run and [image checks](operations.md). Resolve blocking findings first. The archive must reproduce byte-for-byte with its manifest. To inspect the source SBOM locally, set the same five values in uppercase environment variables, set `GITHUB_SHA` to the commit and use a new private `RUNNER_TEMP`. Put copies of both reviewed files under `$RUNNER_TEMP/preview/`. Run `GITHUB_OUTPUT=/dev/null node scripts/check-release.mjs inventory` in that exact checkout. Review `$RUNNER_TEMP/source.spdx.json` for contents, licenses, advisories and privacy. Compare the printed line with the qualification output. It binds the repository, version, commit, three file digests and SHA-256 of the compact source SPDX JSON excluding only Syft's generated timestamp and document namespace. A mismatch stops promotion. The inventory describes detectable source dependencies, not installed runtime contents.
3. Only after explicit authorization for **public attestations**, the repository owner posts the exact single line beginning `Approve public source attestations only` as a public commit comment on that SHA. No private evidence belongs there. The owner dispatches again with identical inputs, the numeric comment ID in `approval` and `attest` enabled. The read-only job checks the approval. A separate job reproduces the subject, checks the source inventory against the approval and rechecks the owner comment, main, tag and CI before each write. It uses GitHub OIDC for public SLSA provenance and SPDX attestations on the **archive alone**. The comment remains usable for those exact inputs while valid. Withdraw it when finished. Public attestations and transparency entries can persist even on partial failure. Stop and inspect before considering another run.
4. Verify both predicates against the reviewed archive before promotion and again against the anonymous download. Run this block in each directory containing the archive. Use the reviewed `version`, `commit` and `archive_sha256`. Set `approved_inventory` to the absolute path of the reviewed `source.spdx.json`. Compare every verified SPDX predicate as JSON, ignoring object key order and only the two generated fields from step 2.

```sh
(
set -eu
repo=m1ngshum/credspan
archive="credspan-${version}.tar.gz"
digest=$(shasum -a 256 "$archive")
test "${digest%% *}" = "${archive_sha256:?}"
verified=$(mktemp)
trap 'rm -f "$verified"' EXIT
for predicate in https://slsa.dev/provenance/v1 https://spdx.dev/Document/v2.3; do
  gh attestation verify "$archive" --repo "$repo" --predicate-type "$predicate" \
    --signer-workflow "$repo/.github/workflows/release-artifacts.yml" \
    --source-ref refs/heads/main --source-digest "${commit:?}" --deny-self-hosted-runners \
    --format json > "$verified"
  jq -se --arg predicate "$predicate" --slurpfile approved "$approved_inventory" '
    def inventory: del(.creationInfo.created, .documentNamespace);
    ($approved | length == 1) and $approved[0].spdxVersion == "SPDX-2.3" and
    length == 1 and (.[0] | type == "array" and length > 0) and
    all(.[0][]; .verificationResult.statement |
      .predicateType == $predicate and (.predicate | type == "object") and
      ($predicate != "https://spdx.dev/Document/v2.3" or
       (.predicate | inventory) == ($approved[0] | inventory)))
  ' "$verified" >/dev/null
done
)
```

Checked 2026-12-23 against the [attestation guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations), [verification CLI](https://cli.github.com/manual/gh_attestation_verify), [branches](https://docs.github.com/en/rest/branches/branches), [refs](https://docs.github.com/en/rest/git/refs) and [commit comments](https://docs.github.com/en/rest/commits/comments). Verified release tags and action inputs for [checkout v7.0.1](https://github.com/actions/checkout/tree/3d3c42e5aac5ba805825da76410c181273ba90b1), [setup-node v7.2.0](https://github.com/actions/setup-node/tree/8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce) and [attest v4.2.2](https://github.com/actions/attest/tree/1e69f48acb82d1966a394da916b4c1698aa569d6). Storage records and registry pushes are off.

## Promote the reviewed bytes

Attestation approval grants no publication authority. Recheck the current protected main SHA, passing exact push CI, all three file digests and unused tag immediately before tag creation. Stop on drift, missing evidence or failed checks.

First verify that immutable releases are enabled, `main` is protected, and the intended tag is unused. Restrict release and tag authority to maintainers. A human maintainer publishes only after explicit approval of the exact version, SHA, archive hash, notes and GitHub destination. Tag creation is part of that approval because a tag is visible even before release publication. The candidate workflow cannot publish. Use existing maintainer authentication with no additional long-lived release credential.

After approval, in a trusted checkout of the canonical repository, create an annotated tag at the approved commit and push just that ref. Use absolute paths to the approved files when creating the draft. Set `archive_sha256`, `manifest_sha256` and `notes_sha256` from the approval record. Confirm both fetch and push URLs for `origin` identify this repository. Supply `ci_read_token` privately as an unexported shell variable with read-only Actions access to this repository for the [exact CI check](../ops/release-gate.mjs). Use short-lived authentication, keep shell tracing off and never paste credentials into command history.

```sh
(
set -eu
repo=m1ngshum/credspan
: "${commit:?}" "${version:?}" "${archive_sha256:?}" "${manifest_sha256:?}" "${notes_sha256:?}"
main=$(gh api "repos/$repo/branches/main" --jq 'select(.protected == true) | .commit.sha')
test "$main" = "$commit"
tags=$(git ls-remote --tags origin "refs/tags/$version")
test -z "$tags"
check_digest() {
  digest=$(shasum -a 256 "$1")
  test "${digest%% *}" = "$2"
}
check_digest "$approved_directory/credspan-${version}.tar.gz" "$archive_sha256"
check_digest "$approved_directory/source-preview.json" "$manifest_sha256"
check_digest "$approved_notes" "$notes_sha256"
GITHUB_REPOSITORY="$repo" GITHUB_REF=refs/heads/main GITHUB_SHA="$commit" \
  GITHUB_TOKEN="${ci_read_token:?}" node ops/release-gate.mjs
git tag -a "$version" "$commit" -m "Credspan $version"
git push origin "refs/tags/$version"
test "$(git ls-remote --tags origin "refs/tags/$version^{}" | cut -f 1)" = "$commit"
gh release create "$version" --repo "$repo" --verify-tag --draft --prerelease \
  --title "Credspan $version" --notes-file "$approved_notes" \
  "$approved_directory/credspan-${version}.tar.gz" "$approved_directory/source-preview.json"
)
```

Confirm the remote peeled tag matches the approved commit (`git ls-remote --tags origin "refs/tags/$version^{}"`). Verify the draft's title, notes, pre-release flag and both files. Download the draft files as a maintainer and compare their bytes with the approved files. Publish that draft only after the comparisons pass. If draft creation or upload fails, inspect the remote tag and draft before retrying. Reuse a matching tag and the same verified bytes. Stop on any mismatched tag, asset or notes.

## Verify and recover

After publication, confirm the release is public, immutable and marked as a pre-release. Fetch both uploaded files anonymously from `https://github.com/m1ngshum/credspan/releases/download/$version/` with `curl -fsSL`, then repeat the manifest and archive checks. Compare with the approved hashes. Set `repo=m1ngshum/credspan` and run `gh release verify "$version" --repo "$repo"` and `gh release verify-asset "$version" "credspan-${version}.tar.gz" --repo "$repo"`. Also verify `source-preview.json` with `gh release verify-asset`. Record the public URLs, tag, commit, digest, verification results and any remaining limitations. Use the uploaded, attested archive for verification, since GitHub also displays automatically generated source downloads.

If read-back or verification fails, pause promotion and investigate. Correct mistakes with a new reviewed preview number. Never retag or swap published bytes. Source preview rollback changes which code an operator chooses to run. It does not restore credential state. For recovery involving saved credentials use the [operations runbook](operations.md) before starting any older runtime.

Provider references checked 2026-11-20: [GitHub Releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases), [release immutability](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases), [release verification](https://cli.github.com/manual/gh_release_verify), [asset verification](https://cli.github.com/manual/gh_release_verify-asset), [GHCR](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry), and [Docker Hub](https://docs.docker.com/docker-hub/repos/manage/hub-images/push/).
