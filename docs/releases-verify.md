# Verifying a release

Every release file and the container image are signed with cosign **keyless** signing: the signature names the
GitHub Actions workflow run that built them, and is recorded in the public Sigstore transparency log. There is no
long-lived key to steal or lose.

## Files

Each file has a `.sigstore.json` bundle next to it. `SHA256SUMS` lists every archive and the SBOM.

```sh
cosign verify-blob \
  --certificate-identity-regexp 'https://github.com/MacLeodTech/Bosun/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle SHA256SUMS.sigstore.json SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

## The install scripts

`install.sh`, `install.ps1`, `setup.sh` and `setup.ps1` are attached to every release, listed in `SHA256SUMS` and signed
like the archives. The install scripts check the archive against `SHA256SUMS`, and the signature on `SHA256SUMS`
when `cosign` is installed. A checksum from the same place as the file only catches a damaged download; the cosign
check is the one that proves the release came from this repository's workflow. Read a script before you run it.

## Desktop installers

`bosun-desktop-<version>-<target>.{AppImage,deb,rpm,dmg}` and `...-setup.exe` are listed in `SHA256SUMS` and have a cosign
bundle like every other file; verify them the same way. They are **not code-signed** by the operating system's
scheme yet (no Authenticode certificate, no Apple notarisation), so Windows SmartScreen and macOS Gatekeeper will
warn. The cosign bundle and the checksum are what vouch for them until that changes.

## Image

```sh
cosign verify ghcr.io/macleodtech/bosun:0.2.0 \
  --certificate-identity-regexp 'https://github.com/MacLeodTech/Bosun/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image also carries a build provenance and an SBOM attestation (`docker buildx imagetools inspect`).

## SBOM

`bosun-vX.Y.Z.cdx.json` is a CycloneDX 1.5 SBOM of everything the `bosun` binary links, taken from `Cargo.lock`.
The weekly CI run publishes a fresh one for `main` as the `sbom-weekly` artifact.

## Advisory feed

Each release also carries the offline advisory feed the scanner matches component versions against:
`bosun-advisories.json`, its detached Ed25519 signature `bosun-advisories.json.sig` (base64) and the signing public key
`bosun-advisories.pub`. All three have a cosign bundle like every other file, and are listed in `SHA256SUMS`. Nothing
downloads them for you: fetch them, check the cosign bundle as above, then either use the Technology panel
(Update the advisories from a signed feed; trust the key first) or the API (`PUT /advisories/trust`,
`POST /advisories/feed`). The engine verifies the signature itself and refuses a feed that is not newer than the one in use.
To check by hand: `bosun advisory verify "$(cat bosun-advisories.pub)" bosun-advisories.json bosun-advisories.json.sig`.
Compare the public key with a copy you got another way (the repository or an earlier release) before trusting it.

Maintainers: the feed is built by the `advisory-feed` job from `crates/bosun-checks/src/advisories/*.json` (add a file
there; the newest entry for an advisory id wins). The job needs the repository secret `ADVISORY_SIGNING_KEY`, the file
`bosun advisory keygen` wrote (base64 PKCS#8); a tag build fails without it, a test run builds and checks the feed with
a throwaway key and leaves it unsigned. Rotate by trusting the new public key, then switching the secret.

## Maintainers: cutting a release

1. Update `version` in `Cargo.toml`, merge, and wait for CI on `main`.
2. `git tag -s vX.Y.Z && git push origin vX.Y.Z`. Use `vX.Y.Z-rc.N` for a release candidate (a pre-release, and the
   image's `latest` tag does not move).
3. To rehearse, run the `release` workflow by hand from the Actions tab: it builds and signs everything, publishes
   no release, and tags the image `test-<run id>`.
