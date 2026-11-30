## Install or upgrade

As root on the cPanel & WHM server:

```sh
curl -fsSLO https://github.com/@REPO@/releases/download/@VERSION@/get.sh
bash get.sh --version @VERSION@ -- -check   # only checks the server
bash get.sh --version @VERSION@             # installs or upgrades
```

`get.sh` checks the archive against `SHA256SUMS` and, if the GitHub CLI
(`gh`) is installed, its build attestation. Details:
[docs/install.md](https://github.com/@REPO@/blob/@VERSION@/docs/install.md).

## Files

| File | Content |
| --- | --- |
| `@PRODUCT@-@VERSION@-linux-amd64.tar.gz` | release archive: the program, `install.sh`, the nginx build scripts, docs |
| `@PRODUCT@-@VERSION@-linux-amd64` | the program alone (static, x86_64) |
| `get.sh` | downloads, checks and installs a release |
| `SHA256SUMS` | SHA-256 checksums of the files above |
| `@PRODUCT@-@VERSION@.sigstore.json` | build attestation of the files above |

To check the files by hand:

```sh
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify @PRODUCT@-@VERSION@-linux-amd64.tar.gz --repo @REPO@ \
  --bundle @PRODUCT@-@VERSION@.sigstore.json --source-ref refs/tags/@VERSION@ \
  --signer-workflow @REPO@/.github/workflows/release.yml
```
