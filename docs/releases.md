# Releases

How a release is made and checked (requirements I-1, I-3). Installing a
release: [install.md](install.md#getting-a-release-i-1-i-3).

## Versions

Tags follow [Semantic Versioning](https://semver.org/) with a `v`:

- `vMAJOR.MINOR.PATCH`, for example `v0.1.0`. While MAJOR is 0, a MINOR
  release may change behaviour or options; PATCH releases only fix bugs.
- Pre-releases add `-rc.N`, for example `v0.1.0-rc.1`. GitHub marks them
  as pre-releases and never as "latest", so `get.sh` installs them only
  with `--version`.

Releases are tagged on `main` only.

## Making a release

1. Make sure CI on `main` is green.
2. Tag the commit and push the tag:

   ```sh
   git tag -a v0.1.0-rc.1 -m v0.1.0-rc.1
   git push origin v0.1.0-rc.1
   ```

3. The [release workflow](https://github.com/fornex/fngx/blob/main/.github/workflows/release.yml) builds the
   files, attests them and creates a **draft** release with notes.
4. Review the draft on the releases page, then press **Publish release**.

Enable **Immutable releases** in the repository settings, so the files and
the tag of a published release cannot be changed. To redo a release,
delete the draft and the tag, and tag again.

## What the workflow does

On a tag `v*`:

- checks the tag (semver form, commit on `main`);
- builds the program for linux/amd64 with `CGO_ENABLED=0`, `-trimpath` and
  an empty build ID, with the version and commit embedded (`fngx version`),
  and the release archive with `make dist`;
- checks the program is static and prints the tag as its version;
- builds everything a second time in another directory with an empty build
  cache and checks the files are identical (reproducible build);
- tests `get.sh` against the built archive
  ([test-get.sh](https://github.com/fornex/fngx/blob/main/build/release/test-get.sh));
- writes `SHA256SUMS`, creates a
  [GitHub artifact attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
  (SLSA build provenance, signed with Sigstore) for every file in it, and
  creates the draft release with the files, the attestation bundle and the
  notes from [notes.md](https://github.com/fornex/fngx/blob/main/build/release/notes.md) followed by the list of
  merged pull requests.

On pull requests that change the release tooling, the same build runs as a
dry run with version `v0.0.0-dryrun`; nothing is attested or published, and
the files are kept as a workflow artifact for 7 days.

There is no arm64 build: cPanel & WHM does not support ARM
([system requirements](https://docs.cpanel.net/installation-guide/system-requirements-almalinux/)).

## The archive

`fngx-VERSION-linux-amd64.tar.gz` unpacks to one directory,
`fngx-VERSION-linux-amd64/`, with:

- `fngx`, the program;
- `install.sh`, the installer ([install.md](install.md#installing));
- `build/nginx/`, the nginx build scripts, the pinned versions and the
  signing keys of the sources ([build.md](build.md));
- `README.md`, `LICENSE` and all of `docs/`, including the test reports in
  `docs/testing/` and the cPanel and cpnginx notes in `docs/discovery/`
  that the other documents cite.

Every relative link in the archive's documents leads to a file in the
archive: a test (`internal/repocheck`) builds the archive with `make dist`
and checks each relative link and heading anchor. Links to the source
(workflows, Go code, release scripts) go to the `main` branch of the
repository on GitHub, so they show the current code, not necessarily the
code of the release; open the release's tag on GitHub for that.

## Rebuilding a release yourself

With Go from `go.mod` and GNU tar (Linux):

```sh
git checkout v0.1.0
export GOTOOLCHAIN="$(sed -n 's/^toolchain //p' go.mod)"
make dist VERSION=v0.1.0
sha256sum dist/*.tar.gz
```

The program (`bin/fngx-linux-amd64`) matches `fngx-VERSION-linux-amd64` in
the release's `SHA256SUMS` only when the same Go builds it: the version of
the `toolchain` line in `go.mod`, which the release workflow installs. That
line is a minimum, so without `GOTOOLCHAIN` a newer installed Go builds the
program itself. `go version -m bin/fngx-linux-amd64` shows the Go version
used. The archive matches too when GNU tar and gzip pack it the same way as
on the workflow's runner (Ubuntu 24.04); other versions may differ.

The `toolchain` line in `go.mod` decides which Go builds a release; raise it
for Go security fixes before tagging.
