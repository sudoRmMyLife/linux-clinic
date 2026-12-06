# Packaging

Package definitions for Linux Clinic, kept in the repo so every
format builds from the same source and the same version.

| Format | Definition | Tool |
|---|---|---|
| Debian / Ubuntu (.deb) | `[package.metadata.deb]` in `crates/clinic-cli/Cargo.toml` | cargo-deb |
| Fedora / RHEL (.rpm) | `[package.metadata.generate-rpm]` in `crates/clinic-cli/Cargo.toml` | cargo-generate-rpm |
| Arch (AUR) | `packaging/aur/PKGBUILD` and `.SRCINFO` | makepkg |

Every package installs the same payload: `/usr/bin/clinic`, the MIT
license, the README and the changelog under the usual doc paths,
the man page at `/usr/share/man/man1/clinic.1`, and shell
completions for bash, zsh, and fish in each shell's system
completion directory. The completion scripts live under
`completions/` in the repo and are pinned by tests to the output
of `clinic completions <shell>`, so they always match the binary.
The binary has no hard runtime dependencies beyond the C library.
`smartmontools` is an optional dependency: the drive health check
uses `smartctl` when it is present and skips with a plain reason
when it is not.

## Debian / Ubuntu

```bash
cargo install cargo-deb
cargo deb -p clinic
sudo apt install ./target/debian/linux-clinic_*.deb
```

## Fedora / RHEL

```bash
cargo install cargo-generate-rpm
cargo build --release -p clinic
cargo generate-rpm -p crates/clinic-cli
sudo dnf install ./target/generate-rpm/linux-clinic-*.rpm
```

Note: in a workspace, cargo-generate-rpm takes the crate directory
as its `-p` argument, not the crate name.

## Arch

Build locally:

```bash
cd packaging/aur
makepkg -si
```

Publish or update the AUR package (needs an AUR account with an SSH
key):

```bash
git clone ssh://aur@aur.archlinux.org/linux-clinic.git
cp packaging/aur/PKGBUILD packaging/aur/.SRCINFO linux-clinic/
cd linux-clinic
makepkg --printsrcinfo > .SRCINFO
git add PKGBUILD .SRCINFO
git commit -m "Update to <version>"
git push
```

## Version bumps

The workspace version in the root `Cargo.toml` is the single source
of truth: cargo-deb and cargo-generate-rpm read it directly. The
AUR files carry the version by hand, so on each release:

1. Set `pkgver` in `packaging/aur/PKGBUILD`, reset `pkgrel` to 1.
2. Update `sha256sums` for the new release tarball
   (`sha256sum` of the GitHub tag archive, or `updpkgsums`).
3. Regenerate `.SRCINFO` with `makepkg --printsrcinfo > .SRCINFO`
   and check it matches the PKGBUILD.
4. Update the version in the `docs/clinic.1` header (a test fails
   until it matches), and drop the man page and completions
   existence guards in the PKGBUILD `package()` once the tagged
   source carries them. Every format installs the page to
   `/usr/share/man/man1/clinic.1`.
5. Regenerate the shell completions if the command line changed
   (the test suite fails until `completions/` matches
   `clinic completions <shell>` output).

## Release and CI wiring

- The CI `packages` job builds the .deb and .rpm on every push, so
  a broken definition fails before release day.
- The release workflow builds both packages from the tagged source
  and attaches them to the GitHub release next to the tarballs.
- The AUR package builds from the release tarball on the user's
  machine, so it follows the tag, not the release assets.
