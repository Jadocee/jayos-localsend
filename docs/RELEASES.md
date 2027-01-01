# Releases

A jayos-localsend release is a signed tag, `vMAJOR.MINOR.PATCH`, on `main`,
whose `VERSION` file says `MAJOR.MINOR.PATCH` -- and `Cargo.toml`'s version
and the checkout recipe's `pkgver` say the same, which
`tests/shell/test-packaging.sh` holds. JayOS builds a release and nothing
else: its recipe, `pkgbuilds/jayos-localsend/PKGBUILD` there, pins one by tag
and by commit, and its suites hold its island, its LocalSend page, its setup
and send scripts and its doctor to the same release's `contract/`, which it
vendors. A recipe that built whatever `main` held at the moment of the build
would let two machines a day apart hold two packages under one version, and
JayOS's copy of the contract name a commit `main` had moved past. The scripts
here are jayos-todoist's with the name changed, as that package's are
jayos-video's, so one key and one habit sign every jayos-* release.

## Making one

On `main`, up to date with origin, with `VERSION`, `Cargo.toml` and
`packaging/arch/PKGBUILD` raised to the version to release and that commit
pushed:

    tools/release.sh            # a dry run: the version, and every refusal
    tools/release.sh --apply    # the signed tag, checked and pushed

It refuses a branch other than `main`, a `main` that is not `origin/main`,
changes to tracked files, a `VERSION` that is not `MAJOR.MINOR.PATCH` or not
newer than the newest release, a commit already released, a commit whose
`tools/check.sh` does not pass -- run in a worktree of the commit itself,
since this repository has no CI and that check is the gate a release stands
on -- signing that is not SSH, no signing key, and a
`.github/allowed_signers` on `origin/main` with no key in it. The releases it
counts are origin's tags, not the clone's: a tag made in a clone and never
pushed is no release. After the tag is made it is verified against
`origin/main`'s `.github/allowed_signers`, as the workflow will verify it, and
a tag that fails is deleted before anything is pushed.

`tools/check.sh` wants cargo with rustfmt and Clippy, mold, jq, curl,
python, ShellCheck 0.10 or later, git and ssh-keygen. A ShellCheck missing, or
one too old to take `--extended-analysis=false`, is a step that could not run,
so the check ends on 2 and the release is refused; mold missing is a counted
skip, as is the loopback suite where no user namespace can be made, and a
release goes ahead over those with them listed.

`.github/workflows/release.yml` runs on the pushed tag. It holds no key and
makes no tag, and it runs in two jobs. `check`, whose token can read and
nothing more, has `tools/publish-release.sh verify` ask again that the tag
is annotated, signed by a key `origin/main`'s `.github/allowed_signers`
lists -- `main`'s, never the tag's own tree's, so a tag cannot bring the key
that signs it -- on `main`, and that `VERSION` at the tag is its version,
and runs `tools/check.sh` at the tag. `publish` runs once `check` has
passed, and is the one job whose token may write: it verifies the tag
again, `notes` writes the release's notes, the commits since the release
before it, counting only tags that verify as releases, and `publish` makes
the GitHub release with them. It builds nothing, so no build script of a
crate, nor any test, runs where a token could write a release: a step can
read its job's token out of the runner whether or not it is handed it.

Ubuntu's runner has no mold, the linker the recipe builds with, so the
workflow installs it from Ubuntu's archive before the check; without it the
check links with Rust's own linker and lists that link as not exercised. Its
ShellCheck is not taken from that archive, whose Ubuntu 24.04 carries 0.9.0,
which refuses `--extended-analysis=false`: the workflow downloads the
project's own 0.12.0, its newest release, and refuses it unless its tarball
has the sha256 pinned beside the step, taken from that release's tarball.
0.12.0 warns of two things 0.11.0 did not, and
`tests/shell/test-packaging.sh` held both: a `cp -r`, written `cp -R` now,
and, twice, `grep -q` at the end of a pipeline under pipefail, which leaves
before what feeds it has finished writing and can fail the pipeline over a
match; those two greps read to the end now. And where Ubuntu's AppArmor keeps an
unconfined program from a user namespace, the workflow lifts that for its
runner, so that `tests/shell/test-loopback.sh` runs its daemons there rather
than counting a skip.

Then, in JayOS, `tools/package-release.sh jayos-localsend <version> --apply`
pins the release: it fetches the tag, verifies it against JayOS's own
`.github/allowed_signers`, writes its version and commit into the recipe, and
vendors its `contract/` into `tools/fixtures/jayos-localsend-contract/` there,
with their sums. That is a change to JayOS, made and committed there, and its
suites say whether the release still fits.

## The key

`.github/allowed_signers` holds the public half of the release key, one line
in ssh-keygen's ALLOWED SIGNERS format with `namespaces="git"`, byte for byte
the line JayOS's `.github/allowed_signers` and jayos-todoist's hold, which
jayos-todoist's account says the other jayos-* packages carry too. The clone
that signs needs `git config gpg.format ssh` and
`git config user.signingkey <the public key's file>`.

For each release: raise `VERSION` (and `Cargo.toml` and the checkout recipe's
`pkgver` with it), merge to `main`, then `tools/release.sh`, then
`tools/release.sh --apply`, then JayOS's
`tools/package-release.sh jayos-localsend <version> --apply`.

The first is 1.0.0: the command as it left JayOS, unchanged in what it does.
1.0.1 changes nothing the command does: its tests take their directories away
when they end. 1.1.0 names a file received on its own in `received`, keeps one
that is still arriving under a name that says so, lets a sender start again
after a failure, ends an upload on silence rather than on its length, waits
for a network rather than ending without one, and says what `cancel` can end.
Until it is made and pinned, JayOS's recipe pins none and JayOS cannot build
this package.

## What has run, and what has only been read

Run, in a container that is not Arch: `tests/shell/test-packaging.sh`, with
`steps.sh package` into a scratch directory, `steps.sh check` against a
stand-in cargo, and the checkout recipe's functions against a stand-in
`steps.sh`; `tests/shell/test-release.sh`, with scratch repositories made
with git and keys made with ssh-keygen; and `tests/shell/test-cli.sh` and
`tests/shell/test-loopback.sh` over the debug and the release builds, which
`docs/LOCALSEND.md` lists with what each runs. `tools/check.sh` was run
whole, and with no ShellCheck and with one too old, each answering 2.

Read, not run: makepkg over either recipe; pacman installing what it makes;
the workflow on GitHub's runners, its ShellCheck download and its namespace
step among it; `gh release create` against GitHub; and a release of this
repository, of which none exists yet.
