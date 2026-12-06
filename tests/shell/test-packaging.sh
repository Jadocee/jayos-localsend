#!/usr/bin/env bash
#
# The package: its version, said in three places; what packaging/steps.sh
# installs against contract/files.txt; the gates its check puts in front of
# a package; and the recipe's calls of it. jayos-todoist's
# tests/shell/test-packaging.sh is the model, case for case where the two
# packages agree.
#
#   tests/shell/test-packaging.sh
#
# RUN, not read: `steps.sh package` installs into a scratch pkgdir from a
# scratch copy of this tree with a stand-in binary, and what lands is held to
# contract/files.txt exactly -- a file installed that the list does not name
# fails, and so does a path the list names that nothing installed -- because
# JayOS reads that list to find the command. `steps.sh check` runs against a
# cargo and a suite that only answer, over binaries readelf can read. The
# recipe's functions run with a steps.sh that writes down what it was asked.
#
# Exit 0 when every case passes, 1 when any fails, 2 when it could not run.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STEPS="$ROOT/packaging/steps.sh"
RECIPE="$ROOT/packaging/arch/PKGBUILD"
FILES="$ROOT/contract/files.txt"
for f in "$STEPS" "$RECIPE" "$FILES" "$ROOT/VERSION" "$ROOT/Cargo.toml" "$ROOT/contract/steps.txt"; do
    [[ -r "$f" ]] || { echo "test-packaging not exercised: cannot read ${f#"$ROOT"/}" >&2; exit 2; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/jayos-localsend-packaging.XXXXXX")" || exit 2
trap 'rm -rf "${WORK:?}"' EXIT

PASS=0
FAIL=0
SKIP=0
pass() { PASS=$((PASS + 1)); printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf '  \033[31mfail\033[0m %s\n' "$1"; }
skip() { printf '  skip %s\n' "$1"; SKIP=$((SKIP + 1)); }
check() { # check <what> <expected> <actual>
    if [[ "$2" == "$3" ]]; then pass "$1"; else
        bad "$1"; printf '         expected: %s\n' "$2"; printf '         actual:   %s\n' "$3"; fi
}
says() { if grep -qF -- "$2" <<< "$3"; then pass "$1"; else
             bad "$1"; printf '         wanted: %s\n' "$2"; printf '%s\n' "$3" | sed 's/^/         got:    /'; fi; }
# The recipe's array <name>=(...), one element a line, quotes dropped: makepkg
# reads it as bash, and so does this, in a shell of its own.
# The recipe is makepkg's format, read here for its arrays alone, and its
# fields are variables only makepkg reads, so ShellCheck is not sent into it.
# shellcheck source=/dev/null
recipe_array() { (source "$RECIPE" >/dev/null 2>&1; eval "printf '%s\n' \"\${$1[@]}\""); }

# ── one version, three places ────────────────────────────────────────────────
echo
echo "the version"
VERSION=$(head -n 1 "$ROOT/VERSION")
# The [package] table's own line: the first `version =` before any other
# table, so a dependency's version is not mistaken for the crate's.
CRATE=$(awk '/^\[/ { t = $0 } t == "[package]" && /^version[[:space:]]*=/ { gsub(/[" ]/, "", $0); sub(/^version=/, ""); print; exit }' "$ROOT/Cargo.toml")
PKGVER=$(sed -n 's/^pkgver=//p' "$RECIPE")
check "VERSION is MAJOR.MINOR.PATCH" "1" "$([[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] && echo 1)"
check "Cargo.toml's version is VERSION's" "$VERSION" "$CRATE"
check "and so is the checkout recipe's pkgver, on one line" "$VERSION" "$PKGVER"

# ── what package installs, against files.txt ─────────────────────────────────
echo
echo "steps.sh package, against contract/files.txt"
# A scratch tree: everything step_package reads and a stand-in binary -- so
# the case needs no build, and cannot be satisfied by an old build in
# target/.
TREE="$WORK/tree"
mkdir -p "$TREE/target/release"
cp -R "$ROOT/packaging" "$ROOT/contract" "$TREE/"
cp "$ROOT/LICENSE" "$ROOT/Cargo.toml" "$ROOT/VERSION" "$TREE/"
printf '#!/bin/sh\nexit 0\n' > "$TREE/target/release/jayos-localsend"
chmod 755 "$TREE/target/release/jayos-localsend"

PKG="$WORK/pkg"
OUT=$(bash "$TREE/packaging/steps.sh" package "$PKG" 2>&1); ST=$?
check "package exits 0" 0 "$ST"
WANT=$(grep -vE '^[[:space:]]*(#|$)' "$FILES" | LC_ALL=C sort)
GOT=$( (cd "$PKG" && find . -type f -o -type l) | sed 's|^\./||' | LC_ALL=C sort)
check "it installs every path files.txt names, and nothing else" "$WANT" "$GOT"
EXTRA=$(comm -13 <(printf '%s\n' "$WANT") <(printf '%s\n' "$GOT"))
MISSING=$(comm -23 <(printf '%s\n' "$WANT") <(printf '%s\n' "$GOT"))
[[ -n "$EXTRA" ]] && printf '         installed, not listed: %s\n' $EXTRA
[[ -n "$MISSING" ]] && printf '         listed, not installed: %s\n' $MISSING
check "the program is 755, everything else 644" "755|" \
    "$(stat -c %a "$PKG"/usr/bin/* | paste -sd' ' -)|$(cd "$PKG" && find . -type f ! -path './usr/bin/*' ! -perm 644 | paste -sd' ' -)"
check "the contract it installs lists itself: files.txt names every file in contract/" "" \
    "$(cd "$ROOT/contract" && for f in *; do grep -qxF "usr/share/jayos-localsend/contract/$f" "$FILES" || echo "$f"; done)"
check "and the contract installed is the tree's, byte for byte" "" \
    "$(cd "$ROOT/contract" && for f in *; do cmp -s "$f" "$PKG/usr/share/jayos-localsend/contract/$f" || echo "$f"; done)"

OUT=$(bash "$TREE/packaging/steps.sh" package 2>&1); ST=$?
check "package with no pkgdir: refused, with the usage" "1" "$ST"
says "naming the verbs" "usage: steps.sh fetch | build | check | package <pkgdir>" "$OUT"

rm -f "$TREE/target/release/jayos-localsend"
OUT=$(bash "$TREE/packaging/steps.sh" package "$WORK/pkg2" 2>&1); ST=$?
check "package before a build: refused" 1 "$ST"
says "saying so" "could not install jayos-localsend; build first" "$OUT"
OUT=$(bash "$TREE/packaging/steps.sh" frobnicate 2>&1); ST=$?
check "a verb steps.sh does not have: refused" 1 "$ST"

# ── the gates check puts in front of a package ───────────────────────────────
echo
echo "steps.sh check"
if ! command -v readelf >/dev/null 2>&1; then
    skip "check's gates not exercised: readelf (binutils) is not installed"
else
    # A cargo that answers 0 and writes down what it was asked, and suites
    # that answer as a file says: the gates are steps.sh's, and what cargo or
    # the suites find is their own business.
    mkdir -p "$WORK/bin" "$TREE/tests/shell"
    printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> %q\nprintf "%%s\\n" "${RUSTFLAGS-<unset>}" >> %q\nexit 0\n' \
        "$WORK/cargo.calls" "$WORK/cargo.flags" > "$WORK/bin/cargo"
    # ld.mold, for steps.sh to find as the recipes' makedepends put it there;
    # nothing runs it, since the cargo links nothing.
    printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/ld.mold"
    chmod +x "$WORK/bin/cargo" "$WORK/bin/ld.mold"
    SUITES=$(sed -n 's/^    for suite in \(.*\); do$/\1/p' "$STEPS")
    for s in $SUITES; do
        printf '#!/usr/bin/env bash\nprintf "%%s %%s\\n" %q "$JAYOS_LOCALSEND_BIN_DIR" >> %q\nexit "$(cat %q 2>/dev/null || echo 0)"\n' \
            "$s" "$WORK/suite.bin" "$WORK/suite.status" > "$TREE/tests/shell/$s"
    done
    touch "$TREE/Cargo.lock"
    stepcheck() { (PATH="$WORK/bin:$PATH" bash "$TREE/packaging/steps.sh" check 2>&1); }

    OUT=$(stepcheck); ST=$?
    check "no build: refused" 1 "$ST"
    says "saying so" "build first" "$OUT"

    # /bin/true is an ELF that links libc alone, so the NEEDED gate reads it
    # as it reads the real program.
    cp /bin/true "$TREE/target/release/jayos-localsend"
    : > "$WORK/cargo.calls"; : > "$WORK/suite.bin"
    OUT=$(stepcheck); ST=$?
    check "a binary that links libc alone, with the tests and suites passing: exit 0" 0 "$ST"
    check "the tests ran frozen, in the dev profile" "test --frozen" "$(cat "$WORK/cargo.calls")"
    check "and every suite tests/shell holds that runs the program was handed the build just made" \
        "$(for s in $SUITES; do printf '%s %s|' "$s" "$TREE/target/release"; done | sed 's/|$//')" \
        "$(paste -sd'|' "$WORK/suite.bin")"
    check "which is test-cli.sh and test-loopback.sh at least" "2" \
        "$(grep -cxE 'test-(cli|loopback)\.sh' <<<"$(tr ' ' '\n' <<<"$SUITES")")"

    # The first program here that links something outside glibc and
    # gcc-libs, read with the same readelf the gate uses. grep reads to the
    # end of what sed writes rather than leaving at the first match, -q's
    # way: under pipefail, sed killed by the pipe it was still writing to
    # would fail the pipeline over a match.
    LINKS=""
    for c in /usr/bin/curl /usr/bin/python3 /usr/bin/xmllint /usr/bin/ssh; do
        [[ -x "$c" ]] || continue
        if readelf -d "$c" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p' \
            | grep -vxE 'libc\.so\.6|libm\.so\.6|libgcc_s\.so\.1|ld-linux-x86-64\.so\.2|ld-linux-aarch64\.so\.1' >/dev/null; then
            LINKS=$c
            break
        fi
    done
    if [[ -n "$LINKS" ]]; then
        cp "$LINKS" "$TREE/target/release/jayos-localsend"
        OUT=$(stepcheck); ST=$?
        check "a binary that links a library depends= does not install: refused" 1 "$ST"
        says "naming the library" "links what depends= does not install" "$OUT"
        cp /bin/true "$TREE/target/release/jayos-localsend"
    else
        skip "the NEEDED refusal not exercised: no program here links a library outside glibc and gcc-libs"
    fi

    echo 1 > "$WORK/suite.status"
    OUT=$(stepcheck); ST=$?
    check "a suite failing: refused" 1 "$ST"
    echo 2 > "$WORK/suite.status"
    OUT=$(stepcheck); ST=$?
    check "and its 2 is a failure too, over a binary just built" 1 "$ST"
    says "saying the suite's status" "tests/shell/test-cli.sh exited 2" "$OUT"
    rm -f "$WORK/suite.status"

    # MOLD LINKS IT, through RUSTFLAGS: build and check start cargo with mold's
    # flag, after whatever makepkg.conf set and once; and with no ld.mold each
    # refuses before cargo, naming it.
    : > "$WORK/cargo.flags"
    OUT=$(stepcheck); ST=$?
    check "check starts cargo with mold's flag in RUSTFLAGS" "0|-C link-arg=-fuse-ld=mold" \
        "$ST|$(paste -sd'|' "$WORK/cargo.flags")"
    stepbuild() { (env -u RUSTFLAGS PATH="$WORK/bin:$PATH" "$@" bash "$TREE/packaging/steps.sh" build 2>&1); }
    : > "$WORK/cargo.flags"; : > "$WORK/cargo.calls"; OUT=$(stepbuild); ST=$?
    check "and build does too" "0|-C link-arg=-fuse-ld=mold" "$ST|$(paste -sd'|' "$WORK/cargo.flags")"
    check "build is the release build of the program, frozen" \
        "build --frozen --release --bin jayos-localsend" "$(cat "$WORK/cargo.calls")"
    : > "$WORK/cargo.flags"; OUT=$(stepbuild RUSTFLAGS=-Cforce-frame-pointers=yes); ST=$?
    check "after the RUSTFLAGS makepkg set, which stay" "0|-Cforce-frame-pointers=yes -C link-arg=-fuse-ld=mold" \
        "$ST|$(paste -sd'|' "$WORK/cargo.flags")"
    : > "$WORK/cargo.flags"; OUT=$(stepbuild RUSTFLAGS="-C link-arg=-fuse-ld=mold"); ST=$?
    check "and not a second time over a RUSTFLAGS that has it already" "0|-C link-arg=-fuse-ld=mold" \
        "$ST|$(paste -sd'|' "$WORK/cargo.flags")"
    # A PATH of links to every command the fakes and this machine have but
    # ld.mold, so a machine that has mold runs these as one that does not.
    NOMOLD="$WORK/no-mold-bin"
    mkdir -p "$NOMOLD"
    IFS=: read -ra _dirs <<<"$WORK/bin:$PATH"
    for _d in "${_dirs[@]}"; do
        for _f in "$_d"/*; do
            [[ -x "$_f" && ! -d "$_f" && "${_f##*/}" != ld.mold && ! -e "$NOMOLD/${_f##*/}" ]] && ln -s "$_f" "$NOMOLD/${_f##*/}"
        done
    done
    for verb in build check; do
        : > "$WORK/cargo.calls"
        OUT=$(PATH="$NOMOLD" bash "$TREE/packaging/steps.sh" "$verb" 2>&1); ST=$?
        check "with no mold, $verb refuses before cargo is asked anything" "1|1|" \
            "$ST|$(grep -c 'mold is not installed, and this build links with it' <<<"$OUT")|$(cat "$WORK/cargo.calls")"
    done
fi

# ── the recipe calls the steps, and nothing else ─────────────────────────────
echo
echo "packaging/arch/PKGBUILD"
# Its functions, run as makepkg runs them -- each in its own errexit shell --
# with startdir in a scratch tree whose steps.sh writes down what it is asked.
RT="$WORK/recipe"
mkdir -p "$RT/packaging/arch"
cp "$RECIPE" "$RT/packaging/arch/PKGBUILD"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> %q\n' "$WORK/steps.calls" > "$RT/packaging/steps.sh"
: > "$WORK/steps.calls"
for fn in prepare build check package; do
    (cd "$RT/packaging/arch" && startdir="$RT/packaging/arch" srcdir="$WORK/src" pkgdir="$WORK/pkgdir" \
        bash -eE -c "source ./PKGBUILD; $fn") || bad "the recipe's $fn() failed"
done
check "prepare, build, check and package call fetch, build, check and package <pkgdir>" \
    "fetch|build|check|package $WORK/pkgdir" "$(paste -sd'|' "$WORK/steps.calls")"
check "every verb it calls is one contract/steps.txt lists" "" \
    "$(cut -d' ' -f1 "$WORK/steps.calls" | while IFS= read -r v; do
        grep -vE '^#' "$ROOT/contract/steps.txt" | cut -d' ' -f1 | grep -xF "$v" >/dev/null || echo "$v"; done)"
check "depends: the binary's libraries, and nothing else" "glibc gcc-libs" "$(recipe_array depends | paste -sd' ' -)"
check "makedepends: cargo, git and mold, which steps.sh links with" "cargo git mold" \
    "$(recipe_array makedepends | paste -sd' ' -)"
check "checkdepends: curl, which asks the daemon's HTTP API, jq, which reads JSON, and python, which holds ports and lays loopback out" \
    "curl jq python" \
    "$(recipe_array checkdepends | paste -sd' ' -)"
check "licence: MIT" "MIT" "$(recipe_array license | paste -sd' ' -)"
check "and no install file: nothing runs when it lands" "" "$(sed -n 's/^install=//p' "$RECIPE")"

# ── the crate is linked with mold ────────────────────────────────────────────
echo
echo ".cargo/config.toml and tools/check.sh: mold links the crate"
MOLD_CFG="$ROOT/.cargo/config.toml"
if [[ ! -f "$MOLD_CFG" ]]; then
    bad ".cargo/config.toml is gone, and nothing links the crate with mold"
elif python3 -c 'import tomllib' 2>/dev/null; then
    check "it holds one setting: mold, as the x86_64 linker's argument" \
        '{"target": {"x86_64-unknown-linux-gnu": {"rustflags": ["-C", "link-arg=-fuse-ld=mold"]}}}' \
        "$(python3 -I -c 'import json, sys, tomllib; print(json.dumps(tomllib.load(open(sys.argv[1], "rb")), sort_keys=True))' "$MOLD_CFG" 2>&1)"
else
    skip ".cargo/config.toml as TOML not exercised: no python3 with tomllib"
fi
check "and packaging/steps.sh appends the same flag" "1" \
    "$(grep -vE '^[[:space:]]*#' "$STEPS" | grep -cxF 'MOLD_FLAG="-C link-arg=-fuse-ld=mold"')"
# tools/check.sh's crate step, read rather than run, since running it is a
# cargo build: its build and its tests each through the one array an empty
# RUSTFLAGS goes into, only where there is no ld.mold, with the counted skip.
RUST_STEP=$(sed -n '/^rust_checks() {$/,/^}$/p' "$ROOT/tools/check.sh" | grep -vE '^[[:space:]]*#')
check "tools/check.sh builds and tests through it, falling back only with no ld.mold, said as a skip" "2|1|1|1" \
    "$(grep -cE '^[[:space:]]+env "\$\{link\[@\]\}" cargo (build|test) --locked \|\| return 1$' <<<"$RUST_STEP")|$(grep -cE '^[[:space:]]+if ! command -v ld\.mold >/dev/null 2>&1; then$' <<<"$RUST_STEP")|$(grep -cE '^[[:space:]]+link=\(RUSTFLAGS=\)$' <<<"$RUST_STEP")|$(grep -cF 'skip linking the crate with mold not exercised' <<<"$RUST_STEP")"

echo
SKIPPED=""
(( SKIP > 0 )) && SKIPPED=", $SKIP not exercised"
if (( FAIL )); then
    printf '  \033[31m%d passed, %d failed%s\033[0m\n' "$PASS" "$FAIL" "$SKIPPED"
    exit 1
fi
printf '  \033[32m%d passed%s\033[0m\n' "$PASS" "$SKIPPED"
exit 0
