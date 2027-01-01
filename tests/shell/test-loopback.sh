#!/usr/bin/env bash
#
# The daemon, discover, send and share, run against each other: the protocol
# end to end, over loopback, in a network of the suite's own.
#
#   tests/shell/test-loopback.sh
#
# Runs the program in JAYOS_LOCALSEND_BIN_DIR, or target/release, or
# target/debug, the first that holds it, as tests/shell/test-cli.sh does.
#
# WHAT IT RUNS
#
# A daemon alone, started bare as JayOS's island starts it: the port it takes
# and says, `port-free` and `pgrep -f "jayos-localsend daemon"` as
# localsend-setup.sh and the doctor ask after it, `status`, and the device it
# says it is; and a daemon and `discover` closing a runtime directory of their
# own that others may write, and refusing a link, before either binds
# anything. Then two daemons on one network, which find each other by
# multicast and register with each other over HTTP, every socket each holds
# closed across an exec; `discover`, as a third device, listing both; `send`
# from one to the other, refused for a PIN, accepted and declined through the
# decision file as the island writes it, with a checksum, a file three chunks
# long, a name already taken, the PIN read from a file, and a decision that is
# a link passed over; `share`, the page, `prepare-download`, a download and
# `unshare`, against the daemon serving them, beta's debug log read for what
# it names, and a share's ids made with /dev/urandom out of reach; curl as a
# sender, offering sizes that would make the prompt small, uploading one file
# twice and naming one file twice; an announcement neither daemon can register
# with, from a stand-in listening on the group's own address, which their
# answers reach only if they are sent to the group; a burst of three hundred
# announcements, over which alpha's threads are counted; and a receive cut
# short by its sender and by its daemon, with one into a folder that is a bind
# mount. What each prints, and each file under $RUN/localsend that JayOS's
# island and doctor read, is held to contract/.
#
# A NETWORK OF ITS OWN. The daemon joins 224.0.0.167 and announces the machine
# there, and discover's subnet scan probes the networks it is on: run on the
# build machine's network, a suite would announce itself to the LAN and be
# answered by any LocalSend app on it. So everything here runs in a user,
# network, UTS and PID namespace made with unshare: a network of loopback
# alone, laid out for multicast by tests/shell/lib/net.py, from which nothing
# leaves and into which nothing outside can answer, and a PID namespace whose
# end takes every daemon with it, however the suite ends.
#
# TWO HOSTNAMES. A daemon's fingerprint is made from the hostname and the
# machine-id, and a daemon ignores an announcement carrying its own -- two
# daemons on one machine are one device to the protocol. Each device here
# runs in a UTS namespace of its own, under its own hostname, so solo, alpha,
# beta and gamma are four devices, as four machines on a LAN would be.
#
# ONE ADDRESS. All of them share one network, so all are 192.0.2.1, and they
# are told apart by port, as the protocol allows. A device on a LAN answers an
# announcement at its own address, where here every answer lands at that one
# address; so while alpha and beta run, TCP 53317 is held without listening:
# both take a port of their own and announce it, and discover's announcement,
# which names 53317, is answered by a refused connection and the UDP fallback
# rather than by a daemon registering with itself.
#
# WHAT IT CANNOT SAY: how another LocalSend implementation answers, a real
# LAN's multicast, a device with an address of its own, an https peer -- the
# crate's tests hold the client to a rustls server of their own -- or a page
# opened by a browser rather than curl. docs/LOCALSEND.md says which of those
# stand on reading the protocol.
#
# Exit 0 when every case passes, or when no namespace can be made here, which
# is one counted skip: makepkg's chroot and some CI runners forbid them, and a
# machine that cannot make one is not a machine with findings. 1 when a case
# fails; 2 when the suite could not run -- no binary, or a tool it needs.

set -uo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ -n "${JAYOS_LOCALSEND_BIN_DIR:-}" ]]; then
    DIR=$JAYOS_LOCALSEND_BIN_DIR
elif [[ -x "$SRC/target/release/jayos-localsend" ]]; then
    DIR="$SRC/target/release"
else
    DIR="$SRC/target/debug"
fi
BIN="$DIR/jayos-localsend"
NET="$SRC/tests/shell/lib/net.py"
CONTRACT="$SRC/contract"

if [[ ! -x "$BIN" ]]; then
    echo "  no jayos-localsend in $DIR: run cargo build, or set JAYOS_LOCALSEND_BIN_DIR" >&2
    exit 2
fi
for tool in curl jq python3 unshare sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        # curl, jq and python are the recipes' checkdepends; unshare is
        # util-linux's and sha256sum coreutils', both in base.
        echo "  test-loopback not exercised: $tool is not installed" >&2
        exit 2
    fi
done
for f in "$NET" "$CONTRACT/status-keys.txt" "$CONTRACT/peer-keys.txt" "$CONTRACT/peers-keys.txt" \
         "$CONTRACT/state-keys.txt" "$CONTRACT/states.txt" "$CONTRACT/port-keys.txt" "$CONTRACT/share-keys.txt" \
         "$CONTRACT/offer-keys.txt" "$CONTRACT/reply-keys.txt" "$CONTRACT/network.txt"; do
    [[ -r "$f" ]] || { echo "  test-loopback not exercised: cannot read ${f#"$SRC"/}" >&2; exit 2; }
done

# The suite runs itself again inside the namespaces; everything below the
# test of --inside runs there.
NS=(unshare --user --map-root-user --net --uts --pid --fork --mount-proc)
if [[ "${1:-}" != --inside ]]; then
    if ! why=$("${NS[@]}" true 2>&1); then
        printf '\n  skip the daemons on loopback not exercised: no user, network, UTS and PID namespace can be made here (%s)\n' \
            "$(head -n 1 <<<"$why")"
        printf '\n  \033[32m0 passed, 1 not exercised\033[0m\n'
        exit 0
    fi
    JAYOS_LOCALSEND_BIN_DIR="$DIR" exec "${NS[@]}" bash "$SRC/tests/shell/test-loopback.sh" --inside
fi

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
summary() {
    local skipped=""
    echo
    (( SKIP > 0 )) && skipped=", $SKIP not exercised"
    if (( FAIL > 0 )); then
        printf '  \033[31m%d passed, %d failed%s\033[0m\n' "$PASS" "$FAIL" "$skipped"
        exit 1
    fi
    printf '  \033[32m%d passed%s\033[0m\n' "$PASS" "$skipped"
    exit 0
}

WORK="$(mktemp -d "${TMPDIR:-/tmp}/jayos-localsend-loopback.XXXXXX")" || exit 2
DAEMONS=()
cleanup() {
    local pid
    for pid in ${DAEMONS[@]+"${DAEMONS[@]}"}; do kill "$pid" 2>/dev/null; done
    for pid in ${DAEMONS[@]+"${DAEMONS[@]}"}; do wait "$pid" 2>/dev/null; done
    rm -rf "${WORK:?}"
}
trap cleanup EXIT

# A contract list's entries, its # header and blank lines dropped, on one line.
listed() { grep -vE '^[[:space:]]*(#|$)' "$1" | paste -sd' ' -; }
# The keys of the JSON object in a file (or at the jq path given), in the
# order they were written.
keys_of() { jq -r "${2:-.} | keys_unsorted[]" "$1" 2>/dev/null | paste -sd' ' -; }
# The keys of a JSON object that a contract list does not name.
unlisted_keys() { # unlisted_keys <list> <file> [jq path]
    comm -23 <(jq -r "${3:-.} | keys_unsorted[]" "$2" 2>/dev/null | LC_ALL=C sort -u) \
        <(grep -vE '^[[:space:]]*(#|$)' "$1" | LC_ALL=C sort -u) | paste -sd' ' -
}
docs() { jq -s 'length' "$1" 2>/dev/null || echo "not JSON"; }
present() { if [[ -e "$1" ]]; then echo present; else echo absent; fi; }
# until_true <tenths of a second> <command...>
until_true() {
    local n
    for ((n = 0; n < $1; n++)); do
        "${@:2}" && return 0
        sleep 0.1
    done
    return 1
}

echo
echo "the network: loopback alone, laid out for multicast"
if ! why=$(python3 -I "$NET" loopback 2>&1); then
    skip "the daemons on loopback not exercised: loopback could not be laid out for multicast ($why)"
    summary
fi
check "lo carries 224.0.0.0/4, and nothing else leaves this network" "lo" \
    "$(awk 'NR > 1 && $2 == "000000E0" { print $1 }' /proc/net/route)"

# prefix <device>: in PREFIX, the words that run a command as that device --
# in a UTS namespace of its own under the device's name, with its own home,
# runtime directory and config root, and nothing else of the environment: no
# proxy, which the program's HTTP client would send a peer's request through.
#
# Words, not a function that runs them: a function put in the background is a
# subshell, and $! its pid, not the program's, so a daemon started that way
# is one the suite cannot stop or find. unshare, bash and env each exec the
# next, so the pid $! names is the program's own.
#
# The hostname through sethostname(2), which python3's socket module makes:
# the kernel lets that call through for root in the user namespace that owns
# the UTS namespace, and lets a write to /proc/sys/kernel/hostname through
# for the machine's own root alone. Run by anybody else, that write was
# refused, and no daemon started. python3 runs as a child and exits, so the
# chain of execs is unbroken.
prefix() {
    local device=$1
    PREFIX=(unshare --uts -- bash -c 'python3 -c "import socket, sys; socket.sethostname(sys.argv[1])" "$1" && shift && exec "$@"' _ "$device"
            env -i PATH="$PATH" HOME="$WORK/$device/home" XDG_RUNTIME_DIR="$WORK/$device/run"
            XDG_CONFIG_HOME="$WORK/$device/config")
    case $device in
        alpha) PREFIX+=(LOCALSEND_DIR="$WORK/alpha/received") ;;
        beta)  PREFIX+=(LOCALSEND_PIN=2468 LOCALSEND_DEBUG=) ;;
    esac
}
run_as() { # run_as <device> <args...>: stdout to $WORK/out, stderr to $WORK/err, the status echoed
    prefix "$1"
    "${PREFIX[@]}" "$BIN" "${@:2}" >"$WORK/out" 2>"$WORK/err"
    echo $?
}
declare -A PID_OF=()
start() { # start <device> [options...]: its daemon, in the background
    prefix "$1"
    "${PREFIX[@]}" "$BIN" daemon "${@:2}" >"$WORK/$1/daemon.out" 2>"$WORK/$1/daemon.err" &
    DAEMONS+=("$!")
    PID_OF[$1]=$!
}
stop() { kill "${PID_OF[$1]}" 2>/dev/null; wait "${PID_OF[$1]}" 2>/dev/null; }
run_dir() { printf '%s/%s/run/quickshell/localsend' "$WORK" "$1"; }
http() { # http <url> [curl options...]: the body to $WORK/body, the head to $WORK/head, the status echoed
    curl -s --noproxy '*' --max-time 10 -o "$WORK/body" -D "$WORK/head" -w '%{http_code}' "$@"
}

for device in solo alpha beta gamma; do
    mkdir -p "$WORK/$device/home" "$WORK/$device/run" "$WORK/$device/config/quickshell"
    printf '{}\n' > "$WORK/$device/config/quickshell/settings.json"
done
# beta's received files go where its settings say, ~ and all, as the
# settings page's text box is written; alpha's where LOCALSEND_DIR says.
printf '{"localsendDir": "~/inbox"}\n' > "$WORK/beta/config/quickshell/settings.json"
INBOX="$WORK/beta/home/inbox"
RECEIVED="$WORK/alpha/received"

# A device's fingerprint as the program makes it: the hostname, and the first
# machine-id file that reads, trimmed.
MID=""
for f in /etc/machine-id /var/lib/dbus/machine-id; do
    if [[ -r "$f" ]]; then
        MID=$(cat "$f")
        MID="${MID#"${MID%%[![:space:]]*}"}"
        MID="${MID%"${MID##*[![:space:]]}"}"
        break
    fi
done
fingerprint() { printf 'localsend:%s:%s' "$1" "$MID" | sha256sum | cut -d' ' -f1; }
FA=$(fingerprint alpha)
FB=$(fingerprint beta)
FG=$(fingerprint gamma)
DEFAULT=$(sed -n 's/^port //p' "$CONTRACT/network.txt")

echo
echo "a daemon alone, started bare as JayOS's island starts it"
start solo
SOLO="$(run_dir solo)"
if until_true 50 test -s "$SOLO/port.json"; then
    check "it takes $DEFAULT, network.txt's port, and says so in port.json" "{\"port\":$DEFAULT}" "$(jq -c . "$SOLO/port.json")"
    check "port.json's keys are port-keys.txt's" "$(listed "$CONTRACT/port-keys.txt")" "$(keys_of "$SOLO/port.json")"
    sleep 0.3
    check "and it is still running, having joined the group" "running" \
        "$(kill -0 "${PID_OF[solo]}" 2>/dev/null && echo running || { echo stopped; cat "$WORK/solo/daemon.out" "$WORK/solo/daemon.err"; })"
    ST=$(run_as solo port-free "$DEFAULT")
    check "port-free $DEFAULT, asked as localsend-setup.sh asks it: exit 1, the daemon holds it, and nothing printed" "1|" \
        "$ST|$(cat "$WORK/out")"
    if command -v pgrep >/dev/null 2>&1; then
        check "pgrep -f \"jayos-localsend daemon\", as the setup and the doctor ask, finds it and nothing else" \
            "${PID_OF[solo]}" "$(pgrep -f "jayos-localsend daemon" | paste -sd' ' -)"
    else
        skip "the daemon found by its command line not exercised: pgrep (procps-ng) is not installed"
    fi
    ST=$(run_as solo status)
    check "status says its port, no peers, no transfer and no share, in status-keys.txt's order" \
        "0|$DEFAULT|[]|{}|null|$(listed "$CONTRACT/status-keys.txt")" \
        "$ST|$(jq -c .port "$WORK/out")|$(jq -c .peers "$WORK/out")|$(jq -c .state "$WORK/out")|$(jq -c .share "$WORK/out")|$(keys_of "$WORK/out")"
    ST=$(http "http://127.0.0.1:$DEFAULT/api/localsend/v2/info")
    check "and it says it is solo, by the fingerprint its hostname and machine-id make, offering no download" \
        "200|solo|$(fingerprint solo)|$DEFAULT|false" \
        "$ST|$(jq -r .alias "$WORK/body")|$(jq -r .fingerprint "$WORK/body")|$(jq -r .port "$WORK/body")|$(jq -r .download "$WORK/body")"
    stop solo
    ST=$(run_as solo port-free "$DEFAULT")
    check "once it stops, port-free $DEFAULT: exit 0, even with the last connection's TIME_WAIT" "0|" "$ST|$(cat "$WORK/out")"
else
    bad "a daemon started bare wrote no port.json: $(head -c 300 "$WORK/solo/daemon.err")"
    stop solo
fi

echo
echo "a daemon started before there is a network"
# In a network namespace of its own with its loopback still down, as a login
# finds the machine before Wi-Fi is up. The group cannot be joined; the
# daemon has to be there when it can.
prefix solo
unshare --net -- "${PREFIX[@]}" "$BIN" daemon --interval 1 --no-scan >"$WORK/offline.out" 2>"$WORK/offline.err" &
DAEMONS+=("$!")
OFFLINE=$!
if ! command -v nsenter >/dev/null 2>&1; then
    skip "a daemon started before there is a network not exercised: nsenter (util-linux) is not installed"
elif until_true 50 grep -qs 'no network to find other devices on yet' "$WORK/offline.err"; then
    inside=(nsenter --net="/proc/$OFFLINE/ns/net" --)
    sleep 4
    check "with no network it says so once, tries again and goes on running" "running|1" \
        "$(kill -0 "$OFFLINE" 2>/dev/null && echo running || echo stopped)|$(grep -c 'no network' "$WORK/offline.err")"
    "${inside[@]}" python3 -I "$NET" loopback
    check "its HTTP server answering all along" "solo" \
        "$("${inside[@]}" curl -s --noproxy '*' --max-time 5 "http://127.0.0.1:$DEFAULT/api/localsend/v2/info" | jq -r .alias)"
    found_offline() {
        prefix gamma
        "${inside[@]}" "${PREFIX[@]}" "$BIN" discover --no-scan --timeout 2 2>/dev/null \
            | jq -e --arg f "$(fingerprint solo)" 'any(.fingerprint == $f)' >/dev/null
    }
    check "and once there is a network, another device finds it" "found" \
        "$(until_true 5 found_offline && echo found || { echo "not found"; cat "$WORK/offline.err"; })"
else
    bad "a daemon with no network did not say so: $(head -c 300 "$WORK/offline.err")"
fi
kill "$OFFLINE" 2>/dev/null
wait "$OFFLINE" 2>/dev/null
# discover has no later to wait for.
prefix gamma
unshare --net -- "${PREFIX[@]}" "$BIN" discover --no-scan --timeout 1 >"$WORK/out" 2>/dev/null
ST=$?
check "discover with no network: exit 1, saying so" "1|1" \
    "$ST|$(jq -r .error "$WORK/out" | grep -c '^could not join the discovery group: ')"

echo
echo "a daemon and discover, over a runtime directory open to others, and over a link"
# QS_RUN_LOCALSEND naming a directory of this account's own that others may
# write, as an earlier version made it under a umask of 002: each makes it
# 0700, says so once on stderr, and goes on. Naming a link, each refuses
# before it binds or joins anything. Under a timeout, so that one which did
# not refuse ends rather than holds the suite.
OPEN_RUN="$WORK/open-run"
mkdir "$OPEN_RUN" && chmod 777 "$OPEN_RUN"
closed_line() { printf 'jayos-localsend: the runtime directory %s was open to other accounts (mode %s), so it was made 0700' "$OPEN_RUN" "$1"; }
prefix solo
"${PREFIX[@]}" QS_RUN_LOCALSEND="$OPEN_RUN" "$BIN" daemon --no-scan >"$WORK/open.out" 2>"$WORK/open.err" &
DAEMONS+=("$!")
OPEN_DAEMON=$!
if until_true 50 test -s "$OPEN_RUN/port.json"; then
    check "a daemon over its own directory at 777: made 0700, said once, and listening, its port written there" \
        "700|1|$DEFAULT" \
        "$(stat -c %a "$OPEN_RUN")|$(grep -cxF "$(closed_line 0777)" "$WORK/open.err")|$(jq -r .port "$OPEN_RUN/port.json")"
else
    bad "a daemon over its own directory at 777 wrote no port.json: $(head -c 300 "$WORK/open.err")"
fi
kill "$OPEN_DAEMON" 2>/dev/null
wait "$OPEN_DAEMON" 2>/dev/null
chmod 770 "$OPEN_RUN"
prefix solo
timeout 10 "${PREFIX[@]}" QS_RUN_LOCALSEND="$OPEN_RUN" "$BIN" discover --no-scan --timeout 1 >"$WORK/out" 2>"$WORK/err"
ST=$?
check "discover over it at 770: made 0700, said once, and a list printed" "0|700|1|array" \
    "$ST|$(stat -c %a "$OPEN_RUN")|$(grep -cxF "$(closed_line 0770)" "$WORK/err")|$(jq -r type "$WORK/out" 2>/dev/null)"

chmod 777 "$OPEN_RUN"
ln -s "$OPEN_RUN" "$WORK/linked-run"
for verb in daemon discover; do
    prefix solo
    timeout 10 "${PREFIX[@]}" QS_RUN_LOCALSEND="$WORK/linked-run" "$BIN" "$verb" --no-scan >"$WORK/out" 2>"$WORK/err"
    ST=$?
    check "$verb over a link: exit 1 at once, one envelope, saying so, and what it leads to left open" "1|1|1|777" \
        "$ST|$(docs "$WORK/out")|$(jq -r .error "$WORK/out" | grep -c "^the runtime directory $WORK/linked-run is a link, not a directory")|$(stat -c %a "$OPEN_RUN")"
done
ST=$(run_as solo port-free "$DEFAULT")
check "having bound nothing" "0" "$ST"

echo
echo "two daemons on one network, each finding the other"
python3 -I "$NET" hold "$DEFAULT" > "$WORK/held" 2>"$WORK/held.err" &
DAEMONS+=("$!")
if ! until_true 50 test -s "$WORK/held"; then
    bad "$DEFAULT could not be held for the two daemons: $(cat "$WORK/held.err")"
    summary
fi
start alpha --interval 1
start beta --interval 1
A="$(run_dir alpha)"
B="$(run_dir beta)"
if ! until_true 50 test -s "$A/port.json" || ! until_true 50 test -s "$B/port.json"; then
    bad "the two daemons did not both start: $(head -c 300 "$WORK/alpha/daemon.err") $(head -c 300 "$WORK/beta/daemon.err")"
    summary
fi
PA=$(jq -r .port "$A/port.json")
PB=$(jq -r .port "$B/port.json")
check "with $DEFAULT held, each takes a port of its own" "yes|yes|yes" \
    "$( ((PA != DEFAULT)) && echo yes)|$( ((PB != DEFAULT)) && echo yes)|$( ((PA != PB)) && echo yes)"
check "and says so on stderr" "port $DEFAULT is in use, so listening on $PA instead" "$(head -n 1 "$WORK/alpha/daemon.err")"

found() { # found <run dir> <fingerprint>: whether that peers.json lists it
    jq -e --arg f "$2" '.peers | any(.fingerprint == $f)' "$1/peers.json" >/dev/null 2>&1
}
if until_true 100 found "$A" "$FB" && until_true 100 found "$B" "$FA"; then
    pass "alpha lists beta and beta lists alpha, each by the fingerprint its hostname and machine-id make"
else
    bad "the two daemons did not find each other: $(cat "$A/peers.json" "$B/peers.json" 2>&1 | head -c 600)"
fi
check "peers.json's keys are peers-keys.txt's" "$(listed "$CONTRACT/peers-keys.txt")" "$(keys_of "$A/peers.json")"

# Every socket a daemon holds is closed across an exec: O_CLOEXEC, 02000000
# in the octal flags /proc gives each descriptor. The group's socket is made
# through libc, where std makes the rest with it.
sockets_open_across_exec() { # sockets_open_across_exec <pid>: "N|fd:flags ..." of its sockets
    local fd flags n=0 open=""
    for fd in /proc/"$1"/fd/*; do
        [[ "$(readlink "$fd" 2>/dev/null)" == socket:* ]] || continue
        n=$((n + 1))
        flags=$(sed -n 's/^flags:[[:space:]]*//p' "/proc/$1/fdinfo/${fd##*/}" 2>/dev/null)
        (( 8#${flags:-0} & 8#2000000 )) || open+="${fd##*/}:${flags:-?} "
    done
    printf '%s|%s' "$n" "$open"
}
HELD=$(sockets_open_across_exec "${PID_OF[alpha]}")
check "every socket alpha holds, its listener and the group's among them, is closed across an exec" \
    "yes|" "$( (( ${HELD%%|*} >= 3 )) && echo yes || echo "no, ${HELD%%|*} sockets")|${HELD#*|}"
jq --arg f "$FB" '.peers[] | select(.fingerprint == $f)' "$A/peers.json" > "$WORK/beta-seen" 2>/dev/null
check "and a peer's keys are peer-keys.txt's, in its order" "$(listed "$CONTRACT/peer-keys.txt")" "$(keys_of "$WORK/beta-seen")"
check "beta, as alpha has it: its name, the network's address, its own port, plain http, a desktop" \
    "beta|192.0.2.1|$PB|http|desktop|Linux|false" \
    "$(jq -r '[.alias, .address, .port, .protocol, .deviceType, .deviceModel, .download] | map(tostring) | join("|")' "$WORK/beta-seen")"
check "seen within the last minute, by this machine's clock" "yes" \
    "$( (( $(jq -r .seen "$WORK/beta-seen") >= $(date +%s) - 60 )) && echo yes)"
ST=$(run_as alpha status)
check "status, as alpha: its port, beta among its peers, no transfer" "0|$PA|true|{}" \
    "$ST|$(jq -c .port "$WORK/out")|$(jq --arg f "$FB" '.peers | any(.fingerprint == $f)' "$WORK/out")|$(jq -c .state "$WORK/out")"

echo
echo "discover, as a third device on the network"
ST=$(run_as gamma discover --no-scan)
check "exit 0, and one JSON document, a list" "0|1|array" "$ST|$(docs "$WORK/out")|$(jq -r type "$WORK/out")"
check "naming alpha and beta at their ports, and not itself" "$PA|$PB|0" \
    "$(jq --arg f "$FA" '.[] | select(.fingerprint == $f) | .port' "$WORK/out")|$(jq --arg f "$FB" '.[] | select(.fingerprint == $f) | .port' "$WORK/out")|$(jq --arg f "$FG" '[.[] | select(.fingerprint == $f)] | length' "$WORK/out")"
check "each peer with peer-keys.txt's keys, in its order" "$(listed "$CONTRACT/peer-keys.txt")" \
    "$(jq -r '.[] | keys_unsorted | join(" ")' "$WORK/out" | sort -u | paste -sd'|' -)"
check "and it wrote what it found to its own peers.json, which send reads" "yes|yes" \
    "$(found "$(run_dir gamma)" "$FA" && echo yes)|$(found "$(run_dir gamma)" "$FB" && echo yes)"

echo
echo "send, from alpha to beta, beta asking a PIN"
printf 'hello, beta\n' > "$WORK/note.txt"
head -c $((3 * 262144 + 17)) /dev/urandom > "$WORK/big.bin"
NOTE_SIZE=$(stat -c %s "$WORK/note.txt")
BIG_SIZE=$(stat -c %s "$WORK/big.bin")

ST=$(run_as alpha send "$FB" "$WORK/note.txt")
check "with no PIN: exit 1, one envelope, saying a PIN is required" \
    '1|1|{"error":"a PIN is required, or the PIN was wrong","ok":false}' "$ST|$(docs "$WORK/out")|$(jq -c . "$WORK/out")"
check "beta wrote nothing for the island: its state.json is absent" "absent" "$(present "$B/state.json")"
check "and alpha's state says the send failed, to beta, and why" "failed|beta|a PIN is required, or the PIN was wrong" \
    "$(jq -r '[.state, .peer, .error] | join("|")' "$A/state.json" 2>/dev/null)"

# send_to <from> <fingerprint> <answer> <args...>: a send in the background,
# answered as the island answers it -- the word, written into the receiver's
# decision file -- once the receiver's state.json says pending. The pending
# state is kept in $WORK/pending; the send's status, stdout and stderr in
# $WORK/send.status, .out and .err.
send_to() {
    local from=$1 to=$2 answer=$3 into sender
    shift 3
    case $from in alpha) into=$B ;; beta) into=$A ;; esac
    rm -f "$into/state.json" "$WORK/pending"
    prefix "$from"
    "${PREFIX[@]}" "$BIN" send "$to" "$@" >"$WORK/send.out" 2>"$WORK/send.err" &
    sender=$!
    if until_true 100 grep -qs '"state": "pending"' "$into/state.json"; then
        cp "$into/state.json" "$WORK/pending"
        printf '%s' "$answer" > "$into/decision"
    fi
    wait "$sender"
    echo $? > "$WORK/send.status"
}

send_to alpha "$FB" accept "$WORK/note.txt" "$WORK/big.bin" --pin 2468 --checksum
if [[ -s "$WORK/pending" ]]; then
    check "beta asks: pending, from alpha, the first file's name, two files and their bytes" \
        "pending|alpha|note.txt|2|$((NOTE_SIZE + BIG_SIZE))" \
        "$(jq -r '[.state, .peer, .file, .count, .bytes] | map(tostring) | join("|")' "$WORK/pending")"
    check "every key of it one state-keys.txt names, and stamped with when" "|yes" \
        "$(unlisted_keys "$CONTRACT/state-keys.txt" "$WORK/pending")|$( (( $(jq -r .updated "$WORK/pending") >= $(date +%s) - 60 )) && echo yes)"
else
    bad "beta never asked: its state.json did not say pending"
fi
check "accepted: the send exits 0 with one envelope saying two files went to beta" \
    '0|{"message":"sent 2 file(s) to beta","ok":true}' "$(cat "$WORK/send.status")|$(cat "$WORK/send.out")"
check "and both files are in beta's inbox, from its settings' ~/inbox, byte for byte" "same|same" \
    "$(cmp -s "$WORK/note.txt" "$INBOX/note.txt" && echo same)|$(cmp -s "$WORK/big.bin" "$INBOX/big.bin" && echo same)"
# The receiver answers the last upload before it records the transfer, so
# its state is waited for rather than read once.
if until_true 50 grep -qs '"state": "received"' "$B/state.json"; then
    check "beta's state says received, from alpha, two files, and where they went, naming neither" "received|alpha|2|$INBOX|no" \
        "$(jq -r '[.state, .peer, .total, .dir, (if has("file") then "yes" else "no" end)] | map(tostring) | join("|")' "$B/state.json")"
else
    bad "beta's state never said received: $(cat "$B/state.json" 2>&1)"
fi
check "the answer was taken: beta's decision file is gone" "absent" "$(present "$B/decision")"
check "alpha's state says sent, to beta, two files" "sent|beta|2" "$(jq -r '[.state, .peer, .total] | map(tostring) | join("|")' "$A/state.json")"
check "and alpha's session, which cancel would end, is gone with the transfer" "absent" "$(present "$A/session")"

send_to alpha "$FB" accept "$WORK/note.txt" --pin 2468
check "the same file again: sent, and kept beside the first under the next free name" "0|same" \
    "$(cat "$WORK/send.status")|$(cmp -s "$WORK/note.txt" "$INBOX/note (1).txt" && echo same)"
until_true 50 grep -qs '"state": "received"' "$B/state.json"
check "and beta's state names that one file as it really is, in the directory it names" "received|1|$INBOX|note (1).txt" \
    "$(jq -r '[.state, .total, .dir, .file] | map(tostring) | join("|")' "$B/state.json")"

# The PIN from a file of alpha's own, which no other account can read, where
# --pin's is in argv for every account to.
printf '2468\n' > "$WORK/pin"
chmod 600 "$WORK/pin"
send_to alpha "$FB" accept "$WORK/note.txt" --pin-file "$WORK/pin"
check "with --pin-file, a file holding beta's PIN: sent, and kept under the next name again" "0|same" \
    "$(cat "$WORK/send.status")|$(cmp -s "$WORK/note.txt" "$INBOX/note (2).txt" && echo same)"

send_to alpha "$FB" decline "$WORK/note.txt" --pin 2468
check "declined: the send exits 1, saying so" '1|{"error":"the peer declined the transfer","ok":false}' \
    "$(cat "$WORK/send.status")|$(cat "$WORK/send.out")"
check "beta's state says declined, from alpha" "declined|alpha" "$(jq -r '[.state, .peer] | join("|")' "$B/state.json" 2>/dev/null)"
check "and nothing more is in its inbox" "big.bin|note (1).txt|note (2).txt|note.txt" "$(cd "$INBOX" && ls | paste -sd'|' -)"

# A decision that is a link is no answer of the island's, though it leads to
# an accept: beta passes over it, says so once, and waits on for the island's
# own -- here a decline. Followed, it would have taken the transfer at once.
printf 'accept' > "$WORK/accept-elsewhere"
rm -f "${B:?}/state.json"
prefix alpha
"${PREFIX[@]}" "$BIN" send "$FB" "$WORK/note.txt" --pin 2468 >"$WORK/send.out" 2>"$WORK/send.err" &
SENDER=$!
WAITED=""
if until_true 100 grep -qs '"state": "pending"' "$B/state.json"; then
    ln -s "$WORK/accept-elsewhere" "$B/decision"
    sleep 1
    WAITED=$(jq -r .state "$B/state.json" 2>/dev/null)
    rm -f "${B:?}/decision"
    printf 'decline' > "$B/decision"
fi
wait "$SENDER"
ST=$?
check "a decision that is a link to an accept: passed over, said, and the prompt waits on for the island's" \
    "pending|1|1" \
    "$WAITED|$ST|$(grep -cxF "warning: ignoring $B/decision: it is a link, and nothing in the runtime directory is read through one" "$WORK/beta/daemon.err")"

send_to beta "$FA" accept "$WORK/note.txt"
check "from beta to alpha, which asks no PIN: sent, into alpha's LOCALSEND_DIR" \
    '0|{"message":"sent 1 file(s) to alpha","ok":true}|same' \
    "$(cat "$WORK/send.status")|$(cat "$WORK/send.out")|$(cmp -s "$WORK/note.txt" "$RECEIVED/note.txt" && echo same)"
check "every state the island was shown is one states.txt lists" "" \
    "$(for f in "$A/state.json" "$B/state.json"; do jq -r .state "$f"; done | grep -vxF -f <(grep -vE '^[[:space:]]*(#|$)' "$CONTRACT/states.txt"))"

echo
echo "a sender whose sizes would make the prompt small"
# One file at i64's largest size, and one at its negative plus twelve: summed
# as they came, the prompt said twelve bytes, and the first file could then
# be sent as large as its size allowed. Declined once it is read.
OFFER='{"info":{"alias":"curl","fingerprint":"curl"},"files":{"f1":{"id":"f1","fileName":"huge.bin","size":9223372036854775807},"f2":{"id":"f2","fileName":"less.bin","size":-9223372036854775795}}}'
rm -f "$A/state.json" "$WORK/pending"
curl -s --noproxy '*' --max-time 30 -o /dev/null -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' --data "$OFFER" \
    "http://127.0.0.1:$PA/api/localsend/v2/prepare-upload" > "$WORK/offered.status" &
OFFERING=$!
if until_true 100 grep -qs '"state": "pending"' "$A/state.json"; then
    cp "$A/state.json" "$WORK/pending"
    printf 'decline' > "$A/decision"
fi
wait "$OFFERING"
check "the prompt names the bytes no file may exceed, and the offer is declined" "9223372036854775807|403" \
    "$(jq -r .bytes "$WORK/pending" 2>/dev/null)|$(cat "$WORK/offered.status")"

echo
echo "an accepted sender, uploading one file twice"
# curl as the sender, so a file can be sent again: alpha is offered two files,
# accepts through its decision file, and is then sent the first one twice.
# A token is good for one upload of its file, so the second is refused and
# nothing more lands; without that, every repeat was kept beside the last.
OFFER='{"info":{"alias":"curl","version":"2.1","deviceModel":"Linux","deviceType":"desktop","fingerprint":"curl","port":53317,"protocol":"http","download":false},"files":{"f1":{"id":"f1","fileName":"twice.txt","size":5,"fileType":"text/plain"},"f2":{"id":"f2","fileName":"other.txt","size":5,"fileType":"text/plain"}}}'
rm -f "$A/state.json"
curl -s --noproxy '*' --max-time 30 -o "$WORK/granted" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' --data "$OFFER" \
    "http://127.0.0.1:$PA/api/localsend/v2/prepare-upload" > "$WORK/granted.status" &
OFFERING=$!
until_true 100 grep -qs '"state": "pending"' "$A/state.json" && printf 'accept' > "$A/decision"
wait "$OFFERING"
SID=$(jq -r .sessionId "$WORK/granted" 2>/dev/null)
upload() { # upload <file id>: five bytes, as the file the offer named
    http "http://127.0.0.1:$PA/api/localsend/v2/upload?sessionId=$SID&fileId=$1&token=$(jq -r ".files.$1" "$WORK/granted")" \
        -X POST -H 'Content-Type: application/octet-stream' --data-binary hello
}
check "alpha grants a session with a token for each file" "200|f1 f2" \
    "$(cat "$WORK/granted.status")|$(keys_of "$WORK/granted" .files)"
ST=$(upload f1)
check "the first file's upload: 200, and it is in alpha's LOCALSEND_DIR" "200|hello" "$ST|$(cat "$RECEIVED/twice.txt" 2>&1)"
ST=$(upload f1)
check "the same file again, with its token: 403, as LocalSend answers it, and no second copy" \
    '403|{"message":"Invalid token or IP address"}|twice.txt' \
    "$ST|$(jq -c . "$WORK/body")|$(cd "$RECEIVED" && ls twice* | paste -sd'|' -)"
ST=$(upload f2)
check "the other file still arrives, and with it the transfer" "200|received|2" \
    "$ST|$(until_true 50 grep -qs '"state": "received"' "$A/state.json"; jq -r '[.state, .total] | map(tostring) | join("|")' "$A/state.json")"

echo
echo "a sender naming one file twice"
# One id twice in files was two files under one id: the session granted for
# them could never complete, and held receiving shut to every other sender
# until it was left idle for five minutes. It is a body that cannot be read.
OFFER='{"info":{"alias":"curl","fingerprint":"curl"},"files":{"f1":{"id":"f1","fileName":"once.txt","size":5},"f1":{"id":"f1","fileName":"twice.txt","size":5}}}'
ST=$(http "http://127.0.0.1:$PA/api/localsend/v2/prepare-upload" -X POST -H 'Content-Type: application/json' --data "$OFFER")
check "400, Invalid body, at once, and nothing asked: alpha's state still says received" \
    '400|{"message":"Invalid body"}|received' "$ST|$(jq -c . "$WORK/body")|$(jq -r .state "$A/state.json")"

echo
echo "share, from beta to a browser, behind beta's PIN"
ST=$(run_as beta share "$WORK/big.bin")
check "share: exit 0, one document, in offer-keys.txt's order" "0|1|$(listed "$CONTRACT/offer-keys.txt")" \
    "$ST|$(docs "$WORK/out")|$(keys_of "$WORK/out")"
check "naming the file, asking the PIN beta receives with, and no address, loopback being all there is" \
    '["big.bin"]|true|[]' "$(jq -c .files "$WORK/out")|$(jq -c .pin "$WORK/out")|$(jq -c .urls "$WORK/out")"
SUMMARY=$(jq -c . "$WORK/out")
check "share.json's keys are share-keys.txt's, in its order" "$(listed "$CONTRACT/share-keys.txt")" "$(keys_of "$B/share.json")"
check "and share.json, where a share's own PIN is kept, and state.json are their owner's alone" "600|600" \
    "$(stat -c %a "$B/share.json")|$(stat -c %a "$B/state.json")"
ST=$(run_as beta status)
check "status carries the same as its share" "0|$SUMMARY" "$ST|$(jq -c .share "$WORK/out")"
ST=$(http "http://127.0.0.1:$PB/api/localsend/v2/info")
check "and beta now offers the download API" "200|true" "$ST|$(jq -r .download "$WORK/body")"

ST=$(http "http://127.0.0.1:$PB/")
check "the page asks for the PIN, in a form" "401|1" "$ST|$(grep -c '<form method="post" action="/">' "$WORK/body")"
ST=$(http "http://127.0.0.1:$PB/" --data 'pin=0000')
check "a wrong one is said to be wrong" "401|1" "$ST|$(grep -c 'That PIN is not the one this share asks for.' "$WORK/body")"
ST=$(http "http://127.0.0.1:$PB/" --data 'pin=2468')
check "the right one lists the file, its link carrying a session" "200|1" \
    "$ST|$(grep -cE 'href="/api/localsend/v2/download\?sessionId=[0-9a-f-]{36}&amp;fileId=[0-9a-f-]{36}" download>big.bin</a>' "$WORK/body")"
ST=$(http "http://127.0.0.1:$PB/api/localsend/v2/prepare-download" -X POST)
check "prepare-download with no PIN: 401, PIN required" '401|{"message":"PIN required"}' "$ST|$(jq -c . "$WORK/body")"
ST=$(http "http://127.0.0.1:$PB/api/localsend/v2/prepare-download?pin=2468" -X POST)
SESSION=$(jq -r .sessionId "$WORK/body")
FILE_ID=$(jq -r '.files | keys_unsorted[0]' "$WORK/body")
check "with it: the file on offer, its size, and beta as the device" "200|big.bin|$BIG_SIZE|beta|true" \
    "$ST|$(jq -r ".files[\"$FILE_ID\"].fileName" "$WORK/body")|$(jq -r ".files[\"$FILE_ID\"].size" "$WORK/body")|$(jq -r .info.alias "$WORK/body")|$(jq -r .info.download "$WORK/body")"
ST=$(http "http://127.0.0.1:$PB/api/localsend/v2/download?sessionId=$SESSION&fileId=$FILE_ID")
check "and the download is the file, byte for byte, as an attachment named for it" "200|same|1" \
    "$ST|$(cmp -s "$WORK/body" "$WORK/big.bin" && echo same)|$(grep -c 'Content-Disposition: attachment; filename="big.bin"' "$WORK/head")"

check "beta's debug log names each request by its path, never by its PIN, token or session" "yes|0" \
    "$(grep -qs ' POST /api/localsend/v2/prepare-download$' "$WORK/beta/daemon.err" && echo yes)|$(grep -cE 'pin=|token=|sessionId=' "$WORK/beta/daemon.err")"

ST=$(run_as beta unshare)
check "unshare: exit 0, said, and share.json gone" '0|{"message":"stopped sharing","ok":true}|absent' \
    "$ST|$(cat "$WORK/out")|$(present "$B/share.json")"
ST=$(http "http://127.0.0.1:$PB/api/localsend/v2/download?sessionId=$SESSION&fileId=$FILE_ID")
check "after which the session reaches nothing" "403" "$ST"
ST=$(http "http://127.0.0.1:$PB/")
check "the page says nothing is shared" "404|1" "$ST|$(grep -c 'Nothing is shared from this computer right now.' "$WORK/body")"
ST=$(http "http://127.0.0.1:$PB/api/localsend/v2/info")
check "and beta no longer offers the download API" "200|false" "$ST|$(jq -r .download "$WORK/body")"

# getrandom(2) needs no file: with /dev/urandom reading nothing, in a mount
# namespace of the command's own, a share's ids are made all the same, and
# nothing is said of weaker ones, which a clock made where it could not be
# read.
if unshare --mount -- sh -c 'mount --bind /dev/null /dev/urandom' 2>/dev/null; then
    prefix beta
    unshare --mount -- sh -c 'mount --bind /dev/null /dev/urandom && exec "$@"' _ \
        "${PREFIX[@]}" "$BIN" share "$WORK/note.txt" >"$WORK/out" 2>"$WORK/err"
    ST=$?
    UUID='^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    check "share with /dev/urandom reading nothing: exit 0, its two ids made, and nothing said" "0|2|" \
        "$ST|$(jq -r '.id, (.files | keys_unsorted[])' "$B/share.json" 2>/dev/null | grep -cE "$UUID")|$(cat "$WORK/err")"
    run_as beta unshare >/dev/null
else
    skip "ids made with /dev/urandom out of reach not exercised: /dev/null could not be bound over it here"
fi

echo
echo "cancel, as alpha, with nothing in flight"
BEFORE=$(cat "$A/state.json")
ST=$(run_as alpha cancel)
check "exit 0, saying there is no upload to cancel, and alpha's state left as it was" '0|1|same' \
    "$ST|$(jq -r .message "$WORK/out" | grep -c '^there is no upload under way to cancel')|$([[ "$(cat "$A/state.json")" == "$BEFORE" ]] && echo same)"
check "and its envelope carries only keys reply-keys.txt names" "" "$(unlisted_keys "$CONTRACT/reply-keys.txt" "$WORK/out")"

echo
echo "an announcement nobody can register with, answered through the group"
# A stand-in announces a device whose HTTP port refuses every connection, and
# listens on a socket bound to the group's own address, which the kernel hands
# only what is sent to the group: alpha's and beta's registers fail, and
# their answers, the protocol's UDP fallback, reach it only if they were sent
# there rather than to the stand-in's address.
GROUP=$(sed -n 's/^group //p' "$CONTRACT/network.txt")
STAND_IN=$(fingerprint stand-in)
python3 -I "$NET" announce "$GROUP" "$DEFAULT" "$STAND_IN" 10 "$FA" "$FB" > "$WORK/answers" 2>"$WORK/answers.err"
answered() { # answered <fingerprint>: its answers, announce false, as alias|port
    jq -r --arg f "$1" 'select(.fingerprint == $f and .announce == false) | "\(.alias)|\(.port)"' \
        "$WORK/answers" 2>/dev/null | sort -u | paste -sd' ' -
}
check "alpha answers to the group, announce false, saying it is alpha at its own port" "alpha|$PA" "$(answered "$FA")"
check "and beta the same" "beta|$PB" "$(answered "$FB")"
[[ -s "$WORK/answers.err" ]] && printf '         the stand-in said: %s\n' "$(head -c 300 "$WORK/answers.err")"
check "neither lists itself, though its answer comes back to it through the group" "no|no" \
    "$(found "$A" "$FA" && echo yes || echo no)|$(found "$B" "$FB" && echo yes || echo no)"

echo
echo "a burst of announcements, answered by a bounded number of threads"
# Three hundred devices announce at once, each naming a port that listens
# and never accepts, so every answer -- a register with the announcer --
# waits out its timeout in a thread of its own. Unbounded, alpha held one
# thread for each; it answers a bounded number, and the rest go unanswered.
python3 -I "$NET" listen > "$WORK/silent" 2>"$WORK/silent.err" &
DAEMONS+=("$!")
if until_true 50 test -s "$WORK/silent"; then
    python3 -I "$NET" flood "$GROUP" "$DEFAULT" 300 "$(cat "$WORK/silent")" 2>"$WORK/flood.err"
    PEAK=0
    for _ in $(seq 15); do
        n=$(find "/proc/${PID_OF[alpha]}/task" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
        (( n > PEAK )) && PEAK=$n
        sleep 0.1
    done
    # Heard, not merely sent: the kernel drops what a full receive buffer
    # cannot hold, and the peer table keeps 256, so a hundred is the floor.
    HEARD=$(jq '[.peers[] | select(.fingerprint | startswith("flood-"))] | length' "$A/peers.json" 2>/dev/null)
    check "alpha heard over a hundred of them, and its threads stayed a few dozen at most" "yes|yes" \
        "$( (( ${HEARD:-0} > 100 )) && echo yes || echo "no, ${HEARD:-none}")|$( (( PEAK > 0 && PEAK <= 40 )) && echo yes || echo "no, $PEAK threads")"
else
    bad "a port that listens and never accepts could not be held: $(cat "$WORK/silent.err")"
fi

for device in alpha beta; do
    check "$device's daemon ran to the end, and is stopped by the suite, not by a fault" "running" \
        "$(kill -0 "${PID_OF[$device]}" 2>/dev/null && echo running || { echo stopped; tail -n 3 "$WORK/$device/daemon.err"; })"
done
echo
echo "a receive cut short: by its sender, and by the daemon ending"
rm -f "${SOLO:?}/port.json"
start solo --no-scan
SOLO_IN="$WORK/solo/home/Downloads/LocalSend"
until_true 50 test -s "$SOLO/port.json"
API_AT="$(jq -r .port "$SOLO/port.json")/api/localsend/v2"
head -c 4000000 /dev/zero > "$WORK/four.bin"
ONE='{"info":{"alias":"curl","fingerprint":"curl"},"files":{"f1":{"id":"f1","fileName":"Trip/four.bin","size":4000000}}}'
# offer <address>: one file offered to solo and accepted, the grant in
# $WORK/granted and its status echoed. The address is the one it is sent to,
# which is also the one it comes from.
offer() {
    local offering
    rm -f "$SOLO/state.json"
    http "http://$1:$API_AT/prepare-upload" -X POST -H 'Content-Type: application/json' --data "$ONE" > "$WORK/granted.status" &
    offering=$!
    until_true 30 grep -qs '"state": "pending"' "$SOLO/state.json" && printf 'accept' > "$SOLO/decision"
    wait "$offering"
    cp "$WORK/body" "$WORK/granted"
    cat "$WORK/granted.status"
}
# trickle: the file uploaded slowly, in the background, its pid in TRICKLE.
trickle() {
    curl -s --noproxy '*' --limit-rate 400K -o /dev/null -X POST --data-binary "@$WORK/four.bin" \
        "http://127.0.0.1:$API_AT/upload?sessionId=$(jq -r .sessionId "$WORK/granted")&fileId=f1&token=$(jq -r .files.f1 "$WORK/granted")" &
    TRICKLE=$!
}
# Everything in the download directory that is not a directory, the uuid of a
# file still arriving left out.
arrived() { (cd "$SOLO_IN" 2>/dev/null && find . -type f | sed -E 's/-[0-9a-f]{8}-[0-9a-f-]{27}\.part$/-ID.part/' | LC_ALL=C sort | paste -sd'|' -); }
arriving() { [[ "$(arrived)" == *ID.part* ]] && grep -qs '"state": "receiving"' "$SOLO/state.json"; }
says() { grep -qs "\"state\": \"$1\"" "$SOLO/state.json"; }

ST=$(offer 127.0.0.1)
trickle
until_true 50 arriving
check "a file arriving is hidden and named as not whole, with nothing under its own name" "200|./.jayos-localsend-ID.part" \
    "$ST|$(arrived)"
ST=$(http "http://127.0.0.1:$API_AT/prepare-upload" -X POST -H 'Content-Type: application/json' --data "$ONE")
check "while it is, another request from its own sender is blocked" "409" "$ST"
kill "$TRICKLE" 2>/dev/null
wait "$TRICKLE" 2>/dev/null
until_true 50 says failed
check "its sender gone: the state says failed, and nothing of it is left" "failed|" "$(jq -r .state "$SOLO/state.json")|$(arrived)"
ST=$(http "http://192.0.2.1:$API_AT/prepare-upload" -X POST -H 'Content-Type: application/json' --data "$ONE")
check "another device is still told to wait" "409" "$ST"
check "and the sender, trying again at once, is asked about and accepted" "200" "$(offer 127.0.0.1)"

trickle
until_true 50 arriving
kill "$TRICKLE" 2>/dev/null
wait "$TRICKLE" 2>/dev/null
until_true 50 says failed
ST=$(http "http://127.0.0.1:$API_AT/cancel?sessionId=$(jq -r .sessionId "$WORK/granted")" -X POST)
check "a sender that fails and then cancels: the state still says failed" "200|failed" "$ST|$(jq -r .state "$SOLO/state.json")"
check "and the next device is asked about at once" "200" "$(offer 192.0.2.1)"
ST=$(http "http://192.0.2.1:$API_AT/cancel?sessionId=$(jq -r .sessionId "$WORK/granted")" -X POST)

# A folder bound from elsewhere on the same filesystem is on the same device,
# and no rename goes into it from outside it.
mkdir -p "$SOLO_IN/Trip" "$WORK/elsewhere"
if mount --bind "$WORK/elsewhere" "$SOLO_IN/Trip" 2>/dev/null; then
    ST=$(offer 127.0.0.1)
    ST+="|$(http "http://127.0.0.1:$API_AT/upload?sessionId=$(jq -r .sessionId "$WORK/granted")&fileId=f1&token=$(jq -r .files.f1 "$WORK/granted")" \
        -X POST -H 'Expect:' --data-binary "@$WORK/four.bin")"
    check "a file for a folder that is a bind mount arrives, and nothing is left beside it" "200|200|same|./Trip/four.bin" \
        "$ST|$(cmp -s "$WORK/four.bin" "$WORK/elsewhere/four.bin" && echo same)|$(arrived)"
    umount "$SOLO_IN/Trip"
    rm -f "${WORK:?}/elsewhere/four.bin"
else
    skip "a folder that is a bind mount not exercised: nothing can be bound here"
fi

ST=$(offer 127.0.0.1)
trickle
until_true 50 arriving
stop solo
wait "$TRICKLE" 2>/dev/null
check "the daemon ended in the middle of one: what is left is still named as not whole" "200|./.jayos-localsend-ID.part" \
    "$ST|$(arrived)"
start solo --no-scan
nothing_left() { [[ -z "$(arrived)" ]]; }
until_true 50 nothing_left
check "and the next daemon takes it away" "" "$(arrived)"
stop solo

summary
