#!/usr/bin/env bash
#
# The command line, exercised through the real binary, with no daemon and no
# network: every verb's answer, its envelope and its exit status.
#
#   tests/shell/test-cli.sh
#
# Runs the program in JAYOS_LOCALSEND_BIN_DIR, or target/release, or
# target/debug, the first that holds it. tools/check.sh points it at the
# debug build it has just made, and packaging/steps.sh's check at the release
# build it is about to package.
#
# WHY THIS EXISTS, NEXT TO THE RUST TESTS
#
# `cargo test` covers the functions: the names a peer supplies, the PIN's
# lockout, the parsers, the download API over a socket. It cannot cover what
# JayOS actually sees, which is stdout, the exit status and the files of a
# command it runs with no terminal -- its LocalSend page reads `status`'s
# stdout as JSON, localsend-setup.sh branches on `port-free`'s status, and
# localsend-send.sh on `send`'s. A diagnostic on stdout, or a refusal that
# answers 1 where 1 means "the port is taken", is a page that draws nothing or
# a setup that gives the wrong advice, and only a run of the binary finds it.
#
# Every case runs with a home, a runtime directory, a config root and a
# settings file of its own, and nothing else of the environment -- none of
# the shell's own variables, and no proxy but the ones the proxy case names
# to show that the program goes past them. Nothing here sends a packet
# beyond loopback: `share` asks a port on 127.0.0.1 that
# tests/shell/lib/net.py holds for it, and `send` and `cancel` are pointed at
# a port of 127.0.0.1 that nothing serves, and at a receiver net.py stands in
# for there. The daemon and discover join a multicast group, so they run in
# tests/shell/test-loopback.sh, in a network of their own; here only their
# refusals run, which come before anything is bound.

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
for tool in jq python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        # Both are in the recipes' checkdepends: jq reads every answer, and
        # python holds the ports `share` and `port-free` are asked about.
        echo "  test-cli not exercised: $tool is not installed" >&2
        exit 2
    fi
done
for f in "$NET" "$CONTRACT/status-keys.txt" "$CONTRACT/offer-keys.txt" "$CONTRACT/share-keys.txt" \
         "$CONTRACT/state-keys.txt" "$CONTRACT/states.txt" "$CONTRACT/reply-keys.txt" "$CONTRACT/verbs.txt"; do
    [[ -r "$f" ]] || { echo "  test-cli not exercised: cannot read ${f#"$SRC"/}" >&2; exit 2; }
done

PASS=0
FAIL=0
SKIP=0
HELD=()
WORK="$(mktemp -d "${TMPDIR:-/tmp}/jayos-localsend-cli.XXXXXX")" || exit 2
cleanup() {
    local pid
    for pid in ${HELD[@]+"${HELD[@]}"}; do kill "$pid" 2>/dev/null; done
    rm -rf "${WORK:?}"
}
trap cleanup EXIT

pass() { PASS=$((PASS + 1)); printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf '  \033[31mfail\033[0m %s\n' "$1"; }
skip() { printf '  skip %s\n' "$1"; SKIP=$((SKIP + 1)); }
check() { # check <what> <expected> <actual>
    if [[ "$2" == "$3" ]]; then pass "$1"; else
        bad "$1"; printf '         expected: %s\n' "$2"; printf '         actual:   %s\n' "$3"; fi
}
# A contract list's entries, its # header and blank lines dropped, on one line.
listed() { grep -vE '^[[:space:]]*(#|$)' "$1" | paste -sd' ' -; }
# The keys of the JSON object in $WORK/out (or at the jq path given), in the
# order they were printed.
printed_keys() { jq -r "${1:-.} | keys_unsorted[]" "$WORK/out" 2>/dev/null | paste -sd' ' -; }
# The keys printed that a contract list does not name, so an envelope that
# carries only some of its keys still passes.
unlisted_keys() { # unlisted_keys <list> [jq path]
    comm -23 <(jq -r "${2:-.} | keys_unsorted[]" "$WORK/out" 2>/dev/null | LC_ALL=C sort -u) \
        <(grep -vE '^[[:space:]]*(#|$)' "$1" | LC_ALL=C sort -u) | paste -sd' ' -
}
# How many JSON documents stdout held: exactly one is the rule.
docs() { jq -s 'length' "$WORK/out" 2>/dev/null || echo "not JSON"; }

HOME_DIR="$WORK/home"
RUN="$WORK/runtime"
LS_RUN="$RUN/quickshell/localsend"
SETTINGS="$WORK/config/quickshell/settings.json"
mkdir -p "$HOME_DIR" "$RUN" "$WORK/config/quickshell"
printf '{}\n' > "$SETTINGS"

EXTRA=()
run() { # run <args...>: stdout to $WORK/out, stderr to $WORK/err, the status echoed
    (cd "$WORK" && env -i PATH="$PATH" HOME="$HOME_DIR" XDG_RUNTIME_DIR="$RUN" \
        XDG_CONFIG_HOME="$WORK/config" ${EXTRA[@]+"${EXTRA[@]}"} \
        "$BIN" "$@" >"$WORK/out" 2>"$WORK/err")
    echo $?
}
# hold <listen | hold PORT>: a port held by tests/shell/lib/net.py until it
# is released or the suite ends, its number in HELD_PORT and its holder in
# LAST_HELD; 1 where none could be held. Called as a command, never inside
# $(...): a subshell would start the holder and keep its pid to itself, and
# the port would be held past the suite's end.
hold() {
    local file="$WORK/held.$RANDOM" pid
    python3 -I "$NET" "$@" > "$file" 2>/dev/null &
    pid=$!
    for _ in $(seq 50); do
        [[ -s "$file" ]] && break
        sleep 0.1
    done
    if [[ ! -s "$file" ]]; then
        kill "$pid" 2>/dev/null
        return 1
    fi
    HELD+=("$pid")
    LAST_HELD=$pid
    HELD_PORT=$(cat "$file")
}
release() { kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; }

STATUS_KEYS=$(listed "$CONTRACT/status-keys.txt")

echo
echo "status, with no daemon"
ST=$(run status)
check "status answers that nothing is happening, and succeeds" \
    '0|{"state":{},"peers":[],"port":null,"share":null}' "$ST|$(cat "$WORK/out")"
check "its keys are status-keys.txt's, in its order" "$STATUS_KEYS" "$(printed_keys)"
check "and nothing on stderr" "" "$(cat "$WORK/err")"
check "having made its runtime directory, and the parent made with it, 0700 whatever the umask" "700|700" \
    "$(stat -c %a "$LS_RUN" 2>/dev/null)|$(stat -c %a "$RUN/quickshell" 2>/dev/null)"

# What a daemon leaves behind, written as the daemon writes it, read back.
mkdir -p "$LS_RUN"
printf '{"state":"receiving","peer":"phone","percent":40,"updated":7}\n' > "$LS_RUN/state.json"
printf '{"peers":[{"alias":"phone","address":"10.0.0.2"}],"updated":7}\n' > "$LS_RUN/peers.json"
printf '{"port":40404}\n' > "$LS_RUN/port.json"
ST=$(run status)
# Read back through serde_json, whose objects are sorted, so status prints
# their keys in that order whatever order the files held them in.
check "status carries state.json whole, peers.json's peers and port.json's port, their keys sorted" \
    '0|{"peer":"phone","percent":40,"state":"receiving","updated":7}|[{"address":"10.0.0.2","alias":"phone"}]|40404|null' \
    "$ST|$(jq -c .state "$WORK/out")|$(jq -c .peers "$WORK/out")|$(jq -c .port "$WORK/out")|$(jq -c .share "$WORK/out")"
printf '{"state": "pend' > "$LS_RUN/state.json"
ST=$(run status)
check "a state.json cut short reads as no state, and status still succeeds with one document" \
    '0|{}|1' "$ST|$(jq -c .state "$WORK/out")|$(docs)"
check "saying so on stderr, and naming the file" "1" "$(grep -c "ignoring unreadable $LS_RUN/state.json" "$WORK/err")"
rm -f "$LS_RUN"/*.json

# QS_RUN_LOCALSEND names the runtime directory whole, as runtime.txt says.
# 0700 whatever the umask: a directory its group may write is refused, below.
mkdir -p "$WORK/elsewhere" && chmod 700 "$WORK/elsewhere"
printf '{"state":"sent","peer":"tablet","total":2,"updated":9}\n' > "$WORK/elsewhere/state.json"
EXTRA=(QS_RUN_LOCALSEND="$WORK/elsewhere")
ST=$(run status)
EXTRA=()
check "QS_RUN_LOCALSEND stands in for the runtime directory whole" '0|"sent"' "$ST|$(jq -c .state.state "$WORK/out")"

echo
echo "share, status and unshare, against a port held where the daemon's would be"
printf 'hello\n' > "$WORK/note.txt"
ST=$(run share "$WORK/note.txt")
check "share with no daemon is refused, exit 1" "1|false" "$ST|$(jq -r .ok "$WORK/out")"
check "saying LocalSend is not running, and where it is turned on" \
    "LocalSend is not running, so nothing could serve the files: turn it on in the control room (Integrations, LocalSend), then share again" \
    "$(jq -r .error "$WORK/out")"
check "and recording nothing" "absent" "$([[ -e "$LS_RUN/share.json" ]] && echo present || echo absent)"
if hold listen; then
    FREE=$HELD_PORT
    release "$LAST_HELD"
    printf '{"port":%s}\n' "$FREE" > "$LS_RUN/port.json"
    ST=$(run share "$WORK/note.txt")
    check "a port.json whose port nothing answers is no daemon either: the port is asked, not only read" \
        "1|absent" "$ST|$([[ -e "$LS_RUN/share.json" ]] && echo present || echo absent)"
else
    skip "share over a port nothing answers not exercised: no port could be held to find a free one"
fi

if hold listen; then
    PORT=$HELD_PORT
    printf '{"port":%s}\n' "$PORT" > "$LS_RUN/port.json"
    NOW=$(date +%s)
    ST=$(run share "$WORK/note.txt")
    check "share, with something answering the port: exit 0, one document" "0|1" "$ST|$(docs)"
    check "its keys are offer-keys.txt's, in its order" "$(listed "$CONTRACT/offer-keys.txt")" "$(printed_keys)"
    check "naming the file, asking no PIN" '["note.txt"]|false' "$(jq -c .files "$WORK/out")|$(jq -c .pin "$WORK/out")"
    EXPIRES=$(jq -r .expires "$WORK/out")
    check "for thirty minutes" "1" "$(( EXPIRES >= NOW + 1800 && EXPIRES <= NOW + 1805 ))"
    check "and each address it gives is http, this machine's, and the port the daemon holds" "" \
        "$(jq -r '.urls[]' "$WORK/out" | grep -vE "^http://([0-9]{1,3}\.){3}[0-9]{1,3}:$PORT/\$" | grep -v '^http://127\.' )"
    SUMMARY=$(jq -c . "$WORK/out")
    if [[ -f "$LS_RUN/share.json" ]]; then
        cp "$LS_RUN/share.json" "$WORK/out"
        check "share.json's keys are share-keys.txt's, in its order" "$(listed "$CONTRACT/share-keys.txt")" "$(printed_keys)"
        check "and its path is the file's, resolved" "$(realpath "$WORK/note.txt")" "$(jq -r '.paths[]' "$WORK/out")"
    else
        bad "share wrote no share.json under $LS_RUN"
    fi
    ST=$(run status)
    check "status carries what share printed as its share" "0|$SUMMARY" "$ST|$(jq -c .share "$WORK/out")"
    check "and its share's keys are offer-keys.txt's" "$(listed "$CONTRACT/offer-keys.txt")" "$(printed_keys .share)"

    ST=$(run share "$WORK/note.txt" --pin 97531 --minutes 5)
    check "share --pin --minutes: exit 0, asking a PIN, for five minutes" "0|true|1" \
        "$ST|$(jq -c .pin "$WORK/out")|$(( $(jq -r .expires "$WORK/out") <= $(date +%s) + 300 ))"
    ST=$(run status)
    check "and status never prints the PIN, nor where the file is" "0|0|0" \
        "$ST|$(grep -c 97531 "$WORK/out")|$(grep -cF "$WORK" "$WORK/out")"

    # The PIN from a file of this account's own, where argv, which every
    # account can read, does not carry it.
    printf '86420\n' > "$WORK/pin"
    chmod 600 "$WORK/pin"
    ST=$(run share "$WORK/note.txt" --pin-file "$WORK/pin")
    check "share --pin-file: exit 0, asking a PIN" "0|true" "$ST|$(jq -c .pin "$WORK/out")"
    check "the file's line, its line break left behind, is the PIN share.json keeps" "86420" \
        "$(jq -r .pin "$LS_RUN/share.json" 2>/dev/null)"
    chmod 644 "$WORK/pin"
    ST=$(run share "$WORK/note.txt" --pin-file "$WORK/pin")
    check "a PIN file other accounts can read: exit 1, saying so, and the share before it stands" \
        "1|1|86420" \
        "$ST|$(jq -r .error "$WORK/out" | grep -c 'is open to other accounts (mode 0644)')|$(jq -r .pin "$LS_RUN/share.json" 2>/dev/null)"

    # The PIN a share asks for where it names none of its own: the receiving
    # PIN, from LOCALSEND_PIN or else the settings' localsendPin.
    run share "$WORK/note.txt" >/dev/null
    EXTRA=(LOCALSEND_PIN=1357)
    ST=$(run status)
    check "a share with no PIN of its own asks LOCALSEND_PIN's" "0|true" "$ST|$(jq -c .share.pin "$WORK/out")"
    printf '{"localsendPin": "1357"}\n' > "$SETTINGS"
    EXTRA=(LOCALSEND_PIN=)
    ST=$(run status)
    check "or the settings' localsendPin, an empty LOCALSEND_PIN being none" "0|true" "$ST|$(jq -c .share.pin "$WORK/out")"
    printf '{"localsendPin": ""}\n' > "$SETTINGS"
    ST=$(run status)
    check "and an empty localsendPin is none either" "0|false" "$ST|$(jq -c .share.pin "$WORK/out")"
    EXTRA=()
    printf '{}\n' > "$SETTINGS"

    jq -c '.expires = 1' "$LS_RUN/share.json" > "$WORK/expired" && cp "$WORK/expired" "$LS_RUN/share.json"
    ST=$(run status)
    check "a share past its time is no share" "0|null" "$ST|$(jq -c .share "$WORK/out")"

    ST=$(run unshare)
    check "unshare stops it" '0|{"message":"stopped sharing","ok":true}|absent' \
        "$ST|$(cat "$WORK/out")|$([[ -e "$LS_RUN/share.json" ]] && echo present || echo absent)"
    ST=$(run unshare)
    check "and again, says nothing was shared, and succeeds" '0|{"message":"nothing was shared","ok":true}' \
        "$ST|$(cat "$WORK/out")"
    ST=$(run share "$WORK/no-such-file")
    check "a file that is not there is refused, exit 1, naming it as given" "1|not a file: $WORK/no-such-file" \
        "$ST|$(jq -r .error "$WORK/out")"
    release "$LAST_HELD"
else
    skip "share, status's share and unshare not exercised: no port could be held for a daemon to stand in"
fi
rm -f "$LS_RUN/port.json"

echo
echo "send and cancel, with nothing on the other side"
ST=$(run send phone "$WORK/note.txt")
check "send to a peer never discovered: exit 1, saying to discover" \
    "1|no peer matching 'phone'. Run \`jayos-localsend discover\`" "$ST|$(jq -r .error "$WORK/out")"
check "having written no state" "absent" "$([[ -e "$LS_RUN/state.json" ]] && echo present || echo absent)"

# A PIN file is read before anything else is, and held to being this
# account's own: a file other accounts could read is the argv it stands in
# for, and one they could write, or one of theirs, a PIN they chose.
printf '1234\n' > "$WORK/pin-send"
chmod 640 "$WORK/pin-send"
ST=$(run send phone "$WORK/note.txt" --pin-file "$WORK/pin-send")
check "send --pin-file over a file its group can read: exit 1, saying so, before any peer is looked for" \
    "1|the PIN file $WORK/pin-send is open to other accounts (mode 0640), so its PIN was not used: \`chmod 600 $WORK/pin-send\` keeps it to this account|absent" \
    "$ST|$(jq -r .error "$WORK/out")|$([[ -e "$LS_RUN/state.json" ]] && echo present || echo absent)"
chmod 600 "$WORK/pin-send"
ln -s "$WORK/pin-send" "$WORK/pin-link"
ST=$(run send phone "$WORK/note.txt" --pin-file "$WORK/pin-link")
check "one reached through a link at its name: refused, though the file it leads to is fine" "1|1" \
    "$ST|$(jq -r .error "$WORK/out" | grep -c "^the PIN file $WORK/pin-link is a link")"
if chown 65534 "$WORK/pin-send" 2>/dev/null && [[ "$(stat -c %u "$WORK/pin-send")" != "$(id -u)" ]]; then
    ST=$(run send phone "$WORK/note.txt" --pin-file "$WORK/pin-send")
    check "and one of another account's: refused, naming its owner" "1|1" \
        "$ST|$(jq -r .error "$WORK/out" | grep -c "belongs to uid 65534, not to this account")"
else
    skip "a PIN file of another account's not exercised: this account cannot give one away"
fi
ST=$(run send phone "$WORK/note.txt" --pin-file "$WORK/no-such-pin")
check "and a PIN file that is not there: refused, naming it" "1|1" \
    "$ST|$(jq -r .error "$WORK/out" | grep -c "^could not read the PIN file $WORK/no-such-pin")"

printf '{"peers":[{"alias":"phone","fingerprint":"f1","address":"drop.example","port":53317,"protocol":"http"}],"updated":1}\n' \
    > "$LS_RUN/peers.json"
ST=$(run send phone "$WORK/note.txt")
check "a peer whose address is a name, not an address: exit 1, never dialled" \
    "1|'phone' has no usable address. Run \`jayos-localsend discover\` again" "$ST|$(jq -r .error "$WORK/out")"

if hold listen; then
    CLOSED=$HELD_PORT
    release "$LAST_HELD"
    printf '{"peers":[{"alias":"phone","fingerprint":"f1","address":"127.0.0.1","port":%s,"protocol":"http"}],"updated":1}\n' \
        "$CLOSED" > "$LS_RUN/peers.json"
    ST=$(run send f1 "$WORK/no-such-file")
    check "a file that is not there is refused before the peer is asked anything" \
        "1|not a file: $WORK/no-such-file|absent" \
        "$ST|$(jq -r .error "$WORK/out")|$([[ -e "$LS_RUN/state.json" ]] && echo present || echo absent)"
    ST=$(run send f1 "$WORK/note.txt")
    check "a peer that does not answer, named by its fingerprint: exit 1, one document" "1|false|1" \
        "$ST|$(jq -r .ok "$WORK/out")|$(docs)"
    check "saying it could not be reached, by its alias" "could not reach phone:" "$(jq -r .error "$WORK/out" | cut -c1-22)"
    cp "$LS_RUN/state.json" "$WORK/out" 2>/dev/null || : > "$WORK/out"
    check "and the state the island reads says the transfer failed, to phone" "failed|phone|yes" \
        "$(jq -r .state "$WORK/out")|$(jq -r .peer "$WORK/out")|$([[ -n "$(jq -r '.error // empty' "$WORK/out")" ]] && echo yes)"
    check "its keys are among state-keys.txt's, its state among states.txt's" "|1" \
        "$(unlisted_keys "$CONTRACT/state-keys.txt")|$(grep -cxF "$(jq -r .state "$WORK/out")" "$CONTRACT/states.txt")"
    check "stamped with when, which the island holds to five minutes" "1" \
        "$(( $(jq -r .updated "$WORK/out") >= $(date +%s) - 60 ))"
    ST=$(run send phone "$WORK/note.txt" --pin 1234 --checksum)
    check "matched by its alias too, with the options: refused for the same reason" "1|could not reach phone:" \
        "$ST|$(jq -r .error "$WORK/out" | cut -c1-22)"

    printf '{"id":"s1","peer":{"alias":"phone","address":"127.0.0.1","port":%s},"direction":"send"}\n' "$CLOSED" \
        > "$LS_RUN/session"
    ST=$(run cancel)
    check "cancel over a session whose peer does not answer: still cancelled, exit 0" \
        '0|{"message":"cancelled","ok":true}|absent' \
        "$ST|$(cat "$WORK/out")|$([[ -e "$LS_RUN/session" ]] && echo present || echo absent)"
else
    skip "send to a peer that does not answer, and cancel over its session, not exercised: no port could be held to find a free one"
fi
rm -f "$LS_RUN/peers.json"
# With no session recorded there is nothing it can stop, and a transfer may
# still be going: a send waiting to be answered, or one arriving. It said
# cancelled over both, to the person and to the island.
printf '{"state":"receiving","peer":"phone","percent":40,"updated":7}\n' > "$LS_RUN/state.json"
ST=$(run cancel)
check "cancel with no upload to cancel: exit 0, saying so and how a send still waiting is stopped" \
    '0|{"message":"there is no upload under way to cancel. A send still waiting for an answer is stopped with Ctrl+C in its own terminal","ok":true}' \
    "$ST|$(cat "$WORK/out")"
check "and the state the island reads is left as it was" "receiving" "$(jq -r .state "$LS_RUN/state.json" 2>/dev/null)"

echo
echo "send, to a peer that accepts and then goes wrong"
# However an accepted send ends, it ends the same way: the island told it
# failed, the peer told it is over, and no session left for a later cancel.
for fault in unknown fails; do
    : > "$WORK/fault.log"
    if ! hold peer "$WORK/fault.log" "$fault"; then
        skip "send to a peer that goes wrong ($fault) not exercised: python could not start the receiver"
        continue
    fi
    printf '{"peers":[{"alias":"desk","fingerprint":"f3","address":"127.0.0.1","port":%s,"protocol":"http"}],"updated":1}\n' \
        "$HELD_PORT" > "$LS_RUN/peers.json"
    ST=$(run send desk "$WORK/note.txt")
    case $fault in
        unknown) why="the peer returned a token for a file that was not offered: never-offered" said=$why ;;
        fails)   why="HTTP 500" said="upload of note.txt failed: HTTP 500" ;;
    esac
    check "$fault: exit 1, saying why, and the island's state says the same" "1|$said|failed|desk|$why" \
        "$ST|$(jq -r .error "$WORK/out")|$(jq -r '[.state, .peer, .error] | join("|")' "$LS_RUN/state.json")"
    check "the peer is told it is over, and no session is left" "/api/localsend/v2/cancel|absent" \
        "$(tail -n 1 "$WORK/fault.log" | cut -d' ' -f1)|$([[ -e "$LS_RUN/session" ]] && echo present || echo absent)"
    release "$LAST_HELD"
done

# A send ended by `cancel` was not one that failed, whichever of the two
# writes the state last.
: > "$WORK/fault.log"
if hold peer "$WORK/fault.log" waits; then
    printf '{"peers":[{"alias":"desk","fingerprint":"f3","address":"127.0.0.1","port":%s,"protocol":"http"}],"updated":1}\n' \
        "$HELD_PORT" > "$LS_RUN/peers.json"
    (cd "$WORK" && env -i PATH="$PATH" HOME="$HOME_DIR" XDG_RUNTIME_DIR="$RUN" XDG_CONFIG_HOME="$WORK/config" \
        "$BIN" send desk "$WORK/note.txt" > "$WORK/sent" 2>/dev/null) &
    SENDING=$!
    for _ in $(seq 50); do
        grep -q '/upload ' "$WORK/fault.log" && break
        sleep 0.1
    done
    ST=$(run cancel)
    wait "$SENDING"
    SENT=$?
    check "a send ended by cancel: both say cancelled, and the state does, the peer told once" \
        "0|cancelled|1|cancelled|cancelled|1" \
        "$ST|$(jq -r .message "$WORK/out")|$SENT|$(jq -r .error "$WORK/sent")|$(jq -r .state "$LS_RUN/state.json")|$(grep -c '/cancel ' "$WORK/fault.log")"
    release "$LAST_HELD"
else
    skip "a send ended by cancel not exercised: python could not start the receiver"
fi
rm -f "$LS_RUN/peers.json"

echo
echo "send and cancel, with a proxy for the web in the environment"
# The session JayOS starts the program in may carry a proxy, and the HTTP
# client's default takes one from any of these six. A peer is on this
# network, so every request to one goes to it directly: here each variable
# names a port nothing serves, where a request sent through the proxy would
# be refused, and the receiver net.py stands in for writes down what reached
# it.
# listed <protocol> <fingerprint>: peers.json naming the receiver as desk.
listed() {
    printf '{"peers":[{"alias":"desk","fingerprint":"%s","address":"127.0.0.1","port":%s,"protocol":"%s"}],"updated":1}\n' \
        "$2" "$RECEIVER_PORT" "$1" > "$LS_RUN/peers.json"
}
NOTE_BYTES=$(stat -c %s "$WORK/note.txt")
RECEIVER=""
if hold listen; then
    DEAD=$HELD_PORT
    release "$LAST_HELD"
    if hold peer "$WORK/peer.log"; then
        RECEIVER=$LAST_HELD
        RECEIVER_PORT=$HELD_PORT
        listed http f2
        EXTRA=()
        for name in ALL_PROXY all_proxy HTTPS_PROXY https_proxy HTTP_PROXY http_proxy; do
            EXTRA+=("$name=http://127.0.0.1:$DEAD")
        done
        ST=$(run send desk "$WORK/note.txt")
        check "send with all six naming a dead proxy: sent, exit 0, one envelope" \
            '0|{"message":"sent 1 file(s) to desk","ok":true}' "$ST|$(cat "$WORK/out")"
        check "to the receiver itself: the offer, then the file's $NOTE_BYTES bytes" \
            "/api/localsend/v2/prepare-upload|/api/localsend/v2/upload $NOTE_BYTES" \
            "$(sed -n 1p "$WORK/peer.log" 2>/dev/null | cut -d' ' -f1)|$(sed -n 2p "$WORK/peer.log" 2>/dev/null)"
        printf '{"id":"s2","peer":{"alias":"desk","fingerprint":"f2","address":"127.0.0.1","port":%s,"protocol":"http"},"direction":"send"}\n' \
            "$RECEIVER_PORT" > "$LS_RUN/session"
        ST=$(run cancel)
        check "and cancel, the same: said, and heard by the receiver" '0|true|/api/localsend/v2/cancel' \
            "$ST|$(jq -r .ok "$WORK/out")|$(sed -n 3p "$WORK/peer.log" 2>/dev/null | cut -d' ' -f1)"
        EXTRA=()
    else
        skip "send and cancel past a proxy not exercised: python could not start the receiver"
    fi
else
    skip "send and cancel past a proxy not exercised: no port could be held to find a free one"
fi
rm -f "$LS_RUN/peers.json" "$LS_RUN/session"

echo
echo "send to a peer that announces https"
# The receiver speaks plain HTTP, so a send that reached it in the clear
# would be written down there; one held to a certificate never gets past
# the handshake. A fingerprint that is no SHA-256 leaves nothing to hold the
# peer to, and is refused before the receiver is dialled.
if [[ -n "$RECEIVER" ]]; then
    : > "$WORK/peer.log"
    rm -f "$LS_RUN/state.json"
    listed https f2
    ST=$(run send desk "$WORK/note.txt")
    check "a fingerprint that is not 64 hex digits: exit 1, saying so, nothing written, nothing dialled" \
        "1|'desk' asks for https but announced no certificate fingerprint to check it by, so nothing was sent. Run \`jayos-localsend discover\` again|absent|0" \
        "$ST|$(jq -r .error "$WORK/out")|$([[ -e "$LS_RUN/state.json" ]] && echo present || echo absent)|$(grep -c . "$WORK/peer.log")"
    listed https "$(printf '%064d' 0)"
    ST=$(run send desk "$WORK/note.txt")
    check "one that is, at a peer with no TLS: exit 1, could not reach it" "1|could not reach desk:" \
        "$ST|$(jq -r .error "$WORK/out" | cut -c1-21)"
    check "and nothing of the request reached the receiver in the clear" "0" "$(grep -c . "$WORK/peer.log")"
    release "$RECEIVER"
else
    skip "send to a peer that announces https not exercised: there is no receiver to stand in for one"
fi
rm -f "$LS_RUN/peers.json"

echo
echo "the runtime directory, used only where it is this account's own"
# Every verb that reads or writes there asks first, since QS_RUN_LOCALSEND can
# name any directory: one of another account's, or a link, is refused, and
# one of this account's own that others may reach -- as an earlier version
# made it under a umask of 002 -- is made 0700, said once on stderr, and
# used. Only the verbs that touch no network run here; the daemon and
# discover run in tests/shell/test-loopback.sh, in a network of their own.
FRESH="$WORK/fresh/localsend"
EXTRA=(QS_RUN_LOCALSEND="$FRESH")
ST=$(run status)
check "one that is missing is made, 0700, as is the parent made with it, and status succeeds" "0|700|700" \
    "$ST|$(stat -c %a "$FRESH" 2>/dev/null)|$(stat -c %a "$WORK/fresh" 2>/dev/null)"

OPEN="$WORK/open"
mkdir "$OPEN"
EXTRA=(QS_RUN_LOCALSEND="$OPEN")
# <mode>|<verb>|<its status>|<the start of its answer, which no refusal is>
while IFS='|' read -r mode args status answer; do
    chmod "$mode" "$OPEN"
    read -ra argv <<<"$args"
    ST=$(run "${argv[@]}")
    check "${args%% *} over a runtime directory of its own at $mode: made 0700, said once, and it goes on" \
        "$status|700|1|$answer" \
        "$ST|$(stat -c %a "$OPEN")|$(grep -cxF "jayos-localsend: the runtime directory $OPEN was open to other accounts (mode 0$mode), so it was made 0700" "$WORK/err")|$(jq -r '.message // .error // (.peers | length)' "$WORK/out" | cut -c1-24)"
done <<CASES
777|status|0|0
770|cancel|0|there is no upload under
755|unshare|0|nothing was shared
777|share $WORK/note.txt|1|LocalSend is not running
777|send phone $WORK/note.txt|1|no peer matching 'phone'
CASES
ST=$(run status)
check "and once closed, it is used with nothing said" "0|" "$ST|$(cat "$WORK/err")"

# Both rules at once: a directory open to others that holds a link one of
# them planted is closed, and the link in it passed over, not followed.
chmod 777 "$OPEN"
rm -f "${OPEN:?}/state.json"
printf '{"state":"sent","peer":"elsewhere","updated":1}\n' > "$WORK/planted-state.json"
ln -s "$WORK/planted-state.json" "$OPEN/state.json"
ST=$(run status)
check "one at 777 holding a state.json planted as a link: closed, said, and the link passed over, said" \
    "0|700|1|{}|1" \
    "$ST|$(stat -c %a "$OPEN")|$(grep -cxF "jayos-localsend: the runtime directory $OPEN was open to other accounts (mode 0777), so it was made 0700" "$WORK/err")|$(jq -c .state "$WORK/out")|$(grep -cxF "warning: ignoring $OPEN/state.json: it is a link, and nothing in the runtime directory is read through one" "$WORK/err")"
rm -f "${OPEN:?}/state.json"

chmod 777 "$OPEN"
ln -s "$OPEN" "$WORK/linked"
EXTRA=(QS_RUN_LOCALSEND="$WORK/linked")
ST=$(run status)
check "a link at its name is refused, and the directory it leads to is not closed through it" "1|1|777" \
    "$ST|$(jq -r .error "$WORK/out" | grep -c "^the runtime directory $WORK/linked is a link, not a directory")|$(stat -c %a "$OPEN")"
THEIRS="$WORK/theirs"
mkdir "$THEIRS" && chmod 777 "$THEIRS"
EXTRA=(QS_RUN_LOCALSEND="$THEIRS")
if chown 65534 "$THEIRS" 2>/dev/null && [[ "$(stat -c %u "$THEIRS")" != "$(id -u)" ]]; then
    ST=$(run share "$WORK/note.txt")
    check "and one of another account's, open to all, is refused, naming its owner, and left as it was" "1|1|777" \
        "$ST|$(jq -r .error "$WORK/out" | grep -c "^the runtime directory $THEIRS belongs to uid 65534, not to this account")|$(stat -c %a "$THEIRS")"
else
    skip "a runtime directory of another account's not exercised: this account cannot give one away"
fi
EXTRA=()

echo
echo "the files under it, read only where each is this account's own"
# A directory others could once write may hold what one of them planted there.
# Each file is opened through no link at its name and without waiting on a
# FIFO, and read only where it is a regular file of this account's own;
# anything else is passed over as though it were not there, and said once on
# stderr.
PLANTED="$WORK/planted"
mkdir "$PLANTED" && chmod 700 "$PLANTED"
EXTRA=(QS_RUN_LOCALSEND="$PLANTED")
passed_over() { # passed_over <file> <why>: whether stderr says it was passed over
    grep -cxF "warning: ignoring $PLANTED/$1: $2" "$WORK/err"
}
A_LINK="it is a link, and nothing in the runtime directory is read through one"

printf '{"state":"sent","peer":"elsewhere","total":1,"updated":1}\n' > "$WORK/state-elsewhere.json"
printf '{"peers":[{"alias":"phone","fingerprint":"f9","address":"127.0.0.1","port":9,"protocol":"http"}],"updated":1}\n' \
    > "$WORK/peers-elsewhere.json"
printf '{"port":9}\n' > "$WORK/port-elsewhere.json"
for name in state peers port; do
    ln -s "$WORK/$name-elsewhere.json" "$PLANTED/$name.json"
done
ST=$(run status)
check "a state.json, peers.json and port.json that are links are not followed: status has none, says why, succeeds" \
    "0|{}|[]|null|1|1|1" \
    "$ST|$(jq -c .state "$WORK/out")|$(jq -c .peers "$WORK/out")|$(jq -c .port "$WORK/out")|$(passed_over state.json "$A_LINK")|$(passed_over peers.json "$A_LINK")|$(passed_over port.json "$A_LINK")"
rm -f "${PLANTED:?}/state.json" "${PLANTED:?}/port.json"

ST=$(run send phone "$WORK/note.txt")
check "nor a peers.json: send finds no peer to dial, and says why" "1|no peer matching 'phone'|1" \
    "$ST|$(jq -r .error "$WORK/out" | cut -c1-24)|$(passed_over peers.json "$A_LINK")"
rm -f "${PLANTED:?}/peers.json"

printf '{"id":"s9","peer":{"alias":"phone","address":"127.0.0.1","port":9,"protocol":"http"},"direction":"send"}\n' \
    > "$WORK/session-elsewhere"
ln -s "$WORK/session-elsewhere" "$PLANTED/session"
ST=$(run cancel)
check "nor a session: cancel tells no peer, takes nothing away, and says why" "0|link|1" \
    "$ST|$([[ -L "$PLANTED/session" ]] && echo link)|$(passed_over session "$A_LINK")"
rm -f "${PLANTED:?}/session"

mkfifo "$PLANTED/port.json"
(cd "$WORK" && env -i PATH="$PATH" HOME="$HOME_DIR" XDG_RUNTIME_DIR="$RUN" XDG_CONFIG_HOME="$WORK/config" \
    QS_RUN_LOCALSEND="$PLANTED" timeout 10 "$BIN" share "$WORK/note.txt" >"$WORK/out" 2>"$WORK/err")
ST=$?
check "a port.json that is a FIFO is answered at once, not waited on: share finds no daemon" \
    "1|LocalSend is not running|1" \
    "$ST|$(jq -r .error "$WORK/out" | cut -c1-24)|$(passed_over port.json "it is not a regular file")"
rm -f "${PLANTED:?}/port.json"

printf '{"id":"x","files":{"f":{"id":"f","fileName":"note.txt","size":6}},"paths":{"f":"%s"},"pin":"","expires":%s}\n' \
    "$WORK/note.txt" "$(( $(date +%s) + 600 ))" > "$PLANTED/share.json"
ST=$(run status)
check "a share.json of this account's own is read: status carries its share" "0|[\"note.txt\"]" \
    "$ST|$(jq -c .share.files "$WORK/out")"
if chown 65534 "$PLANTED/share.json" 2>/dev/null && [[ "$(stat -c %u "$PLANTED/share.json")" != "$(id -u)" ]]; then
    ST=$(run status)
    check "the same, another account's: passed over, said, and no share" "0|null|1" \
        "$ST|$(jq -c .share "$WORK/out")|$(passed_over share.json "it belongs to uid 65534, not to this account")"
else
    skip "a file of another account's under the runtime directory not exercised: this account cannot give one away"
fi
EXTRA=()

echo
echo "port-free, which localsend-setup.sh branches on"
if hold listen; then
    PORT=$HELD_PORT
    ST=$(run port-free "$PORT")
    check "a port somebody listens on: exit 1, and nothing on stdout or stderr" "1||" \
        "$ST|$(cat "$WORK/out")|$(cat "$WORK/err")"
    release "$LAST_HELD"
    ST=$(run port-free "$PORT")
    check "the same port, released: exit 0, and nothing on stdout" "0|" "$ST|$(cat "$WORK/out")"
else
    skip "port-free on a held and a free port not exercised: python could not hold a port"
fi
ST=$(run port-free)
check "no port asks after 53317, the default, answering 0 or 1 and printing nothing" "yes|" \
    "$([[ "$ST" == 0 || "$ST" == 1 ]] && echo yes)|$(cat "$WORK/out")"
ST=$(run port-free 0)
check "port 0 is refused, exit 2, since any port is free" "2|1" \
    "$ST|$(grep -c "0 means 'any port', which is always free" "$WORK/err")"
for value in abc 70000 -1; do
    ST=$(run port-free "$value")
    check "port-free $value is not a port: exit 2, not 1, which would read as taken" "2|1" \
        "$ST|$(grep -cF "not a port number: $value" "$WORK/err")"
done
ST=$(run port-free 53317 --quiet)
check "an option it does not take: exit 2, with the envelope naming it" '2|false|unknown option: --quiet|[]' \
    "$ST|$(jq -r .ok "$WORK/out")|$(jq -r .error "$WORK/out")|$(jq -c .expected "$WORK/out")"

echo
echo "what is not a verb, and what is not an option"
ST=$(run frobnicate)
check "an unknown verb exits 2, the status for a command that ran nothing" 2 "$ST"
check "with an envelope that says which, and the verbs it has" \
    'false|unknown command: frobnicate|["daemon","discover","send","cancel","status","share","unshare"]' \
    "$(jq -r .ok "$WORK/out")|$(jq -r .error "$WORK/out")|$(jq -c .expected "$WORK/out")"
check "and the same on stderr" "1" \
    "$(grep -c 'expected one of: daemon, discover, send, cancel, status, share, unshare' "$WORK/err")"
check "every verb it names is one verbs.txt lists" "" \
    "$(jq -r '.expected[]' "$WORK/out" | grep -vxF -f <(grep -vE '^[[:space:]]*(#|$)' "$CONTRACT/verbs.txt"))"
ST=$(run)
check "no verb at all is refused the same way" '2|unknown command: ' "$ST|$(jq -r .error "$WORK/out")"

# Every verb's options, as each refuses one it does not know: exit 2, the
# option named, and the ones it takes offered in its place.
while IFS='|' read -r args wrong expected; do
    read -ra argv <<<"$args"
    ST=$(run "${argv[@]}")
    check "$args: exit 2, naming --$wrong, offering $expected" "2|unknown option: --$wrong|$expected|1" \
        "$ST|$(jq -r .error "$WORK/out")|$(jq -c .expected "$WORK/out")|$(docs)"
done <<'CASES'
status --json|json|[]
cancel --force|force|[]
unshare --all|all|[]
daemon --intervall 30|intervall|["--interval","--stale","--no-scan"]
discover --timeoutt 1|timeoutt|["--timeout","--no-scan"]
send phone note.txt --cheksum|cheksum|["--pin","--pin-file","--checksum"]
share note.txt --chekcsum|chekcsum|["--pin","--pin-file","--minutes","--checksum"]
CASES
check "the daemon refused before binding anything: no port.json" "absent" \
    "$([[ -e "$LS_RUN/port.json" ]] && echo present || echo absent)"

# And a known option misused, which is the program's own usage text: exit 1.
while IFS='|' read -r args message; do
    read -ra argv <<<"$args"
    ST=$(run "${argv[@]}")
    check "${args:-send}: exit 1, saying $message" "1|false|$message" \
        "$ST|$(jq -r .ok "$WORK/out")|$(jq -r .error "$WORK/out")"
done <<'CASES'
send|usage: jayos-localsend send <peer> <file>... [--pin N | --pin-file PATH] [--checksum]
send phone|usage: jayos-localsend send <peer> <file>... [--pin N | --pin-file PATH] [--checksum]
send phone note.txt --pin|--pin expects a number, as `--pin 1234` or `--pin=1234`
send phone note.txt --pin --checksum|--pin expects a number, as `--pin 1234` or `--pin=1234`
send phone note.txt --checksum=yes|--checksum takes no value
send phone note.txt --pin-file|--pin-file expects the path of a file holding the PIN, as `--pin-file PATH`
send phone note.txt --pin-file=|--pin-file expects the path of a file holding the PIN, as `--pin-file PATH`
send phone note.txt --pin 1 --pin-file pin|--pin and --pin-file both give the PIN: give one of them
daemon --no-scan=1|--no-scan takes no value
discover --no-scan=yes|--no-scan takes no value
share|usage: jayos-localsend share <file>... [--pin N | --pin-file PATH] [--minutes M] [--checksum]
share note.txt --minutes 0|--minutes takes a whole number from 1 to 1440
share note.txt --minutes 1441|--minutes takes a whole number from 1 to 1440
share note.txt --pin|--pin expects a value, as `--pin 30`
share note.txt --pin-file --checksum|--pin-file expects the path of a file holding the PIN, as `--pin-file PATH`
share note.txt --pin-file pin --pin=|--pin and --pin-file both give the PIN: give one of them
CASES
check "and still nothing bound: no port.json" "absent" "$([[ -e "$LS_RUN/port.json" ]] && echo present || echo absent)"

echo
echo "stdout is only ever the answer"
# Every verb that answers in JSON, once each in a state that answers: one
# document and nothing else, since the page and the scripts parse it whole.
for args in "status" "cancel" "unshare" "send" "share" "frobnicate" "status --json"; do
    read -ra argv <<<"$args"
    run "${argv[@]}" >/dev/null
    check "$args prints exactly one JSON document" "1" "$(docs)"
done
check "and cancel's envelope carries no key reply-keys.txt does not name" "" \
    "$(run cancel >/dev/null; unlisted_keys "$CONTRACT/reply-keys.txt")"

echo
SKIPPED=""
(( SKIP > 0 )) && SKIPPED=", $SKIP not exercised"
if (( FAIL > 0 )); then
    printf '  \033[31m%d passed, %d failed%s\033[0m\n' "$PASS" "$FAIL" "$SKIPPED"
    exit 1
fi
printf '  \033[32m%d passed%s\033[0m\n' "$PASS" "$SKIPPED"
exit 0
