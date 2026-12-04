# How jayos-localsend works

`jayos-localsend` is the one program between the JayOS shell and LocalSend's
protocol, version 2: it finds the devices nearby, receives what they send,
sends to them, and offers files to a browser. The LocalSend app exposes no
interface another program can drive, and the protocol is documented, so the
program speaks it directly, with or without the app installed. JayOS runs it
from `/usr/bin` (`Paths.pkgBin` in its QML, `QS_PKG_BIN` in its shell
scripts) and reads what it prints and the files it keeps. Each claim below
says what it stands on: **run** where a test here runs it, **read** where it
stands on LocalSend's protocol document -- its v2.2, read for this account --
or on another program's code, read and not run.

The program came here from JayOS's Rust workspace, where it replaced a Python
script; its comments still compare it with that script, which is where
several of its limits come from. Its behaviour, its output, its statuses and
its files are what they were there: **run**, by both suites below passing
over JayOS's own build of it at commit abfe1c6b, which it moved from, and by
forty command lines that print, exit and leave files byte for byte alike
through both builds.

## The verbs

| Verb | Serves | Prints | Exit |
|---|---|---|---|
| `daemon [--interval S] [--stale S] [--no-scan]` | JayOS's island, which starts it bare while LocalSend is on | nothing while it runs | runs until stopped; 1 where it cannot join the discovery group |
| `discover [-t S \| --timeout S] [--no-scan]` | `localsend-send.sh`, which picks a device from it | a list of peers | 0, or 1 where it cannot join the group |
| `send <peer> <file>... [--pin N] [--checksum]` | `localsend-send.sh`, with a fingerprint | the envelope | 0 sent, 1 not |
| `cancel` | a person | the envelope | 0 |
| `status` | the LocalSend page | `{state, peers, port, share}` | 0 |
| `share <file>... [--pin N] [--minutes M] [--checksum]` | a person | what is offered | 0, or 1 |
| `unshare` | a person | the envelope | 0, or 1 where share.json cannot be removed |
| `port-free [PORT]` | `localsend-setup.sh`, as an `if` | nothing | 0 free, 1 taken |

No verb, or one it does not have, is refused with exit 2 and an envelope
naming the verbs it has. An option a verb does not take is refused with 2 and
an envelope naming the options it does, and an option misused -- a value on
a switch, `--pin` with nothing after it, a share for no minutes -- is the
program's own usage text, with 1; `port-free` takes no option, so every one
is its 2. `contract/verbs.txt` lists the verbs, made from the dispatch in
`main()`. **Run**: `tests/shell/test-cli.sh`, every refusal and usage text of
every verb, and the unit tests of each parser.

The envelope is `{"ok": true, "message": ...}` or `{"ok": false, "error":
...}`, the same line on stderr where it is a failure, and stdout is only ever
one JSON document: the page and the scripts parse it whole. **Run**: every
verb's stdout, in `test-cli.sh` and `test-loopback.sh`.

## The daemon

**Discovery.** It announces this device to the multicast group 224.0.0.167,
port 53317, as it starts and every `--interval` seconds after (5 by default),
with a time to live of one hop, and listens there on a socket that shares the
port with SO_REUSEPORT, so the LocalSend app can hold it at the same time. An
announcement it hears is a peer; one that asks for an answer is answered over
HTTP first, `POST /api/localsend/v2/register` with this device's info, as
the protocol's section 3.1 orders it. Where that fails, the answer is a UDP
datagram sent to the announcer's address and the port it announced, which
3.1 allows as "a Multicast/UDP message" without saying where to. Where
nothing has been heard after the first interval, it asks every address of
each local network's /24 once, by `register` -- section 3.2's legacy method,
for networks that drop multicast -- unless `--no-scan` says not to. **Run**:
`test-loopback.sh`, two daemons that find each other by multicast and
register with each other, in a network of their own. **Read**: a real LAN's
multicast, which no test here reaches; the UDP fallback, which the suite
never needs, since its daemons answer each other's `register`; and the
legacy scan against real hosts: the suite's network has no address but
loopback's, so the scan has nothing to ask.

**`discover`** does the same once, with no server of its own: it announces,
listens for `--timeout` seconds (three by default), asks each /24 where it
heard nothing unless `--no-scan` says not to, writes what it found to
peers.json, which `send` reads, and prints the peers it heard as a list.
**Run**: `test-loopback.sh`, as a third device listing the two daemons.

**The device it says it is.** Its alias is the hostname; its fingerprint is
the SHA-256 of `localsend:<hostname>:<machine-id>`, from `/etc/machine-id`, or
`/var/lib/dbus/machine-id` where that cannot be read. The protocol's section
2 has a random string in plain HTTP, and keeps the fingerprint both to avoid
discovering oneself and to remember devices by; a stable one serves the
second, and is the same for every program on one machine, so a daemon passes
over an announcement carrying its own. It announces protocol version 2.1, a
desktop, model `Linux`, plain `http`, and `download` true only while a share
lasts. **Run**: `test-loopback.sh` computes each device's fingerprint from
its hostname and the machine-id and finds it in what the others list, and the
unit test of its stability.

**Its port.** It serves the protocol's HTTP API on TCP 53317, or, where that
is taken -- by the LocalSend app, most likely -- on a port the kernel gives
it, which it announces instead, as section 1 allows; it writes the port to
port.json either way, and says so on stderr where it had to fall back. With no
port at all it goes on discovering and says receiving is disabled. **Run**:
`test-loopback.sh`, a daemon alone taking 53317, and two taking ports of their
own beside a 53317 that is held.

**Peers.** peers.json lists the peers heard from in the last `--stale`
seconds (60 by default), rewritten when a peer is new or has moved and every
half of that window. Everything a peer says of itself is bounded and
stripped of control characters before it is kept: the alias, the model and
the type to 128 bytes and an ellipsis, the fingerprint to 128 bytes; a port
that is not one is 53317; and the scheme is `http` unless the peer says
`https`, so that nothing a peer announces can become the host a file is sent
to. The table holds 256 peers,
the stalest giving way. **Run**: the unit tests of each bound, the table's
cap, the port and the scheme, and `test-loopback.sh`'s peers.json.

**Receiving.** A `prepare-upload` (section 4.1) is answered in this order: a
400 for a body it cannot read; a PIN where one is set, its lockout first; 204
for no files; 409 while a transfer is running or another prompt is on
screen; and otherwise the island's prompt, each code the one 4.1's table
gives. The daemon writes state.json's `pending` -- the peer, the first file's
name, the number of files and their bytes -- and waits up to sixty seconds for
`decision`, which the island writes `accept` or `decline` into. Anything but
`accept`, silence included, is `declined` and a 403; `accept` grants a session
of one token per file, in the sender's order. Each `upload` (4.2) must bring
the session's token from the address it was granted to, a `Content-Length`,
and no more bytes than the file was offered as; it is written under the
download directory with its folders kept, every component reduced to a safe
name and twelve deep at most, beside a file of the same name as `name (1).ext`
rather than over it, and refused if the path resolves outside the directory. A
body short of its size, or one whose SHA-256 is not the one offered, is
deleted and the transfer `failed`; the last file makes it `received`. A
`cancel` (4.3) ends the session only for the address it was granted to. A
session its sender has left alone for five minutes gives its place up.
**Run**: `test-loopback.sh`, a send refused for its PIN with nothing written,
accepted with two files and a checksum, a file three chunks long arriving
byte for byte, the next free name, a decline, and the decision file taken;
and the unit tests of the names, the depth, the reservation racing in eight
threads, the cancel's address, the idle session and the PIN's lockout.
**Read**: a session abandoned mid-file, and a body cut short, which no suite
sends.

**What it will hold.** Sixty-four connections at once, each read for at most
sixty seconds idle and written for thirty; a request's head to 64 KiB and a
hundred headers; a metadata body to 4 MiB; a peer's answer to 1 MiB; and a
PIN table of 4,096 addresses. Five wrong PINs from one address lock that
address out for a minute, and a PIN of the right length takes the same time
to compare however many of its characters were right. **Run**: the unit tests
of the connection cap, the PIN's lockout and its table, and the
comparison.

## Sending

`send` finds the peer in peers.json by fingerprint or alias, and refuses one
whose address is not an IP address, since a name could send the file
anywhere. It offers each file by its name, size, a type from its extension
and, with `--checksum`, its SHA-256; asks with `prepare-upload` and `--pin`'s
PIN, waiting seventy seconds for the person on the other side; and uploads
each file the peer accepted, in the peer's order, streamed, with fifteen
minutes for each. Each answer the protocol defines is said as itself: a PIN
wanted or wrong, a decline, a peer busy, too many tries. It writes state.json
as it goes -- `pending` with `direction` `send`, `sending` with a percentage,
`sent` or `failed` -- and the session to `session`, which `cancel` reads to
tell the peer and which `send` removes once every file has gone. **Run**:
`test-loopback.sh`, between two daemons both ways, and `test-cli.sh`, a peer
never discovered, one named by a host name, a file that is not there and a
peer that does not answer.

`cancel` tells the peer in `session` the transfer is over, where there is one,
and gives up waiting after five seconds; it says `cancelled` either way.
**Run**: `test-cli.sh`, with no session and with a peer that does not answer.

**Read**: a peer that announces `https`. The program checks its certificate
against the web's roots. The protocol's section 2 makes an app's fingerprint
in that mode the hash of its certificate, and section 5 says browsers reject
the app's certificates as self-signed, so a send to a LocalSend app with its
encryption on is refused at its certificate and says so. Receiving from one
is unaffected: it sends to the `http` this device announces. No https peer
has been run here.

**Read**: a proxy. The HTTP client, ureq, takes `ALL_PROXY`, `HTTPS_PROXY`
and `HTTP_PROXY`, in either case, and `NO_PROXY` from the environment, so a
proxy named there carries `send`'s, `cancel`'s and the daemon's requests to
peers; the suites run the program with none. That is ureq's default, from
its source, and was so in JayOS.

## Sharing to a browser

The download API (section 5), for a device with no LocalSend on it. `share`
asks that a daemon answer on the port port.json names -- a port file outlives
its daemon -- resolves each file now, and records them in share.json for
thirty minutes, `--minutes` from one to a day, behind its own `--pin` or else
the PIN receiving asks. It prints what it offers: the names, when it ends,
whether it asks a PIN, and `http://<address>:<port>/` for each IPv4 address
of an interface that is up and not loopback; `status` carries the same while
the share lasts. Neither ever prints the PIN or a path. The daemon reads
share.json at each request, so a share needs no restart: `GET /` is a page
that asks for the PIN in a form posted back, and lists the files, every name
escaped, under a policy that lets it run no script; `prepare-download` names
the files and hands this address a session; `download` sends a file, as an
attachment, only to the address its session was handed to, and only a file
the share named, by an id the share made. A refreshed page keeps its session,
and a stopped share's sessions reach nothing. `unshare` removes share.json.
**Run**: `test-loopback.sh`, against a daemon over loopback -- the page's three
answers to a PIN, `prepare-download` with and without one, a download byte for
byte, `unshare`, and a stopped share's session; `test-cli.sh`, `share`,
`status`'s share and `unshare` against a port held for a daemon, the PIN's
three sources, an expired share and a share's limits; and the unit tests,
two of them end to end over a socket. **Read**: a phone's browser, and the
LocalSend app's own download client; a page with addresses in it, since the
suites' network has none but loopback's.

## The files

Under `$XDG_RUNTIME_DIR/quickshell/localsend/`, or the directory
`QS_RUN_LOCALSEND` names; `contract/runtime.txt` lists what is read, written
and removed of each, made from the code.

| File | Written by | Read by |
|---|---|---|
| `state.json` | the daemon, `send` and `cancel`, through one function that stamps `updated` | JayOS's island; `status` |
| `decision` | JayOS's island: `accept` or `decline` | the daemon, which removes it before it asks and once it has read it |
| `peers.json` | the daemon and `discover` | `send`; `status`; JayOS's doctor |
| `port.json` | the daemon, once it is listening | `status`; `share`; JayOS's doctor |
| `session` | `send`, while it sends | `cancel` |
| `share.json` | `share`; removed by `unshare` | the daemon, at each request; `status` |

state.json holds one transfer, its keys sorted, as serde_json writes an object
it is given no order for; `status` reads each file back the same way, so its
`state` and its `peers` are sorted too, where `discover` prints each peer in
its own order. Each state writes some of `contract/state-keys.txt`'s keys:

| `state` | Keys beside `state` and `updated` |
|---|---|
| `pending` | `peer`, `file`, `count`, `bytes` as the daemon asks; `peer`, `direction`, `file`, `count` as `send` waits |
| `receiving`, `sending` | `peer`, `direction`, `file`, `count`, `percent` |
| `received` | `peer`, `total`, `dir` |
| `sent` | `peer`, `total` |
| `declined` | `peer` |
| `cancelled` | `peer`, from a peer's cancel; none, from `cancel` |
| `failed` | `peer`, `error`, and `file` where one file failed |

JayOS's island draws its accept and decline prompt for every `pending`, a
send's included, and reads an `index` beside `total` for its percentage where
there is no `percent`, which this program does not write. Its island and page
build `$RUN/localsend` themselves rather than through Paths.qml's
`getRunDir`, so `QS_RUN_LOCALSEND` set for the program alone would part them.
**Run**: `test-loopback.sh` holds every file a daemon, `discover`, `send` and
`share` wrote to the contract's lists, and `test-cli.sh` the files `status`
reads back. **Read**: the island, the page and the doctor reading them, which
are JayOS's, held there to the copy of `contract/` it vendors.

## Settings

Read once, as a verb starts, and so by the daemon when the shell restarts it
as LocalSend's switch moves. The download directory is `LOCALSEND_DIR`, or the
shell's `localsendDir` in its settings.json, a leading `~` expanded -- the
field is a text box in the shell's settings -- or `~/Downloads/LocalSend`. The
PIN receiving asks, and a share without its own, is `LOCALSEND_PIN`, or
`localsendPin`. An empty value of any of the four is none. `LOCALSEND_DEBUG`,
set even to nothing, puts the daemon's notes on stderr. settings.json is where
JayOS's paths.sh and Paths.qml put it, `QS_SHELL_DIR` and a running shell's
published root among the ways, by the copy of JayOS's `paths` in
`src/support/`. **Run**: `test-loopback.sh`, a daemon receiving into its
settings' `~/inbox` and another into its `LOCALSEND_DIR`; `test-cli.sh`, the
PIN from each source and an empty one; and the unit tests of `paths`.

## The network

UDP 53317 for discovery, TCP 53317 for the API where it is free, and the group
224.0.0.167, which some Android devices need, since they will not join a
group outside 224.0.0.0/24; `contract/network.txt` says the port and the
group, for JayOS's `localsend-setup.sh` and its firewall rule. **Read**: the
defaults and the Android claim, from the protocol's section 1.

## What has run, and what has only been read

Run, in a container that is not Arch: `cargo test`, 70 cases in the program
and 32 in `src/support/`, among them two end to end over a socket on
loopback; `tests/shell/test-cli.sh`, 83 cases over the built program;
`tests/shell/test-loopback.sh`, 57 cases, with the daemons in a user, network,
UTS and PID namespace of their own, laid out for multicast without `ip`;
`tests/shell/test-packaging.sh` and `tests/shell/test-release.sh`, which
`docs/RELEASES.md` describes; rustfmt, Clippy and ShellCheck clean; the crate
built and tested with Rust 1.88, its `rust-version`; both suites, and forty
command lines byte for byte, over JayOS's own build of the program; and a
mutation of each of forty-one things the checks exist to catch, of which every
one changing what the program does was caught.

Read, not run: another LocalSend implementation, on a phone or a desktop; a
real network's multicast and its legacy scan; an https peer; a proxy; a
browser other than curl; and JayOS's own readers of what this prints, which
its suites hold to the vendored contract.
