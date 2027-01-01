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
its files were what they were there when it moved: **run**, by both suites
below passing over JayOS's own build of it at commit abfe1c6b, which it moved
from, and by forty command lines that print, exit and leave files byte for
byte alike through both builds. Three things have changed since, each said
below where it belongs: a peer that announces `https` is held to the
certificate it announced, no request to a peer goes through a proxy, and the
UDP answer to an announcement goes to the group. Six more came after those,
also each said where it belongs: TLS is rustls over aws-lc-rs, which offers
the hybrid post-quantum key exchange first; an accepted sender may upload
each file once; the bytes a prompt shows cannot be made small by the sizes
offered; the debug log names a request by its path alone; at most sixteen
announcements are answered at once; and each file under the runtime
directory is made new, never through a link, and its owner's alone. And six
after those, each said where it belongs: `send` and `share` read a PIN from a
file of the caller's own, where `--pin` shows it to every account; the runtime
directory is used only where it is this account's own, made 0700 where it is
missing or open to others, and each file in it read only where it is a regular
file of this account's own, through no link; an upload's session and token,
and a cancel's session, are compared in constant time, the address first; a
prepare-upload that names one file twice is refused with 400; the two sockets
made through libc are closed across an exec; and ids and tokens come from
getrandom(2), and none is made where it fails.

## The verbs

| Verb | Serves | Prints | Exit |
|---|---|---|---|
| `daemon [--interval S] [--stale S] [--no-scan]` | JayOS's island, which starts it bare while LocalSend is on | nothing while it runs | runs until stopped; 1 where it cannot listen on the discovery port. With no network it waits for one |
| `discover [-t S \| --timeout S] [--no-scan]` | `localsend-send.sh`, which picks a device from it | a list of peers | 0, or 1 where it cannot join the group |
| `send <peer> <file>... [--pin N \| --pin-file PATH] [--checksum]` | `localsend-send.sh`, with a fingerprint | the envelope | 0 sent, 1 not |
| `cancel` | a person | the envelope | 0, with or without an upload to cancel |
| `status` | the LocalSend page | `{state, peers, port, share}` | 0 |
| `share <file>... [--pin N \| --pin-file PATH] [--minutes M] [--checksum]` | a person | what is offered | 0, or 1 |
| `unshare` | a person | the envelope | 0, or 1 where share.json cannot be removed |
| `port-free [PORT]` | `localsend-setup.sh`, as an `if` | nothing | 0 free, 1 taken |

Every verb but `port-free` reads or writes the runtime directory, and each,
before it reads or writes anything there, binds a port or joins the group,
makes it 0700 where it is this account's own and open to others, saying so
once on stderr, and answers 1, with the envelope, where it may not be used
at all; `send` and `share` read a PIN file first (*The files*, *Sending*).

No verb, or one it does not have, is refused with exit 2 and an envelope
naming the verbs it has. An option a verb does not take is refused with 2 and
an envelope naming the options it does, and an option misused -- a value on
a switch, `--pin` or `--pin-file` with nothing after it, the two together,
a share for no minutes -- is the program's own usage text, with 1;
`port-free` takes no option, so every one is its 2. `contract/verbs.txt`
lists the verbs, made from the dispatch in `main()`. **Run**:
`tests/shell/test-cli.sh`, every refusal and usage text of every verb, and
the unit tests of each parser.

The envelope is `{"ok": true, "message": ...}` or `{"ok": false, "error":
...}`, the same line on stderr where it is a failure, and stdout is only ever
one JSON document: the page and the scripts parse it whole. **Run**: every
verb's stdout, in `test-cli.sh` and `test-loopback.sh`.

## The daemon

**Starting before the network.** The shell starts the daemon at the login,
which may be before Wi-Fi has an address, and the kernel has then no interface
to join the discovery group on. The daemon says so once on stderr and tries
again every three seconds, its HTTP server answering meanwhile; it used to
end there, and nothing started it again until the next login. A port it
cannot bind is not mended by waiting, and is still exit 1, as no network is
for `discover`. The legacy scan below waits for an address too, so its one
turn is not spent on nothing. **Run**: `test-loopback.sh`, a daemon in a
network namespace whose loopback is down, which is then brought up, and a
`discover` that finds it.

**Discovery.** It announces this device to the multicast group 224.0.0.167,
port 53317, as it starts and every `--interval` seconds after (5 by default),
with a time to live of one hop, and listens there on a socket that shares the
port with SO_REUSEPORT, so the LocalSend app can hold it at the same time. An
announcement it hears is a peer; one that asks for an answer is answered over
HTTP first, `POST /api/localsend/v2/register` with this device's info, as the
protocol's section 3.1 orders it, by the scheme the announcer announced and,
for `https`, held to its certificate as `send` is (below). Where that fails,
the answer is a UDP datagram, this device's info with `announce` false, sent
to the group and its port, where every device listens: 3.1 allows it as "a
Multicast/UDP message" without saying where to, and LocalSend's app, while it
still had the fallback, sent its own to the group (its multicast service,
`lib/provider/network/multicast_provider.dart` at v1.8.0, commit 7c43eb8, and
`common/lib/src/discovery/multicast_discovery.dart` at v1.15.4, commit
fd8140b, both read). An earlier version sent the answer to the announcer's
address and the port it announced, which is its HTTP server's -- the one that
had just failed to answer -- and not where it listens for UDP, so the answer
reached nothing. The answer comes back to the daemon through the group, and it
passes over it, as over its own announcements, by its fingerprint. LocalSend's
current code answers no announcement by UDP, and takes every datagram it hears
for one to register with (`packages/core/src/multicast/mod.rs` and
`packages/core/src/discovery/mod.rs` at commit 0b4639a, read). Where nothing
has been heard after the first interval, it asks every address of each local
network's /24 once, by `register` -- section 3.2's legacy method, for networks
that drop multicast -- unless `--no-scan` says not to. The scan asks over
`http` alone: a device that serves only `https`, as a LocalSend app with its
encryption on does, is not found by it, since a probe has no announced
fingerprint to hold a certificate to. **Run**: `test-loopback.sh`, two daemons
that find each other by multicast and register with each other, in a network
of their own; and a stand-in announcing a device whose register refuses every
connection, listening on a socket bound to the group's own address, which the
kernel hands only what is sent to the group: both daemons' answers reach it,
`announce` false, naming each daemon and its port, and neither daemon lists
itself. **Read**: a real LAN's multicast, which no test here reaches; and the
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
to. An `https` peer's fingerprint is kept as it came, within that bound,
since it is what the peer's certificate is held to. The table holds 256 peers,
the stalest giving way. **Run**: the unit tests of each bound, the table's
cap, the port and the scheme, and `test-loopback.sh`'s peers.json.

**Receiving.** A `prepare-upload` (section 4.1) is answered in this order: a
400 for a body it cannot read, one that names a file id twice among them; a
PIN where one is set, its lockout first; 204 for no files; 409 while a
transfer is running or another prompt is on screen; a 500 where no tokens
can be made for it (below); and otherwise the island's prompt, each code the
one 4.1's table gives. A file id named twice was two files under one id,
whose session held two tokens under it, of which an upload could match only
the first: it never completed, and it held receiving shut to every other
sender until it was left idle for five minutes. The daemon writes
state.json's `pending` -- the peer, the first file's name, the number of
files and their bytes, a negative size counted as none and the sum
saturating, so that no size offered beside another can make it smaller than
a file may bring -- and waits up to sixty seconds for `decision`, which the
island writes `accept` or `decline` into. Anything but `accept`, silence
included, is `declined` and a 403; `accept` grants a session of one token
per file, in the sender's order, made before the person was asked. Each
`upload` (4.2) must come from the address the session was granted to, asked
first and alone, and bring the session's id and the file's token, both
compared in constant time whatever the other answers, and a
`Content-Length`, and no more bytes than the file was offered as, and is
taken once: an upload of a file already under way or arrived is answered
403, as LocalSend's own server answers it, and one that fails gives its file
back. It goes under the download directory with its folders kept, every
component reduced to a safe name and twelve deep at most, beside a file of the
same name as `name (1).ext` rather than over it, and refused if the path
resolves outside the directory. While it arrives it is
`.jayos-localsend-<uuid>.part` in the download directory itself, or in its own
folder where that is mounted there on its own, and takes its name once every
byte is on the disk, by a rename that never goes over a file (`renameat2` with
RENAME_NOREPLACE, or, on a filesystem without it, over an empty file made to
hold the name). So a file under its own name is a whole one, however the
daemon ended. A body short of its size, or one whose SHA-256 is not the one
offered, is deleted and the transfer `failed`, and the next daemon to start
deletes any `.part` of its own naming left in the download directory that
nothing holds a lock on. The last file makes the transfer `received`, which
names the file where there was one. A `cancel` (4.3) ends the session only for
the address it was granted to, its id compared the same way. A session its
sender has left alone for five minutes gives its place up. To the same address
asking again it gives it up once its last upload has failed, or once nothing
of it has arrived for five seconds, and only when the person has accepted: a
phone that lost its Wi-Fi in the middle of a file was told for five minutes
that another transfer was running, which was its own. Between two files of a
transfer that is going well it is not given up, since the next one's progress
would write over the question. Anybody else still gets 409. A `cancel` after a
failure ends the session and leaves the state saying `failed`, with its
reason. **Run**: `test-loopback.sh`, a send refused for its PIN with nothing
written, accepted with two files and a checksum, a file three chunks long
arriving byte for byte, the next free name, a decline, and the decision file
taken; and, with curl as the sender, a prompt's bytes over a size of i64's
largest beside one of its negative plus twelve, a file uploaded twice, the
second refused with no copy kept, and a file id named twice, refused 400 with
nothing asked; and the unit tests of the names, the depth, the reservation
racing in eight threads, the cancel's address, an upload's address, session
and token, the idle session, the PIN's lockout, the bytes offered, a file
taken once and a file id named twice, refused as a body and over a socket;
when a sender may start again; the two renames, over the names taken, eight
threads at once and a link; a file arriving, failing and settling; and
what a starting daemon removes and leaves. And, with curl sending slowly: a
file hidden while it arrives, its sender killed and nothing left, that sender
accepted again at once while another address is refused, a cancel after a
failure, and a daemon stopped mid-file and started again. **Read**: a power
cut, and a filesystem without RENAME_NOREPLACE, whose way is run by itself.

**What it will hold.** Sixty-four connections at once, each read for at most
sixty seconds idle and written for thirty; sixteen answers to announcements
at once, each a register that may wait three seconds, past which an
announcement goes unanswered; a request's head to 64 KiB and a hundred
headers; a metadata body to 4 MiB; a peer's answer to 1 MiB; and a PIN table
of 4,096 addresses. Five wrong PINs from one address lock that address out
for a minute. A PIN, an upload's session id and token, and a cancel's
session id each take the same time to compare wherever a guess differs from
them and however long the guess is: every byte of the right one is read,
with itself where the lengths differ, where `==`, which the session and the
token were compared with, stops at the first byte that differs, and nothing
bounds how often a sender may guess at a token. **Run**: the unit tests of
the connection cap, the PIN's lockout and its table, and the comparison,
over a PIN by value and over the upload's session and token and the
cancel's session by time: guesses at a secret a mebibyte long, wrong in its
first byte, in its last, a prefix and a byte too long, the fastest of eight
rounds of each within a quarter of one another, which they came within one
per cent of; and `test-loopback.sh`, three hundred announcements at once,
each naming a port that never answers, over which alpha holds a few dozen
threads at most.

**Its sockets, and its ids.** Every socket the daemon holds is closed
across an exec: std makes its own with O_CLOEXEC, and the two the program
makes through libc -- the group's, whose options go between socket() and
bind(), and `port-free`'s, bound with SO_REUSEADDR -- are made with
SOCK_CLOEXEC. Nothing here execs; a later version, or a library linked in,
that started a program would otherwise hand it the group's socket, to hold
and read the group on after the daemon had gone. Session ids, upload
tokens, download sessions and the ids `send` and `share` give their files
come from the kernel's generator through getrandom(2), which needs no file,
so a sandbox with no /dev, or a process out of descriptors, makes them all
the same. Where getrandom fails, none is made, and what wanted one is
refused: a prepare-upload with 500 before the person is asked anything, a
prepare-download with 500 and the page with a note, and `send` and `share`
with 1. An earlier version read /dev/urandom, and where it could not, made a
token from the clock, the pid and an address on the stack, which a peer
that knows the time it asked can guess. **Run**: the unit tests of the
flag on both sockets, of a mebibyte drawn twice, and of getrandom failing,
as a kernel without the call fails, at each of the calls a session of two
files makes and at a download's, through a switch compiled into tests
alone; and `test-loopback.sh`, the flags of every socket alpha holds, each
with O_CLOEXEC, and a share made with /dev/urandom bound to /dev/null, its
ids made and nothing said. **Read**: getrandom failing on a kernel, which
only that switch stands in for; a call it answers in part, which it never
does for the sixteen bytes an id takes; and an exec, which nothing here
makes.

## Sending

`send` finds the peer in peers.json by fingerprint or alias, and refuses one
whose address is not an IP address, since a name could send the file
anywhere. It offers each file by its name, size, a type from its extension
and, with `--checksum`, its SHA-256; asks with `prepare-upload` and the PIN
`--pin` or `--pin-file` gives, waiting seventy seconds for the person on the
other side; and uploads each file the peer accepted, in the peer's order,
streamed. Nothing bounds how long a file takes: each had fifteen minutes, and
one that needed longer failed at the same place every time. What ends an
upload is silence: ten seconds to be reached, sixty to take the next bytes,
which is what receiving gives a sender, and five minutes to answer once it has
them all, since a receiver may be checking a hash. Each answer the protocol
defines is said as itself: a PIN wanted or wrong, a decline, a peer busy, too
many tries. It writes state.json as it goes -- `pending` with `direction`
`send`, `sending` with a percentage, `sent` or `failed` -- and the session to
`session`, which `cancel` reads to tell the peer and which `send` removes
however the transfer ends. One that fails once the peer
has accepted is `failed`, and the peer is sent a `cancel`, so that it does not
hold its place for a transfer that is over. **Run**:
`test-loopback.sh`, between two daemons both ways, and `test-cli.sh`, a peer
never discovered, one named by a host name, a file that is not there, a peer
that does not answer, one that answers every upload with an error and one that
grants a file it was not offered; and the unit tests of an upload slower in
all than the silence allowed, which arrives, and of a peer that stops reading,
over `http` and `https`, which ends it.

**The PIN on the command line.** `--pin N` puts the PIN in argv, which every
account on the machine can read while the command runs, through
/proc/<pid>/cmdline, which is how `ps` shows it: it is kept, for a person at
a terminal who accepts that. `--pin-file PATH`, which `send` and `share`
both take, reads it from a file instead, and only where the file is the
caller's alone: a regular file, reached through no link at its own name,
owned by the effective uid and closed to its group and to others, 0600 or
less, as ssh holds a private key, since one of another account's, or one
others can read or write, is a PIN somebody else chose or the argv it stands
in for. Its one line is the PIN, the line break that ends it left behind;
an empty file, several lines, a control character, more than 256 bytes and
bytes that are not text are each refused, said, and so is a FIFO, at once,
without waiting for something to write to it. The file is read before
anything else is done, so a refusal leaves no trace of a transfer. The
environment would hide a PIN too, but the one variable this program reads
for a PIN, `LOCALSEND_PIN`, is the PIN receiving asks of senders, and read
by `send` it would go to every peer sent to. JayOS passes neither option.
**Run**: the unit tests of both parsers' spellings and refusals, and of
every mode open to others, a link, a directory, a FIFO answered within five
seconds, another account's file and each content refused; `test-cli.sh`, a
share whose PIN comes from a file, kept in share.json, a file at 0644 and
one at 0640 refused, a link, another account's and a missing one; and
`test-loopback.sh`, a send to beta with its PIN read from a file.

`cancel` tells the peer in `session` the transfer is over, gives up waiting
after five seconds, and says `cancelled`, as the send it ended does. With no
session there is no upload it can end, so it says that, and that a send still
waiting for an answer is stopped with Ctrl+C in its own terminal, and writes
nothing: a transfer arriving goes on, and is not its to end. **Run**:
`test-cli.sh`, with no session and with a peer that does not answer.

**A peer that announces `https`** -- a LocalSend app with its encryption on,
which is its default -- is reached through TLS that holds it to the
certificate it announced, for every request to it: `register`,
`prepare-upload`, `upload` and `cancel`. The SHA-256 of the certificate's DER
must be the fingerprint the peer announced, read in either case, whatever name
or address the certificate carries, as LocalSend's own client holds a peer:
the protocol's section 2 makes the fingerprint in that mode the certificate's
hash, and the certificates are self-signed, so no authority can vouch for one.
It is checked inside the handshake, so a device with any other certificate is
refused before a byte of the request is written, and `send` names the
certificate mismatch and both fingerprints; and the handshake's signature is
checked against that certificate as any is, so a device that presents the
certificate without its key gets no further. A peer listed as `https` with a
fingerprint that is not 64 hex digits is refused before it is dialled, and
`send` says so. A plain `http` peer is reached as before. The TLS is rustls
over aws-lc-rs, the program's one crypto provider, which offers the hybrid
post-quantum key exchange, X25519MLKEM768, first; a peer whose TLS has it,
as rustls with aws-lc-rs does, settles on it, so a recording of the
transfer is not opened by a key exchange broken later.

Each request to an `https` peer presents a certificate of this machine's, as
LocalSend's server requires unless it is serving its web page, taking any that
parses, is in date and is correctly self-signed: an ECDSA P-256 key and a
certificate it signs, made in memory the first time a run reaches an `https`
peer and never written to a file. A peer reads the sender as whoever holds
that key, and a LocalSend app that marked a device a favourite can take its
transfers without asking; a key in a file would be one whoever read it could
send as. What that costs is a lasting identity over `https`, so a transfer to
such a peer is asked about on the other side. The `prepare-upload` names this
machine by the certificate's fingerprint, since LocalSend's server answers 403
to a sender whose claim its certificate does not bear out; `register` names it
by the fingerprint it announces, which that server answers and does not
record, learning of this device from its announcements instead, as of any
device -- by the certificate's, it would be listed twice, once under a
fingerprint that changes every run. Receiving from an `https` peer is
unaffected: it sends to the `http` this device announces.

**Run**: the crate's tests, against a rustls server on loopback with a
certificate rcgen makes, which requires a client's certificate and, as
LocalSend's server does, takes one that is in date and correctly self-signed,
checked by holding it to itself as its own authority: the announced
fingerprint reaches it with this machine's certificate, in upper case or
lower; another is refused with nothing of the request read; the announced
certificate presented without its key is refused the same way; a malformed
fingerprint is refused before anything is dialled; an agent made for plain
`http` refuses an `https` address; the answer to an `https` announcement
registers over `https`, at the address the announcement came from; and a
`prepare-upload`, an `upload` and a `cancel` reach it in turn, the announced
fingerprint refused with 403 where the certificate's is taken. `test-cli.sh`:
a peer listed as `https` with no fingerprint to hold it to, and one at a
receiver that speaks no TLS, which reads nothing of the request. **Read**: a
LocalSend app, from LocalSend's code at commit 0b4639a --
`packages/core/src/http/client/server_cert_verifier.rs`,
`packages/core/src/http/server/common/client_cert_verifier.rs`,
`packages/core/src/http/server/mod.rs` and `v2.rs`,
`packages/core/src/crypto/cert.rs` and `packages/core/tests/v2_tls_pinning.rs`
-- read and not run. No LocalSend app has been sent to here.

**No proxy.** A request to a peer never goes through a proxy, whatever the
environment names. The HTTP client, ureq, takes `ALL_PROXY`, `HTTPS_PROXY` and
`HTTP_PROXY`, in either case, and `NO_PROXY` from the environment by default,
and an earlier version left it to: a proxy set for the web in the session
JayOS starts the program in carried `send`'s, `cancel`'s and the daemon's
requests to devices on this network, where it could not reach them, and saw
the names of the files on the way. **Run**: `test-cli.sh`, a `send` and a
`cancel` with all six naming a port nothing serves, both reaching the receiver
`tests/shell/lib/net.py` stands in for. **Read**: a real proxy.

## Sharing to a browser

The download API (section 5), for a device with no LocalSend on it. `share`
asks that a daemon answer on the port port.json names -- a port file outlives
its daemon -- resolves each file now, and records them in share.json for
thirty minutes, `--minutes` from one to a day, behind its own PIN, from
`--pin` or `--pin-file` (*Sending*), or else the PIN receiving asks. It prints
what it offers: the names, when it ends, whether it asks a PIN, and
`http://<address>:<port>/` for each IPv4 address of an interface that is up
and not loopback; `status` carries the same while the share lasts. Neither
ever prints the PIN or a path. The daemon reads share.json at each request, so
a share needs no restart: `GET /` is a page that asks for the PIN in a form
posted back, and lists the files, every name escaped, under a policy that lets
it run no script; `prepare-download` names the files and hands this address a
session; `download` sends a file, as an attachment, only to the address its
session was handed to, and only a file the share named, by an id the share
made. A refreshed page keeps its session, and a stopped share's sessions reach
nothing. `unshare` removes share.json. **Run**: `test-loopback.sh`, against a
daemon over loopback -- the page's three answers to a PIN, `prepare-download`
with and without one, a download byte for byte, `unshare`, and a stopped
share's session; `test-cli.sh`, `share`, `status`'s share and `unshare`
against a port held for a daemon, the PIN's four sources, an expired share and
a share's limits; and the unit tests, two of them end to end over a socket.
**Read**: a phone's browser, and the LocalSend app's own download client; a
page with addresses in it, since the suites' network has none but loopback's.

## The files

Under `$XDG_RUNTIME_DIR/quickshell/localsend/`, or the directory
`QS_RUN_LOCALSEND` names; `contract/runtime.txt` lists what is read, written
and removed of each, made from the code. Each is written whole, to a
temporary beside it renamed into its place, and the temporary is made new,
with O_EXCL after whatever stood at its name is taken away, so nothing is
written through a link planted there, and with mode 0600, so share.json,
which holds a share's own PIN, is its owner's alone. **Run**: the unit test of
the write over a link, and `test-loopback.sh`, share.json and state.json at
600.

**The directory itself** is used only where it is this account's own: every
verb that reads or writes there -- all but `port-free` -- asks first, before
it reads or writes anything there, binds a port or joins the group. Where
JayOS puts it, under $XDG_RUNTIME_DIR, it is the person's own;
`QS_RUN_LOCALSEND` can name any other, and one another account may write is
one it could plant files in. A link, anything but a directory, and a directory
of another account's are refused, with 1 and an envelope saying why and what
to do. One of this account's own that is open to others in any way -- writable
by its group or by others, as an earlier version made it under a umask of 002,
or only readable -- is made 0700, said once on stderr, and used: refused, as
it was, it stopped LocalSend outright for a person whose directory sat under
$XDG_RUNTIME_DIR, which is 0700 itself and where no other account could ever
have reached it. The name is asked of first, so that a link and anything but a
directory are each said as what they are; then the directory is opened with
O_DIRECTORY and O_NOFOLLOW, asked through that descriptor whose it is, and
closed through it, so the mode lands on the directory that was asked whose it
is, and a link at the name by then is refused, not followed. A missing
directory is made 0700, as is each parent made with it, where they were made
as the umask said, 0755 on most machines; a file's write makes it again the
same way, should it be taken away under a running daemon. `paths::widget_dir`
and `store::write_atomic` make the directories, each now differing from
JayOS's copy by that (`src/support/mod.rs`).

**Each file in it** is read only where it is this account's own: opened with
O_NOFOLLOW, so a link at its name is not followed, and O_NONBLOCK, so a FIFO
there does not hold the reader until something writes to it, and read only
where what was opened is a regular file owned by the effective uid. Anything
else is passed over as though it were absent, as a file that cannot be parsed
is, and said once on stderr, once for each name, since the daemon reads
share.json at every request. What is read there decides what is done -- the
daemon serves the files share.json names and takes `decision` as the person's
answer, `send` dials the address peers.json gives, `cancel` tells the peer
`session` names, and `status` is what the page shows -- and a directory
another account could once write may hold what it planted then, or a link to a
file of this account's own. Writing already held: each file is written to a
temporary made new with O_EXCL and renamed over its name, which follows no
link and replaces whatever stood there, and a removal takes a link away, never
what it names. settings.json, outside the directory and often a link into a
person's dotfiles, is read as before. **Run**: the unit tests of the
directory, closed from nine modes, 0777 and 0770 to 0755 and 0711 with the
sticky and setgid bits among them, and left at 0700, a link refused from the
name and from the descriptor with what it leads to left open, and a file,
nothing and another account's open directory refused and left as they were; of
the directories made 0700; and of the files, a decision and a share.json
reached through a link, a directory, a FIFO and another account's file holding
a share, each passed over; `test-cli.sh`, a missing directory made 0700 with
its parent, status, cancel, unshare, share and send each over a directory of
their own at 777, 770 or 755, closed, said once and answering as they would
anyway, one at 777 holding a planted link closed and the link passed over, and
a link and another account's directory refused; and links planted as
state.json, peers.json, port.json and session, a FIFO as port.json and another
account's share.json, each passed over and said; and `test-loopback.sh`, a
daemon closing its directory at 777 and listening, `discover` closing one at
770, both refused over a link before either binds anything, and a decision
planted as a link to an accept during a prompt, passed over while the prompt
waits on. **Read**: a name that changes between the name's test and the
descriptor's, which no test can make happen between the two, so the
descriptor's half is held to a link by being given one directly; and a hard
link planted to a file of this account's own, which the owner's test passes
and the kernel's fs.protected_hardlinks, on by default, keeps any other
account from making.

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
| `received` | `peer`, `total`, `dir`, and `file` where the session held one file: the name it really has, as a path within `dir` |
| `sent` | `peer`, `total` |
| `declined` | `peer` |
| `cancelled` | `peer`, from a peer's cancel; none, from `cancel` |
| `failed` | `peer`, `error`, and `file` where one file failed |

JayOS's island asks nothing for a send this machine offered, the `pending`
with `direction` `send`, and reads its percentage from `percent` alone.
JayOS finds the directory as this program does. The island's service, which
watches state.json, and its accept and decline buttons, which write
`decision`, take it from Paths.qml's `getRunPath("localsend")`, which reads
`QS_RUN_LOCALSEND` first, as `getRunDir` does, and never makes the
directory, so the directory is the one this program makes; the doctor takes
it from `${QS_RUN_LOCALSEND:-$QS_RUNTIME/quickshell/localsend}`; and the
LocalSend page builds no path to it, and asks `status`. **Run**:
`test-loopback.sh` holds every file a daemon, `discover`, `send` and `share`
wrote to the contract's lists, and `test-cli.sh` the files `status` reads
back. **Read**: the island and the doctor reading them, and the page reading
`status`, which are JayOS's, held there to the copy of `contract/` it
vendors.

## Settings

Read once, as a verb starts, and so by the daemon when the shell restarts it
as LocalSend's switch moves. The download directory is `LOCALSEND_DIR`, or the
shell's `localsendDir` in its settings.json, a leading `~` expanded -- the
field is a text box in the shell's settings -- or `~/Downloads/LocalSend`. The
PIN receiving asks, and a share without its own, is `LOCALSEND_PIN`, or
`localsendPin`; `send` reads neither, since its PIN is the receiver's, given
by `--pin` or `--pin-file`. An empty value of any of the four is none.
`LOCALSEND_DEBUG`, set even to nothing, puts the daemon's notes on stderr,
each request named by its method and path, never its query, which carries a
PIN, an upload's token and a session's id. settings.json is where
JayOS's paths.sh and Paths.qml put it, `QS_SHELL_DIR` and a running shell's
published root among the ways, by the copy of JayOS's `paths` in
`src/support/`. **Run**: `test-loopback.sh`, a daemon receiving into its
settings' `~/inbox` and another into its `LOCALSEND_DIR`, and one with
`LOCALSEND_DEBUG` set, whose log names the paths it was asked and carries no
`pin=`, `token=` or `sessionId=`; `test-cli.sh`, the PIN from each source and
an empty one; and the unit tests of `paths` and of the log's line.

## The network

UDP 53317 for discovery, TCP 53317 for the API where it is free, and the group
224.0.0.167, which some Android devices need, since they will not join a
group outside 224.0.0.0/24; `contract/network.txt` says the port and the
group, for JayOS's `localsend-setup.sh` and its firewall rule. **Read**: the
defaults and the Android claim, from the protocol's section 1.

## What has run, and what has only been read

Run, in a container that is not Arch: `cargo test`, 98 cases in the program and
38 in `src/support/`, among them three end to end over a socket on loopback
and eight with a rustls server on loopback standing in for an https peer;
`tests/shell/test-cli.sh`, 123 cases over the built program;
`tests/shell/test-loopback.sh`, 92 cases, with the daemons in a user, network,
UTS and PID namespace of their own, laid out for multicast without `ip`;
`tests/shell/test-packaging.sh` and `tests/shell/test-release.sh`, which
`docs/RELEASES.md` describes; `packaging/steps.sh build` and `check`, both
suites over the release build; rustfmt and Clippy 1.100 clean; the crate built
and tested with Rust 1.100.1, its `rust-version` 1.100; `cargo audit` finding
no advisory in Cargo.lock; both suites, and forty command lines byte for byte,
over JayOS's own build of the program, before the three changes named at the
top; a mutation of each of forty-one things the checks exist to catch, of
which every one changing what the program does was caught; and, over the three
changes, a mutation of each of twelve more, every one caught: the certificate
compared with the pin, the client certificate, the handshake's signature, a
fingerprint read in either case, a malformed one refused, the fingerprint a
`prepare-upload` claims, the scheme an announcement is answered by, an `https`
address refused where no pin was given, a mismatch said as itself, the proxy
ignored, the group the UDP answer goes to, and a daemon passing over its own
answer; and, over the six after them, a mutation of each of twelve more, every
one caught: X25519 offered alone, a file's upload taken without its claim, the
bytes offered summed plainly and only the prompt's sum put back, the log's
helper and its call each given the whole target again, the answers to
announcements unbounded, the temporary opened through a link, made without its
mode and made without the removal before it, and the release workflow's check
given a token that can write, and the workflow put back as one job; and, over
the six after those, a mutation of each of thirty more, every one caught, two
only once their test was made stronger: for the PIN file, its mode, owner and
link checks dropped, O_NONBLOCK dropped, the file ignored, and `--pin` taken
beside it; for the runtime directory, its mode, owner and link checks dropped,
the check left out of `cancel` and out of the daemon, and the 0700 left out of
`paths` and out of `store`; for the comparisons, `==` for an upload's token,
for its session -- unseen until the secrets the timing test guesses at were
made sixteen times longer -- and for a cancel's session, `&&` between the two,
a length that differs answered at once, a guess compared over its own length,
and the address left unasked; a file id named twice let through; the
close-on-exec flag dropped, and each socket made around the helper that sets
it; and for the generator, the clock in its place, the old reading of
/dev/urandom, the failure of a session's token -- unseen until the test could
fail one call of several -- of its id and of a download's session swallowed,
and a failed call taken as a filled buffer; and, over the change after those,
which makes a directory of this account's own 0700 where it refused it before
and holds each file in the directory to being this account's own, a mutation
of each of twenty-two more, every one caught, two only by what the refusal
says: the directory left as it was, closed without a word, followed through a
link from both halves of the check or from the descriptor's alone, closed
where another account owns it, and closed only where others may write it; the
name's own test for a link dropped, and for a directory, which the
descriptor's half refuses all the same and the refusal's words alone tell
apart; a file's link followed, another account's file read, a FIFO waited on,
what is not a regular file read, a file passed over without a word, and each
of the eight reads put back as it was -- status's three, share.json's, the
decision, send's peers.json, cancel's session and share's port.json -- and the
contract's generator left untaught; and the check left out of `cancel`, out of
the daemon and the 0700 out of `paths`, run again under the new rule, still
caught. Thirty runs of the unit tests, and fifteen of the timing test beside
six busy loops on four cores, failed none. ShellCheck was clean over every
script before the three changes, and has not been run since: it is not
installed where the later changes, these last among them, were made, so
`tools/check.sh` ends on that step not exercised, exit 2, every other step
passing.

Read, not run: another LocalSend implementation, on a phone or a desktop,
among them one with its encryption on, for which LocalSend's code is read; a
real network's multicast and its legacy scan; a real proxy; a browser other
than curl; a kernel whose getrandom fails, and an exec, which nothing here
makes; and JayOS's own readers of what this prints, which its suites hold to
the vendored contract.
