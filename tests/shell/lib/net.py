"""Loopback laid out for multicast, ports held, and stand-in peers, for
tests/shell's suites.

    python3 -I net.py loopback       in a network namespace of the suite's own:
                                     lo up and multicast, 192.0.2.1/24 beside
                                     127.0.0.1, and 224.0.0.0/4 routed by lo
    python3 -I net.py listen         listen on a free TCP port of 0.0.0.0,
                                     print it, and hold it until killed
    python3 -I net.py hold PORT      bind TCP PORT of 0.0.0.0 without
                                     listening, print it, and hold it until
                                     killed
    python3 -I net.py peer LOG [unknown | fails | waits]
                                     a receiver on a free TCP port of
                                     127.0.0.1, its port printed, answering
                                     the requests `send` and `cancel` make
                                     until killed, each one's path and the
                                     bytes of its body a line of LOG; with
                                     `unknown` it grants a file nobody
                                     offered, and with `fails` it answers
                                     every upload with 500, and
                                     with `waits` it does so only once it has
                                     had a cancel
    python3 -I net.py announce GROUP PORT FINGERPRINT SECONDS [EXPECTED...]
                                     announce a device whose HTTP API nothing
                                     serves, and print, a line of JSON each,
                                     the datagrams that reach GROUP:PORT for
                                     SECONDS, or until every EXPECTED
                                     fingerprint has answered
    python3 -I net.py flood GROUP PORT COUNT TARGET
                                     announce COUNT devices to GROUP:PORT at
                                     once, each its own fingerprint, all
                                     naming TARGET as their HTTP port

Exit 0 when done, 1 when the kernel refused, with its reason on stderr.

WHY NOT `ip`. The suites run where makepkg's check runs, and iproute2 is
one more package that may not be there; what the layout needs is three
ioctls, which the standard library reaches through fcntl and ctypes.

WHY EACH PIECE OF THE LAYOUT. A new network namespace holds a loopback that
is down, and no route to anything. The daemon joins 224.0.0.167 naming no
interface, and announces to it naming none, so the kernel looks the group up
in the routing table for both: 224.0.0.0/4 through lo is that route, and lo
is marked multicast to carry it. 127.0.0.1 is of host scope, which the kernel
will not take as the source of a datagram sent by such a route, so a
datagram's sender read as 0.0.0.0; 192.0.2.1, a documentation address (RFC
5737) of global scope on lo, is what it takes instead, so every announcement
here comes from an address, as one from a host on a LAN does.

WHY A PORT HELD WITHOUT LISTENING. Bound, the port is not free to bind, so a
daemon takes another; not listening, a connection to it is refused at once,
which is what a peer at an address that serves nothing answers.

WHY A RECEIVER THAT ANSWERS SO LITTLE. It stands in for a device the program
sends to, and what a suite asks of it is that a request reached it: so it
grants every file offered, takes every upload, and writes down what came,
with none of the checks a real receiver makes. The standard library's HTTP
server is enough for that, and HTTP/1.0, its default, closes each connection
after its answer.

WHY A FLOOD. An announcement asks to be answered, and each answer is a
thread of the daemon's registering with the announcer; what a suite asks is
how many such threads a burst of announcements gets. TARGET is a port that
listens and never accepts, so each register waits out its timeout, as one
to an address that never answers does, and the threads are all there to be
counted at once.

WHY AN ANNOUNCER THAT LISTENS ON THE GROUP'S ADDRESS. A device that cannot
be registered with is answered by a datagram, and what a suite asks is where
it goes. A socket bound to the group's address, where the daemons bind
0.0.0.0, is handed only the datagrams sent to the group: an answer sent to
the announcer's own address could not reach it, so one that does was sent to
the group. The port the announcement names is held without listening, so the
register the answer falls back from is refused at once.
"""

import ctypes
import fcntl
import http.server
import json
import signal
import socket
import struct
import sys
import threading
import time

SIOCADDRT = 0x890B
SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
SIOCSIFADDR = 0x8916
SIOCSIFNETMASK = 0x891C
IFF_UP = 0x1
IFF_MULTICAST = 0x1000
RTF_UP = 0x1


def sockaddr(address):
    """A struct sockaddr_in, as an ifreq or an rtentry holds one."""
    return struct.pack("HH4s8s", socket.AF_INET, 0, socket.inet_aton(address), b"\0" * 8)


def ifreq(name, payload):
    """A struct ifreq: the interface's name, then sixteen bytes of union."""
    return struct.pack("16s16s", name.encode(), payload)


def loopback():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    flags = struct.unpack("16sH14s", fcntl.ioctl(s, SIOCGIFFLAGS, ifreq("lo", b"\0" * 16)))[1]
    fcntl.ioctl(s, SIOCSIFFLAGS, ifreq("lo", struct.pack("H14s", flags | IFF_UP | IFF_MULTICAST, b"\0" * 14)))
    # A label of lo's own, as `ip addr add ... dev lo label lo:1` makes.
    fcntl.ioctl(s, SIOCSIFADDR, ifreq("lo:1", sockaddr("192.0.2.1")))
    fcntl.ioctl(s, SIOCSIFNETMASK, ifreq("lo:1", sockaddr("255.255.255.0")))
    # struct rtentry, laid out by the platform's own alignment, and padded
    # at its end to that alignment as the C struct is: the kernel copies the
    # whole struct, trailing padding and all.
    device = ctypes.create_string_buffer(b"lo")
    route = struct.pack(
        "L16s16s16sHhLPhPLLH0L",
        0,
        sockaddr("224.0.0.0"),
        sockaddr("0.0.0.0"),
        sockaddr("240.0.0.0"),
        RTF_UP,
        0,
        0,
        0,
        0,
        ctypes.addressof(device),
        0,
        0,
        0,
    )
    fcntl.ioctl(s, SIOCADDRT, route)


def held(listening, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("0.0.0.0", port))
    if listening:
        s.listen(16)
    print(s.getsockname()[1], flush=True)
    # Held until the suite kills it: the socket closes with the process.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    while True:
        signal.pause()


def peer(log, fault=None):
    cancelled = threading.Event()

    class Receiver(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            path = self.path.partition("?")[0]
            with open(log, "a", encoding="utf-8") as out:
                out.write(f"{path} {len(body)}\n")
            if path.endswith("/prepare-upload"):
                offered = json.loads(body or b"{}").get("files") or {}
                if fault == "unknown":
                    offered = ["never-offered"]
                self.answer({"sessionId": "stand-in", "files": {f: "token-" + f for f in offered}})
            elif path.endswith("/upload") and fault in ("fails", "waits"):
                if fault == "waits":
                    cancelled.wait(20)
                self.answer({"message": "Unknown error by receiver"}, 500)
            elif path.endswith(("/upload", "/cancel", "/register")):
                if path.endswith("/cancel"):
                    cancelled.set()
                self.answer({})
            else:
                self.answer({}, 404)

        def answer(self, reply, status=200):
            data = json.dumps(reply).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    print(server.server_address[1], flush=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    server.serve_forever()


def announce(group, port, fingerprint, seconds, expected):
    refused = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    refused.bind(("0.0.0.0", 0))
    heard = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Beside the daemons, which hold the port with both.
    heard.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    heard.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    heard.bind((group, port))
    membership = struct.pack("4s4s", socket.inet_aton(group), socket.inet_aton("0.0.0.0"))
    heard.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)

    message = {
        "alias": "stand-in",
        "version": "2.1",
        "deviceModel": "stand-in",
        "deviceType": "desktop",
        "fingerprint": fingerprint,
        "port": refused.getsockname()[1],
        "protocol": "http",
        "download": False,
        "announce": True,
    }
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    sender.sendto(json.dumps(message).encode(), (group, port))

    waiting = set(expected)
    deadline = time.monotonic() + seconds
    while not expected or waiting:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        heard.settimeout(left)
        try:
            data, _ = heard.recvfrom(65536)
        except socket.timeout:
            break
        try:
            answer = json.loads(data)
        except ValueError:
            continue
        # Its own announcement comes back to it through the group.
        if not isinstance(answer, dict) or answer.get("fingerprint") == fingerprint:
            continue
        print(json.dumps(answer), flush=True)
        if answer.get("announce") is False:
            waiting.discard(answer.get("fingerprint"))


def flood(group, port, count, target):
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    for n in range(count):
        message = {
            "alias": f"flood-{n}",
            "version": "2.1",
            "deviceModel": "stand-in",
            "deviceType": "desktop",
            "fingerprint": f"flood-{n}",
            "port": target,
            "protocol": "http",
            "download": False,
            "announce": True,
        }
        sender.sendto(json.dumps(message).encode(), (group, port))


def main(argv):
    try:
        if argv[1:] == ["loopback"]:
            loopback()
        elif argv[1:] == ["listen"]:
            held(True, 0)
        elif len(argv) == 3 and argv[1] == "hold" and argv[2].isdigit():
            held(False, int(argv[2]))
        elif len(argv) in (3, 4) and argv[1] == "peer" and argv[3:] in ([], ["unknown"], ["fails"], ["waits"]):
            peer(*argv[2:])
        elif len(argv) >= 6 and argv[1] == "announce" and argv[3].isdigit() and argv[5].isdigit():
            announce(argv[2], int(argv[3]), argv[4], int(argv[5]), argv[6:])
        elif len(argv) == 6 and argv[1] == "flood" and all(a.isdigit() for a in argv[3:]):
            flood(argv[2], int(argv[3]), int(argv[4]), int(argv[5]))
        else:
            print(
                "usage: net.py loopback | listen | hold PORT | peer LOG [unknown | fails | waits]"
                " | announce GROUP PORT FINGERPRINT SECONDS [EXPECTED...]"
                " | flood GROUP PORT COUNT TARGET",
                file=sys.stderr,
            )
            return 2
    except OSError as error:
        print(f"net.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
