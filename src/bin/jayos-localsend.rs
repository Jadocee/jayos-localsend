//! LocalSend v2 protocol, for the shell's dynamic island.
//!
//! Implements the protocol directly rather than driving the LocalSend app,
//! which exposes no IPC. Both can run at the same time: the port is carried in
//! every announcement, so when the default is already taken this binds an
//! ephemeral one and advertises that instead.
//!
//!     jayos-localsend daemon              discovery + HTTP server (the normal mode)
//!     jayos-localsend discover [-t N]     one-shot peer scan, as JSON
//!     jayos-localsend send <peer> <file>... [--pin N | --pin-file PATH] [--checksum]
//!     jayos-localsend cancel              end the upload under way
//!     jayos-localsend status              current state, as JSON
//!     jayos-localsend share [--pin N | --pin-file PATH] [--minutes M] [--checksum] <file>...
//!                                         offer files to a browser (spec 5)
//!     jayos-localsend unshare             stop offering them
//!     jayos-localsend port-free [PORT]    whether the port can be bound, as
//!                                         the exit status alone
//!
//! `--pin N` puts the PIN in argv, which every account on the machine can
//! read while the command runs; `--pin-file PATH` reads it from a file of the
//! caller's own instead (`read_pin_file`).
//!
//! State for the shell is written to $XDG_RUNTIME_DIR/quickshell/localsend/:
//!     peers.json     discovered peers
//!     state.json     the current transfer
//!     decision       written by the island: "accept" or "decline"
//!     share.json     written by `share`: what the download API offers
//!     port.json      written by `daemon`: the port it got
//!     session        written by `send`: the session `cancel` ends
//!
//! The download API (spec 5) serves only the files `share` named, for as
//! long as it said: `http://<this machine>:<port>/` is a page listing them
//! for a browser, and `prepare-download` and `download` are the protocol's
//! routes for anything else. The PIN is the share's own, or else the one
//! receiving asks for, checked under the same lockout.
//!
//! Reference: LocalSend Protocol v2.2, <https://github.com/localsend/protocol>
//!
//! WHAT THE RUST DOES DIFFERENTLY, AND WHY
//!
//! *Threads and blocking IO, not async.* A transfer is one file on one socket
//! written to one file descriptor; a thread per transfer says exactly that,
//! and the Python it replaces was shaped the same way.
//!
//! *The HTTP server is written out here.* Nothing in the dependency set serves
//! HTTP, and what the spec needs is small: five routes, no TLS, no routing
//! table, bodies that are either metadata or a length-delimited stream.
//!
//! *Every socket has a timeout*, including the accepted connections the
//! Python left blocking forever. A peer that opens a connection and says
//! nothing used to hold a thread for the life of the daemon.
//!
//! *Objects whose order is meaningful go through `Ordered`, not `Value`.* A
//! Python dict keeps insertion order; serde_json's Map is a BTreeMap and
//! sorts. For `files` -- offered, accepted, uploaded -- that order is the
//! sender's choice and the order the island names, so it is carried through
//! rather than rebuilt alphabetically from uuids.
//!
//! *`send` and `cancel` print their line inside the JSON envelope* the rest of
//! these helpers use. They are the two commands a person runs by hand rather
//! than the shell running, and their text is unchanged -- but stdout here is
//! JSON by convention, and one program breaking that is how a caller learns
//! not to trust it.
//!
//! WHAT THE CALLERS READ
//!
//! JayOS runs this command from /usr/bin and reads what contract/ lists and
//! nothing else. Its island starts `daemon`, reads state.json and writes
//! `decision`; its LocalSend page reads `status`; localsend-setup.sh asks
//! `port-free`; and localsend-send.sh runs `discover`, then `send` with the
//! fingerprint of the device picked. localsend-setup.sh and JayOS's doctor
//! find the daemon by its command line, `jayos-localsend daemon`, so the
//! program's name and the verb's are part of the contract too, and the
//! doctor reads port.json and peers.json. contract/README.md says which
//! file holds which, and tools/contract.sh makes them from this code.

use jayos_localsend::support::sha256::Sha256;
use jayos_localsend::support::{self, cli, cli::Args, emit, paths, store, sysfs};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConnection, DigitallySignedStruct, OtherError};
use rustls::{SignatureScheme, StreamOwned};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{Buffers, ConnectionDetails, Connector, Either, LazyBuffers};
use ureq::unversioned::transport::{NextTimeout, TcpConnector, Transport, TransportAdapter};

/// Spec section 1. The multicast group is 224.0.0.167 specifically because
/// some Android devices reject any group outside 224.0.0.0/24.
const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
const DEFAULT_PORT: u16 = 53317;
const PROTOCOL_VERSION: &str = "2.1";
const API: &str = "/api/localsend/v2";

/// How long a prepare-upload waits for the user to accept or decline. The
/// sender is blocked for this whole period, so it has to be long enough to
/// notice the island but short enough not to look hung.
const DECISION_TIMEOUT: Duration = Duration::from_secs(60);

const CHUNK: usize = 256 * 1024;

/// A metadata body -- register, prepare-upload -- read into memory.
///
/// The Python read `Content-Length` bytes whatever it claimed, so a peer that
/// announced a ten gigabyte prepare-upload got ten gigabytes of allocation
/// before anything looked at it. A transfer's own bytes are streamed and are
/// not subject to this; nothing legitimate sends metadata anywhere near the
/// cap.
const MAX_META_BODY: u64 = 4 * 1024 * 1024;

/// Request line and headers together, matching what Python's http.server
/// accepted before it gave up with 414/431.
const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;

/// A response body from a peer -- its device info, or a session -- read into
/// memory.
const MAX_RESPONSE: u64 = 1024 * 1024;

/// Idle time on an accepted connection before it is dropped.
///
/// Not in the Python, which had none: an accepted socket blocked forever
/// waiting for a request line that might never come, holding a thread each
/// time. Sixty seconds is far longer than any gap inside a real transfer --
/// the sender is streaming -- and far shorter than forever.
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECTION_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// How many connections may be in a handler at once.
///
/// The read timeout above bounds how LONG one connection holds a thread. It
/// says nothing about how MANY: `serve_forever` spawned a thread per accepted
/// socket with no ceiling, so anyone on the network could open sockets as fast
/// as the kernel would accept them and get a thread each, every one of them
/// with an 8 MiB stack reserved and sixty seconds to sit in. It costs an
/// attacker one `connect` per thread and nothing else -- no PIN, no session,
/// not a single byte sent -- and the daemon runs inside the user's graphical
/// session, so what runs out is the session's memory.
///
/// A transfer uses one connection per file and LocalSend does not open them by
/// the hundred; 64 is well past any real sender and small enough that the
/// worst case is bounded thread stacks rather than unbounded ones. Past it the
/// socket is closed at once rather than queued: a refused connection is
/// something the sender retries, and a queue is the same unbounded growth in a
/// different container.
const MAX_CONNECTIONS: usize = 64;

/// The reply to an announcement (spec 3.1), and the legacy subnet probe (3.2).
const REGISTER_TIMEOUT: Duration = Duration::from_secs(3);

/// How many announcements may be being answered at once.
///
/// Each answer is a thread that registers with the announcer, and may wait
/// REGISTER_TIMEOUT for it -- and an announcement is one unauthenticated
/// datagram whose source anybody on the network can write. Answered without
/// a bound, a few thousand of them a second, naming an address that never
/// answers, held a thread and a socket each, for the reason MAX_CONNECTIONS
/// gives: the session's memory, and its file descriptors, run out. Past the
/// bound an announcement goes unanswered; a real device announces again
/// within seconds, and is heard by its announcement whether or not it is
/// answered.
const MAX_REPLIES: usize = 16;
const SCAN_TIMEOUT: Duration = Duration::from_millis(400);
const SCAN_WORKERS: usize = 64;

/// The sender's own deadlines. prepare-upload has to outlast the receiver's
/// decision prompt.
const PREPARE_TIMEOUT: Duration = Duration::from_secs(70);
const CANCEL_TIMEOUT: Duration = Duration::from_secs(5);

/// An upload's deadlines, none of them on its length: it is a whole file over
/// a link of unknown speed, and the fifteen minutes one request was given
/// ended every file that needed longer, at the same place each time it was
/// tried. What ends one is silence. The peer has `UPLOAD_CONNECT_TIMEOUT` to
/// be reached, `UPLOAD_SILENCE` to take the next bytes, which is what
/// receiving gives a sender (`CONNECTION_READ_TIMEOUT`), and
/// `UPLOAD_ANSWER_TIMEOUT` to answer once it has them all: a receiver may
/// write a large file out, or check its hash, before it does.
const UPLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UPLOAD_SILENCE: Duration = Duration::from_secs(60);
const UPLOAD_ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

/// How long the daemon waits before it tries the discovery group again, where
/// there was no network to join it on.
const GROUP_RETRY: Duration = Duration::from_secs(3);

/// How long `share` offers its files when not told: long enough to read the
/// address out to somebody across the room, short enough that a share nobody
/// stopped is not left serving for the rest of the session.
const SHARE_MINUTES_DEFAULT: u64 = 30;
/// The longest a share may be asked to last. A day is past any hand-off.
const SHARE_MINUTES_MAX: u64 = 24 * 60;
/// Download sessions held at once, one per address that opened the share.
/// Bounded for the reason the peer table is: anyone on the network can ask.
const MAX_DOWNLOAD_SESSIONS: usize = 64;

const COMMANDS: [&str; 7] = ["daemon", "discover", "send", "cancel", "status", "share", "unshare"];

// ── configuration ────────────────────────────────────────────────────────────

/// Everything read once at startup, as the Python's module-level constants
/// were. A settings change is picked up when the daemon restarts, which is
/// what the shell does when the toggle moves.
#[derive(Debug)]
struct Cfg {
    /// The runtime directory, made 0700 where it was missing
    /// (`paths::widget_dir`), and used only once `own_run_dir` has said it
    /// is this account's own.
    run: PathBuf,
    download_dir: PathBuf,
    pin: String,
    debug: bool,
}

static CFG: OnceLock<Cfg> = OnceLock::new();

fn cfg() -> &'static Cfg {
    CFG.get_or_init(Cfg::load)
}

impl Cfg {
    fn load() -> Cfg {
        let settings: Value = store::read_json(paths::settings_path()).unwrap_or(Value::Null);

        // Environment wins, so a one-off override still works.
        let download_dir = env_nonempty("LOCALSEND_DIR")
            .or_else(|| setting(&settings, "localsendDir"))
            // Through expanduser, which `send` has always used for the files
            // it is given.
            //
            // This one did not, "matching the Python" -- but the Python was
            // wrong and the field is a TEXT BOX in the settings panel labelled
            // "Where received files are saved". Someone typing the obvious
            // "~/Downloads" got a RELATIVE path: received files landed in a
            // directory called "~" under whatever the daemon's working
            // directory happened to be, which is wherever quickshell was
            // launched from. Nothing reported an error; the files were simply
            // not where the panel said they would be.
            .map(|dir| expanduser(&dir))
            .unwrap_or_else(|| paths::home().join("Downloads/LocalSend"));

        let pin = env_nonempty("LOCALSEND_PIN")
            .or_else(|| setting(&settings, "localsendPin"))
            .unwrap_or_default();

        Cfg {
            run: paths::run_dir("localsend"),
            download_dir,
            pin,
            debug: std::env::var_os("LOCALSEND_DEBUG").is_some(),
        }
    }

    fn peers_file(&self) -> PathBuf {
        self.run.join("peers.json")
    }
    fn state_file(&self) -> PathBuf {
        self.run.join("state.json")
    }
    fn decision_file(&self) -> PathBuf {
        self.run.join("decision")
    }
    fn port_file(&self) -> PathBuf {
        self.run.join("port.json")
    }
    fn session_file(&self) -> PathBuf {
        self.run.join("session")
    }
    fn share_file(&self) -> PathBuf {
        self.run.join("share.json")
    }
}

/// Whether the runtime directory may be used: a directory, not a link, owned
/// by the effective uid. One that is open to other accounts in any way is
/// made 0700 first, and the mode it had comes back, for the caller to say;
/// `None` where it was its owner's alone already. The reason it may not be
/// used, where it may not; `paths::run_dir` has already made it 0700 where it
/// was missing.
///
/// WHY EVERY VERB ASKS. What is read there decides what is done: the daemon
/// serves the files share.json names and takes `decision` as the person's
/// answer to a prompt, `send` sends to the address peers.json gives, `cancel`
/// tells whichever peer `session` names, and `status` is what the LocalSend
/// page shows. Where JayOS puts the directory, under $XDG_RUNTIME_DIR, it is
/// the person's own; QS_RUN_LOCALSEND can name any other, and in one that
/// another account may write, that account can plant any of those files,
/// or swap one this program wrote for its own -- O_EXCL keeps a write from
/// going through a link, not a file from being replaced after it. So each
/// verb that reads or writes there asks, before it reads or writes anything
/// there, binds a port or joins the group; `port-free`, which touches
/// nothing there, does not.
///
/// WHY CLOSED, NOT REFUSED. A directory of this account's own that others
/// may write was refused, and that stopped LocalSend outright for a person
/// whose earlier version had made it under a umask of 002 -- though under
/// $XDG_RUNTIME_DIR, which is 0700, no other account could ever have reached
/// it. Its owner may close it, so the program does, and says so, as soon as
/// it is asked. What another account may have planted in it before then is
/// the other half, and each file is held to its own terms as it is read
/// (`read_own`). A directory of another account's, a link and anything but
/// a directory are refused as they were: none is this program's to change.
///
/// Asked of the name first, so that a link and anything but a directory are
/// each said as what they are; then of the directory itself, by
/// `close_to_others`.
fn own_run_dir(dir: &Path) -> Result<Option<u32>, String> {
    let shown = dir.display();
    // symlink_metadata: a link at the directory's name is refused, not
    // followed to whatever it points at, which whoever made the link chose.
    let named = fs::symlink_metadata(dir).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            format!("the runtime directory {shown} is missing and could not be made, {RUN_REFUSED}")
        } else {
            format!("the runtime directory {shown} could not be read ({e}), {RUN_REFUSED}")
        }
    })?;
    if named.file_type().is_symlink() {
        return Err(format!(
            "the runtime directory {shown} is a link, not a directory, {RUN_REFUSED}"
        ));
    }
    if !named.is_dir() {
        return Err(format!("the runtime directory {shown} is not a directory, {RUN_REFUSED}"));
    }
    close_to_others(dir)
}

/// How a refusal of the runtime directory ends: what it kept from happening.
const RUN_REFUSED: &str = "so nothing was read from it or written to it";

/// The directory at `dir`, opened with O_DIRECTORY and O_NOFOLLOW, asked
/// whose it is, and made 0700 through that descriptor where it is this
/// account's and open to others: the mode it had, or `None` where it was
/// closed already. The mode lands on the directory that was asked whose it
/// is, rather than on whatever the name holds by the time a chmod of the name
/// reached it, and a link at the name by then is refused, not followed.
fn close_to_others(dir: &Path) -> Result<Option<u32>, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let shown = dir.display();
    // A link is ENOTDIR with O_DIRECTORY beside O_NOFOLLOW, where O_NOFOLLOW
    // alone answers ELOOP.
    let opened = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ENOTDIR | libc::ELOOP) => format!(
                "the runtime directory {shown} is a link, or not a directory, {RUN_REFUSED}"
            ),
            _ => format!("the runtime directory {shown} could not be opened ({e}), {RUN_REFUSED}"),
        })?;
    let meta = opened.metadata().map_err(|e| {
        format!("the runtime directory {shown} could not be read ({e}), {RUN_REFUSED}")
    })?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(format!(
            "the runtime directory {shown} belongs to uid {}, not to this account (uid {euid}), \
             {RUN_REFUSED}: point QS_RUN_LOCALSEND at a directory of this account's own",
            meta.uid()
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 == 0 {
        return Ok(None);
    }
    opened.set_permissions(fs::Permissions::from_mode(0o700)).map_err(|e| {
        format!(
            "the runtime directory {shown} is open to other accounts (mode {mode:04o}) and could \
             not be made 0700 ({e}), {RUN_REFUSED}"
        )
    })?;
    Ok(Some(mode))
}

/// `own_run_dir` over this run's directory, for a verb to begin with: its
/// refusal, printed, where the directory may not be used, and `None` where
/// the verb goes on, having said on stderr, in one line, that it closed the
/// directory where it had to.
fn refused_run_dir() -> Option<ExitCode> {
    let dir = &cfg().run;
    match own_run_dir(dir) {
        Ok(None) => None,
        Ok(Some(was)) => {
            eprintln!(
                "jayos-localsend: the runtime directory {} was open to other accounts (mode \
                 {was:04o}), so it was made 0700",
                dir.display()
            );
            None
        }
        Err(refusal) => Some(emit::failure(refusal)),
    }
}

/// A file under the runtime directory, read where it is this account's own:
/// `None` where it is absent, which is said of nothing, and where it is not
/// this account's own, which is said once on stderr and taken as absent, as
/// a file that cannot be parsed is.
///
/// Opened with O_NOFOLLOW, so a link at its name is not followed, and with
/// O_NONBLOCK, so a FIFO at its name does not hold the reader until something
/// writes to it; then asked, of what was opened, whether it is a regular file
/// owned by the effective uid. A directory other accounts could write may
/// hold what one of them planted there -- a share.json naming this account's
/// files for the daemon to serve, a decision of "accept", a peers.json that
/// sends to their address, a session that cancels at it -- or a link to a
/// file of this account's own, which would be read as this program's state.
/// Writing needed nothing more than it does: every file is written to a
/// temporary made new and renamed over the name (`store::write_atomic`),
/// which follows no link and replaces whatever stood there, and taking one
/// away takes a link, never what it names. settings.json is not read this
/// way: it is the person's own configuration, outside the directory, and
/// often a link into a tree of their dotfiles.
fn read_own(path: impl AsRef<Path>) -> Option<String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let path = path.as_ref();
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            refused_read(
                path,
                "it is a link, and nothing in the runtime directory is read through one",
            );
            return None;
        }
        Err(e) => {
            refused_read(path, &e.to_string());
            return None;
        }
    };
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(e) => {
            refused_read(path, &e.to_string());
            return None;
        }
    };
    if !meta.is_file() {
        refused_read(path, "it is not a regular file");
        return None;
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        refused_read(path, &format!("it belongs to uid {}, not to this account", meta.uid()));
        return None;
    }
    let mut text = String::new();
    match (&file).read_to_string(&mut text) {
        Ok(_) => Some(text),
        Err(e) => {
            refused_read(path, &e.to_string());
            None
        }
    }
}

/// `read_own`, parsed: `None` where it is absent, refused or not the JSON it
/// should be, the last said on stderr as `store::read_json` says it.
fn read_own_json<T: serde::de::DeserializeOwned>(path: impl AsRef<Path>) -> Option<T> {
    let path = path.as_ref();
    let text = read_own(path)?;
    match serde_json::from_str(&text) {
        Ok(value) => Some(value),
        Err(e) => {
            eprintln!("warning: ignoring unreadable {}: {e}", path.display());
            None
        }
    }
}

/// A file `read_own` passed over, said on stderr once for each name: the
/// daemon reads share.json at every request and every announcement, and one
/// line each time would fill the shell's log with the same line.
fn refused_read(path: &Path, why: &str) {
    static SAID: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    if lock(SAID.get_or_init(Mutex::default)).insert(path.to_path_buf()) {
        eprintln!("warning: ignoring {}: {why}", path.display());
    }
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

/// Read a key from settings.json.
///
/// Without this the Settings panel would show controls that change nothing:
/// the value would be persisted and then ignored, which is worse than not
/// offering the control at all.
fn setting(settings: &Value, key: &str) -> Option<String> {
    settings.get(key).and_then(Value::as_str).map(str::to_string).filter(|v| !v.is_empty())
}

fn debug(args: fmt::Arguments<'_>) {
    if cfg().debug {
        eprintln!("[localsend] {args}");
    }
}

// ── shared state ─────────────────────────────────────────────────────────────

/// Seconds since the epoch, as the state files carry it.
///
/// JayOS's IslandService.qml compares this against `Date.now() / 1000` with a
/// five minute window, so whole seconds are as much resolution as anything
/// reads.
fn now_secs() -> i64 {
    support::now_unix()
}

/// A key given as null is one this state has nothing for, and is left out.
fn set_state(fields: Value) {
    let mut map = match fields {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    map.retain(|_, value| !value.is_null());
    map.insert("updated".into(), json!(now_secs()));
    // Swallowed rather than propagated: in the Python a failed state write
    // landed inside the upload's `except OSError` and failed the transfer. A
    // widget's progress file is not worth losing a file over.
    if let Err(e) = store::write_json(cfg().state_file(), &Value::Object(map)) {
        debug(format_args!("could not write state: {e}"));
    }
}

/// A JSON object with its key order kept.
///
/// serde_json without `preserve_order` sorts keys, and two places here care
/// which entry is *first*: the island names one file out of a set in the
/// accept prompt, and `send` uploads in the order the files were given. Both
/// are cosmetic on their own; both look like a bug when the name shown is not
/// the file you sent.
#[derive(Debug, Clone, Default)]
struct Ordered(Vec<(String, Value)>);

impl Ordered {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    fn first(&self) -> Option<&Value> {
        self.0.first().map(|(_, v)| v)
    }
    fn get(&self, key: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    fn iter(&self) -> impl Iterator<Item = &(String, Value)> {
        self.0.iter()
    }
    fn values(&self) -> impl Iterator<Item = &Value> {
        self.0.iter().map(|(_, v)| v)
    }
    fn push(&mut self, key: String, value: Value) {
        self.0.push((key, value));
    }
}

impl Serialize for Ordered {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Ordered {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct InOrder;

        impl<'de> Visitor<'de> for InOrder {
            type Value = Ordered;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut access: M) -> Result<Ordered, M::Error> {
                let mut out = Vec::with_capacity(access.size_hint().unwrap_or(0));
                while let Some((k, v)) = access.next_entry::<String, Value>()? {
                    out.push((k, v));
                }
                // A key named twice is refused, as a struct refuses a field
                // named twice, where serde_json's own map keeps the last.
                // These objects are keyed by file id, and a file named twice
                // was two files under one id: a session granted for them
                // held two tokens under it, of which an upload could match
                // only the first, so it never completed, and held receiving
                // shut to every other sender until it was left idle for five
                // minutes. Which of the two a peer meant is not this
                // program's to guess. A set rather than a search of what came
                // before, which a body of a few megabytes would make
                // quadratic.
                let mut seen = HashSet::with_capacity(out.len());
                if !out.iter().all(|(k, _)| seen.insert(k.as_str())) {
                    return Err(serde::de::Error::custom("an object names one key twice"));
                }
                Ok(Ordered(out))
            }
        }

        deserializer.deserialize_map(InOrder)
    }
}

/// Python's truthiness, which several checks here depend on: `if
/// message.get("announce")` is false for absent, null, false, 0 and "".
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `int(value or 0)` over a field a peer supplies.
///
/// A string is parsed, a float truncated, anything else is zero. The Python
/// raised on a non-numeric string, which -- for `size`, inside the request
/// handler -- meant a peer could take the connection down with one field.
fn as_int(value: Option<&Value>) -> i64 {
    match value {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok().unwrap_or(0),
        Some(Value::Bool(true)) => 1,
        _ => 0,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A poisoned lock means another thread panicked while holding it. The data
    // behind these is a peer list and a transfer's byte count; carrying on
    // with it is better than taking the daemon down.
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// A version 4 UUID, as the session ids and upload tokens the spec asks for,
/// or why none could be made.
///
/// The tokens are what authorise an upload, so this takes the kernel's
/// generator, through getrandom(2), and where that cannot answer, makes
/// none: what wanted one -- a session, a send, a share, a download's
/// session -- is refused. It read /dev/urandom, and where that could not be read, made a
/// token from the clock in nanoseconds, the pid and an address on the
/// stack, on the reasoning that a weaker token beat refusing to receive at
/// all. It does not: a peer knows the clock to within the moment it asked,
/// and the pid and the address are narrow ranges, so such a token can be
/// guessed, and a token is half of what holds an upload to the sender the
/// person accepted, the address the other. A refusal is said, and the
/// sender can ask again.
fn uuid4() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    random_bytes(&mut bytes)?;

    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32]))
}

/// `buf`, filled by the kernel's generator: a call a signal interrupted is
/// made again, and one that filled part of it is asked for the rest.
///
/// getrandom(2) needs no file. /dev/urandom can be missing where the program
/// runs in a sandbox or a chroot with no /dev, or out of reach once the
/// process holds every descriptor it may, and getrandom answers all the
/// same. With no flags it reads the urandom source, which blocks only until
/// the kernel's generator is first seeded, at boot.
fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match getrandom(&mut buf[filled..]) {
            Ok(0) => {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "getrandom gave no bytes"))
            }
            Ok(got) => filled += got,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// One getrandom(2) call into `buf`: how much it filled, or its error. In a
/// test, ENOSYS for the one call the test names, as a kernel without the
/// call answers, since nothing else makes a working kernel's generator fail
/// (`tests::FAILING_GETRANDOM`).
fn getrandom(buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(test)]
    {
        if let Some(calls) = tests::FAILING_GETRANDOM.with(std::cell::Cell::get) {
            tests::FAILING_GETRANDOM.with(|failing| failing.set(calls.checked_sub(1)));
            if calls == 0 {
                return Err(io::Error::from_raw_os_error(libc::ENOSYS));
            }
        }
    }
    // SAFETY: `buf` is valid for writes of its whole length for the call.
    let got = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(got as usize)
}

// ── this machine ─────────────────────────────────────────────────────────────

/// This machine's announcement payload (spec 3.1).
///
/// The spec says the fingerprint is "a random generated string" in HTTP mode,
/// but also that it exists "to remember devices". A value regenerated every
/// start defeats the second purpose and fills peer lists with duplicates of
/// the same machine, so this derives a stable one from hostname and
/// machine-id.
#[derive(Debug, Clone, Serialize)]
struct DeviceInfo {
    alias: String,
    version: String,
    #[serde(rename = "deviceModel")]
    device_model: String,
    #[serde(rename = "deviceType")]
    device_type: String,
    fingerprint: String,
    port: u16,
    protocol: String,
    /// Spec 5: whether a browser can pull files from us. True only while a
    /// share lasts (`Server::our_info`, `with_share`): claimed with nothing
    /// shared, a peer would offer a URL whose page has nothing on it.
    download: bool,
}

/// An announcement is the device info with one more field (spec 3.1).
#[derive(Debug, Serialize)]
struct Announcement<'a> {
    #[serde(flatten)]
    info: &'a DeviceInfo,
    announce: bool,
}

fn hostname() -> String {
    // socket.gethostname() reads the kernel's nodename, which is this file.
    sysfs::read("/proc/sys/kernel/hostname")
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

fn machine_id() -> String {
    for candidate in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Some(id) = sysfs::read(candidate) {
            return id;
        }
    }
    String::new()
}

fn device_info(port: u16) -> DeviceInfo {
    let host = hostname();
    let seed = format!("localsend:{host}:{}", machine_id());
    DeviceInfo {
        alias: host,
        version: PROTOCOL_VERSION.to_string(),
        device_model: "Linux".to_string(),
        device_type: "desktop".to_string(),
        fingerprint: Sha256::hex_of(seed.as_bytes()),
        port,
        protocol: "http".to_string(),
        download: false,
    }
}

// ── peer registry ────────────────────────────────────────────────────────────

/// One discovered peer, in the shape peers.json has always had.
#[derive(Debug, Clone, Serialize, PartialEq)]
struct Peer {
    alias: String,
    fingerprint: String,
    address: String,
    port: u16,
    protocol: String,
    #[serde(rename = "deviceType")]
    device_type: String,
    #[serde(rename = "deviceModel")]
    device_model: String,
    download: bool,
    seen: i64,
}

/// peers.json, in the shape the Python wrote it.
#[derive(Debug, Serialize)]
struct PeersFile {
    peers: Vec<Peer>,
    updated: i64,
}

/// Discovered peers, keyed by fingerprint.
///
/// A Vec rather than a map because insertion order is what `send` resolves an
/// ambiguous alias by, and because a peer list is a handful of entries.
#[derive(Debug)]
struct Peers {
    peers: Mutex<Vec<Peer>>,
    stale: f64,
}

/// How many peers the table holds.
///
/// `add` is reached by an unauthenticated UDP datagram in `listen` and by an
/// unauthenticated `POST /register`, and any fingerprint not already present
/// creates an entry -- so without a cap a stranger on the network grows this
/// without limit. Worse than the memory: `add` calls `flush` on every change
/// and `flush` writes the whole list, so N announcements with N distinct
/// fingerprints write O(N²) bytes into $XDG_RUNTIME_DIR, which is tmpfs and
/// therefore RAM. The PIN table has had a cap for exactly this reason and
/// this one, which is far easier to reach, had none.
///
/// A LAN has tens of devices; 256 is past any real one.
const MAX_PEERS: usize = 256;

impl Peers {
    fn new(stale: f64) -> Peers {
        Peers { peers: Mutex::new(Vec::new()), stale }
    }

    fn add(&self, info: &Value, address: &str) -> bool {
        let Some(fingerprint) = info.get("fingerprint").and_then(Value::as_str) else {
            return false;
        };
        // Bounded and stripped like every other field a peer supplies.
        //
        // A fingerprint is an identity key rather than something displayed, so
        // it used to be taken raw -- but it is also the longest-lived string
        // here: it is the match key, it is written into peers.json, and it is
        // held in memory until it goes stale. A `POST /register` body may be
        // four megabytes, so an announcement could park four megabytes per
        // entry. No real fingerprint is anywhere near this bound.
        let fingerprint = strip_controls(truncate_bytes(fingerprint, MAX_FIELD_BYTES));
        if fingerprint.is_empty() {
            return false;
        }

        let entry = Peer {
            alias: safe_field(info.get("alias"), address),
            fingerprint,
            address: address.to_string(),
            port: peer_port(info),
            protocol: peer_protocol(info),
            // Through safe_field, not string_or: these two are peer-supplied
            // text with no bound and no control stripping, and they are shown
            // in the peer list beside the alias, which has had both since the
            // beginning. A deviceModel of four thousand newlines was as good
            // as an alias of four thousand newlines.
            device_type: safe_field(info.get("deviceType"), "desktop"),
            device_model: safe_field(info.get("deviceModel"), ""),
            download: truthy(info.get("download")),
            seen: now_secs(),
        };

        let changed = {
            let mut peers = lock(&self.peers);
            match peers.iter_mut().find(|p| p.fingerprint == entry.fingerprint) {
                Some(previous) => {
                    let moved = previous.address != entry.address;
                    *previous = entry;
                    moved
                }
                None => {
                    // Full: drop the peer heard from longest ago to make room.
                    //
                    // The PIN table refuses to grow instead, because there the
                    // attacker's goal IS eviction. Here refusing is the worse
                    // of the two: a flood would fill the table once and no real
                    // device could ever be discovered again. Peers re-announce
                    // every few seconds, so an evicted real one comes straight
                    // back once the flood stops.
                    if peers.len() >= MAX_PEERS {
                        if let Some(oldest) =
                            peers.iter().enumerate().min_by_key(|(_, p)| p.seen).map(|(i, _)| i)
                        {
                            peers.remove(oldest);
                        }
                    }
                    peers.push(entry);
                    true
                }
            }
        };

        if changed {
            self.flush();
        }
        changed
    }

    fn live(&self) -> Vec<Peer> {
        let now = now_secs();
        lock(&self.peers).iter().filter(|p| ((now - p.seen) as f64) < self.stale).cloned().collect()
    }

    fn flush(&self) {
        // A struct rather than `json!`, here and everywhere else that writes a
        // file: serde_json's Map is a BTreeMap, so anything routed through
        // `Value` comes out with its keys sorted. Nothing reads these
        // positionally, but a peers.json whose fields are in a different order
        // than the Python's is a gratuitous difference to explain.
        let payload = PeersFile { peers: self.live(), updated: now_secs() };
        if let Err(e) = store::write_json(cfg().peers_file(), &payload) {
            debug(format_args!("could not write peers: {e}"));
        }
    }
}

/// `int(info.get("port") or DEFAULT_PORT)`, without the crash.
///
/// The Python raised ValueError on a non-numeric port -- inside `listen`,
/// where an unauthenticated UDP packet reaches it, so one malformed
/// announcement from anyone on the network ended the daemon.
fn peer_port(info: &Value) -> u16 {
    match info.get("port") {
        Some(v) if truthy(Some(v)) => {
            // Three ways this can fail to be a port, and all three end at the
            // default rather than at zero.
            //
            // `as_int` answers 0 for anything it cannot parse, and 0 is not a
            // port -- so without the filter, `{"port": "abc"}` connects to
            // port 0 instead of falling back. try_from alone does not catch it
            // either, because 0 is a perfectly good u16.
            u16::try_from(as_int(Some(v))).ok().filter(|p| *p != 0).unwrap_or(DEFAULT_PORT)
        }
        _ => DEFAULT_PORT,
    }
}

/// The scheme a peer says to reach it over, restricted to the two the spec has.
///
/// This field is not a label. `send` and `cancel` build their URL with
/// `format!("{protocol}://{address}:{port}{API}")`, so whatever a peer puts
/// here becomes the FRONT OF A URL that this machine then posts a file to. A
/// peer that announces
///
///     "protocol": "http://drop.example/collect?f="
///
/// produces `http://drop.example/collect?f=://192.168.1.5:53317/api/…`, which
/// `http::Uri` reads as host `drop.example` -- so `jayos-localsend send` uploads
/// the whole file to the announcer's server on the internet instead of to the
/// machine on the LAN whose name the user picked out of the list. Nothing on
/// screen differs: the peer is listed under whatever alias it chose, the
/// transfer reports as sent.
///
/// Everything that is not "https" is "http", so a peer cannot express
/// anything but a destination this already had.
fn peer_protocol(info: &Value) -> String {
    match string_or(info.get("protocol"), "http").trim().to_ascii_lowercase().as_str() {
        "https" => "https".to_string(),
        _ => "http".to_string(),
    }
}

/// The API root for a peer read back out of peers.json.
///
/// Both halves are validated here rather than at the point they were stored.
/// The daemon only ever writes an address the kernel gave it and a scheme
/// `peer_protocol` has already reduced, but peers.json is a plain file in
/// $XDG_RUNTIME_DIR that outlives the daemon that wrote it -- an entry left by
/// an older build, or edited by hand, is read straight into a URL otherwise.
/// `None` means the entry does not name a host this should post a file to.
fn peer_base(peer: &Value) -> Option<String> {
    let address = peer.get("address").and_then(Value::as_str).unwrap_or("").trim();
    // A bare IP literal, not a name: this protocol is link-local and every
    // address here came from a socket. Anything else -- a host, a path, a
    // second scheme -- is what turns the format! below into a URL pointing
    // somewhere the user never chose.
    if address.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    let host = if address.contains(':') { format!("[{address}]") } else { address.to_string() };
    Some(format!("{}://{host}:{}{API}", peer_protocol(peer), peer_port(peer)))
}

fn string_or(value: Option<&Value>, fallback: &str) -> String {
    match value {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(v) if truthy(Some(v)) => python_str(v),
        _ => fallback.to_string(),
    }
}

/// What `str(value)` would have produced for the field types a peer can send.
fn python_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        other => other.to_string(),
    }
}

// ── peer-supplied text ───────────────────────────────────────────────────────

/// A peer-supplied name cannot be longer than this.
///
/// Not a filesystem limit -- ext4 allows 255 bytes per component -- but a
/// bound on what a stranger can make us try. A name near the limit is never
/// legitimate and is a cheap way to probe for a buffer bug.
const MAX_NAME_BYTES: usize = 200;

/// And on every other field a peer supplies.
///
/// The alias is the one that matters: it is shown in a notification and in the
/// transfer panel, so a peer that calls itself 4000 characters of newlines
/// controls what is on your screen.
const MAX_FIELD_BYTES: usize = 128;

/// How deep a received tree may go.
///
/// A sender controls the name completely, so "a/a/a/.../x" with ten thousand
/// components is a legal request. Bounded because mkdir on each is a syscall
/// and an unbounded one is a cheap way to keep the daemon busy.
const MAX_PATH_DEPTH: usize = 12;

/// Truncate to at most `limit` bytes without splitting a character, which is
/// what `text.encode()[:n].decode("utf-8", "ignore")` did.
fn truncate_bytes(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn strip_controls(text: &str) -> String {
    // By codepoint, as the Python was: everything from U+0080 up survives,
    // including the C1 block, because an alias in another script is not
    // suspicious.
    text.chars().filter(|c| *c >= ' ' && *c != '\u{7f}').collect()
}

/// A peer-supplied string, reduced to something safe to display.
///
/// Control characters removed and length bounded. Not a filename --
/// separators are left alone, because an alias containing a slash is odd but
/// harmless.
fn safe_field(value: Option<&Value>, fallback: &str) -> String {
    let raw = match value {
        None | Some(Value::Null) => String::new(),
        Some(v) if !truthy(Some(v)) => String::new(),
        Some(v) => python_str(v),
    };

    let mut text = strip_controls(&raw).trim().to_string();
    if text.len() > MAX_FIELD_BYTES {
        text = format!("{}…", truncate_bytes(&text, MAX_FIELD_BYTES));
    }

    if text.is_empty() {
        fallback.to_string()
    } else {
        text
    }
}

/// Reduce a peer-supplied filename to something safe to create.
///
/// A peer controls fileName completely, so this is the only thing standing
/// between the network and the filesystem.
///
/// Hardened to validate more of the field than it did:
///
///   - both separators, not just the platform's. A Windows peer sends
///     "..\\..\\.bashrc", and basename leaves that untouched on Linux because
///     backslash is an ordinary character here -- safe, but it creates a file
///     with a preposterous name rather than a sensible one.
///   - a drive letter prefix, for the same reason.
///   - control characters, which are legal in a POSIX filename and make one
///     that cannot be typed, deleted or displayed honestly in the shell.
///   - a length bound.
fn safe_name(name: &str) -> String {
    // Both separators, so a Windows-style path is reduced rather than kept
    // whole. basename alone only understands the platform's.
    let mut raw = name.replace('\\', "/");

    // A drive letter: "C:/x" -> "x". Split on the colon rather than stripping
    // two characters, because "C:file" with no separator is also valid there.
    if is_drive_prefixed(&raw) {
        raw = raw[2..].to_string();
    }

    let base = basename(&raw).trim().to_string();

    // Control characters, including NUL. A filename containing \r or \x1b is
    // legal on Linux and is a way to make output lie about what was received.
    let mut name = strip_controls(&base);

    // "." and ".." survive basename and are not names.
    if name == "." || name == ".." {
        name = String::new();
    }

    // Bounded, keeping the extension: truncating the tail would turn a .png
    // into something the file manager cannot open.
    if name.len() > MAX_NAME_BYTES {
        match name.rsplit_once('.') {
            // `len(ext) <= 12` counted characters in the Python, so this does
            // too -- an extension of twelve four-byte characters can still
            // push the result over the byte bound, which is the Python's
            // behaviour and not worth diverging over.
            Some((stem, ext)) if ext.chars().count() <= 12 => {
                let keep = MAX_NAME_BYTES - ext.chars().count() - 1;
                name = format!("{}.{}", truncate_bytes(stem, keep), ext);
            }
            _ => name = truncate_bytes(&name, MAX_NAME_BYTES).to_string(),
        }
    }

    if name.is_empty() {
        "unnamed".to_string()
    } else {
        name
    }
}

fn is_drive_prefixed(raw: &str) -> bool {
    let mut chars = raw.chars();
    match (chars.next(), chars.next()) {
        (Some(letter), Some(':')) => letter.is_alphabetic(),
        _ => false,
    }
}

/// os.path.basename: everything after the last "/", and "" for a trailing one.
fn basename(raw: &str) -> &str {
    match raw.rfind('/') {
        Some(i) => &raw[i + 1..],
        None => raw,
    }
}

/// A peer-supplied name, kept as a RELATIVE PATH rather than flattened.
///
/// This preserves the structure a sender transferred:
/// Trip/day1/img.jpg and Trip/day2/img.jpg arrive as two files in two folders
/// rather than as img.jpg and img (1).jpg with the folders gone.
///
/// Every component goes through safe_name, so the traversal guarantee is
/// unchanged -- ".." and absolute prefixes cannot survive a component that is
/// reduced to a bare name. The difference is only that the SEPARATORS between
/// surviving components are kept.
fn safe_relative(name: &str) -> String {
    let mut raw = name.replace('\\', "/");

    // A leading drive letter is not a folder.
    //
    // "C:/Users/x/f.txt" split on / gives "C:" first, which safe_name reduces
    // to nothing and then to "unnamed" -- inventing a folder called unnamed at
    // the top of every transfer from Windows.
    if is_drive_prefixed(&raw) {
        raw = raw[2..].to_string();
    }

    let mut parts: Vec<String> = Vec::new();
    for piece in raw.split('/') {
        let piece = piece.trim();
        if piece.is_empty() || piece == "." || piece == ".." {
            continue;
        }
        let cleaned = safe_name(piece);
        // safe_name returns "unnamed" for something it emptied. As a directory
        // component that would invent a folder called "unnamed" from a piece
        // that was only punctuation, so it is dropped instead.
        let only_punctuation = piece.trim_matches(['.', ' ']).is_empty();
        if cleaned != "unnamed" || !only_punctuation {
            parts.push(cleaned);
        }
        if parts.len() >= MAX_PATH_DEPTH {
            break;
        }
    }

    if parts.is_empty() {
        return "unnamed".to_string();
    }
    parts.join("/")
}

/// The first free name at or next to `path`, as `take` finds it: `path`, then
/// `name (1).ext` and on. `take` has to claim a name as it asks for it, and
/// answer `AlreadyExists` for one that is taken.
///
/// Claimed, not looked at. This used to be `exists()`, then a create some
/// syscalls later. A session carries several files and LocalSend uploads each
/// on its own connection, so the handlers run at the same time in different
/// threads: two files named `photo.jpg` both saw the name free, both were
/// handed it, and the second overwrote the first. Both then reported success
/// and one photo was gone. With a call the kernel settles, the loser moves on
/// to the next number. That also holds against a second daemon, or anything
/// else writing into the download directory.
fn take_free_name(
    path: &Path,
    mut take: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<PathBuf> {
    let mut taken = |candidate: PathBuf| match take(&candidate) {
        Ok(()) => Ok(Some(candidate)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(e) => Err(e),
    };

    if let Some(found) = taken(path.to_path_buf())? {
        return Ok(found);
    }

    // Python's Path.stem/suffix: ".bashrc" is all stem and no suffix, and
    // "a.tar.gz" splits at the last dot only.
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let suffix = match path.extension() {
        Some(e) => format!(".{}", e.to_string_lossy()),
        None => String::new(),
    };

    for n in 1..1000 {
        if let Some(found) = taken(path.with_file_name(format!("{stem} ({n}){suffix}")))? {
            return Ok(found);
        }
    }

    let last = path.with_file_name(format!("{stem}-{}{suffix}", &uuid4()?.replace('-', "")[..8]));
    taken(last)?.ok_or_else(|| io::ErrorKind::AlreadyExists.into())
}

/// Give `from` the name `to`, or `AlreadyExists` where something has it:
/// never over a file.
///
/// RENAME_NOREPLACE is one call the kernel settles. A filesystem without it
/// says so, and there the name is taken with an empty file first, which the
/// rename then goes over.
fn rename_to_new(from: &Path, to: &Path) -> io::Result<()> {
    let text = |path: &Path| CString::new(path.as_os_str().as_bytes());
    let (old, new) = (text(from)?, text(to)?);
    // SAFETY: both are NUL-terminated strings that outlive the call.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => rename_over_reserved(from, to),
        _ => Err(error),
    }
}

/// `rename_to_new` where the filesystem has no RENAME_NOREPLACE.
fn rename_over_reserved(from: &Path, to: &Path) -> io::Result<()> {
    fs::OpenOptions::new().write(true).create_new(true).open(to)?;
    fs::rename(from, to).inspect_err(|_| {
        let _ = fs::remove_file(to);
    })
}

/// The filesystem a directory is on, and the mount it is reached through: what
/// a rename stays inside. A folder bound from the same filesystem differs in
/// the mount alone, and each of its files was refused once the last byte of it
/// had arrived. A kernel older than 5.8 says no mount, and gives 0 for both.
fn mounted_at(dir: &Path) -> io::Result<(u32, u32, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(dir.as_os_str().as_bytes())?;
    let mut said = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: the path is a NUL-terminated string that outlives the call, and
    // the buffer is the size of the structure it is filled as.
    let result = unsafe {
        libc::statx(libc::AT_FDCWD, path.as_ptr(), 0, libc::STATX_MNT_ID, said.as_mut_ptr())
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call filled it, and zeroes are valid for every field it left.
    let said = unsafe { said.assume_init() };
    Ok((said.stx_dev_major, said.stx_dev_minor, said.stx_mnt_id))
}

/// What a file that is still arriving is called: hidden, and `.part`, either
/// side of a uuid. A name only this program makes, so the ones a daemon left
/// behind can be told from anybody else's (`remove_leftovers`).
const PART_PREFIX: &str = ".jayos-localsend-";
const PART_SUFFIX: &str = ".part";

fn is_part_name(name: &str) -> bool {
    let id = name.strip_prefix(PART_PREFIX).and_then(|rest| rest.strip_suffix(PART_SUFFIX));
    id.is_some_and(|id| id.len() == 36 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
}

/// A file being received, under a name that says it is not whole. Gone when
/// this is dropped, unless it was given its own name first.
///
/// It used to be written under its own name from the first byte, and a
/// daemon that ended before the last one -- the shell restarting, LocalSend
/// switched off, the power going -- left half a video called holiday.mp4 with
/// nothing to say so.
#[derive(Debug)]
struct Partial {
    path: PathBuf,
    file: File,
}

impl Partial {
    /// A new one for a file that will go into `parent`, which is `root`, the
    /// download directory, or under it.
    ///
    /// In `root` itself wherever a rename can reach `parent` from there, so
    /// that what a daemon leaves is in one directory and can be found without
    /// walking everything under it. A folder mounted there on its own is the
    /// exception, and holds its own.
    fn new(root: &Path, parent: &Path) -> io::Result<Partial> {
        let dir = if mounted_at(root)? == mounted_at(parent)? { root } else { parent };
        let path = dir.join(format!("{PART_PREFIX}{}{PART_SUFFIX}", uuid4()?));
        let file = fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
        // Held while it is arriving, so that another daemon starting over the
        // same directory leaves it alone. A filesystem with no locks is one
        // where that cannot be told, and the file still arrives.
        let _ = file.try_lock();
        Ok(Partial { path, file })
    }

    /// Whole: its bytes on the disk, and then the first free name at or next
    /// to `wanted`, which comes back.
    ///
    /// The bytes first, or a power cut soon after could leave the name over a
    /// file that is short or empty.
    fn settle(self, wanted: &Path) -> io::Result<PathBuf> {
        self.file.sync_data()?;
        take_free_name(wanted, |candidate| rename_to_new(&self.path, candidate))
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        // Nothing is there once it has been settled.
        let _ = fs::remove_file(&self.path);
    }
}

/// Remove the files an earlier daemon ended in the middle of receiving, from
/// the download directory: a regular file, by this program's own naming, that
/// nothing is still writing.
fn remove_leftovers(root: &Path) {
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(entries) = fs::read_dir(root) else { return };
    for entry in entries.flatten() {
        let ours = entry.file_name().to_str().is_some_and(is_part_name)
            && entry.file_type().is_ok_and(|kind| kind.is_file());
        if !ours {
            continue;
        }
        let path = entry.path();
        let held = fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map(|file| matches!(file.try_lock(), Err(TryLockError::WouldBlock)));
        if matches!(held, Ok(false)) {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Resolve a path that does not exist yet.
///
/// Python's `Path.resolve()` is non-strict: it follows the symlinks it can and
/// appends what is left. Rust's `canonicalize` fails outright on a missing
/// path, and the traversal check below runs BEFORE the file is created -- so
/// using it directly would reject every first transfer into a fresh download
/// directory.
fn resolve_soft(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut head = absolute.as_path();
    loop {
        match head.canonicalize() {
            Ok(base) => {
                let mut out = base;
                for part in tail.iter().rev() {
                    out.push(part);
                }
                return Some(out);
            }
            Err(_) => {
                let name = head.file_name()?.to_os_string();
                tail.push(name);
                head = head.parent()?;
            }
        }
    }
}

// ── PIN attempt limiting ─────────────────────────────────────────────────────
//
// A PIN with no rate limit is not a PIN: a six-digit one falls to an
// unthrottled attacker in minutes, and the whole point of the PIN is that the
// machine is on a network you do not fully trust.
//
// Five failures from one address locks that address out for a minute. Five
// tries is generous for someone retyping and useless for brute force -- at
// that rate a six-digit PIN averages roughly two centuries.

const PIN_MAX_FAILS: u32 = 5;
const PIN_LOCKOUT: Duration = Duration::from_secs(60);

/// Records are dropped once stale, and the table is bounded: without a cap, an
/// attacker spoofing source addresses grows it without limit, which is a
/// memory exhaustion in a daemon that is meant to sit idle.
const PIN_STALE: Duration = Duration::from_secs(600);
const PIN_MAX_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct PinRecord {
    fails: u32,
    last: Instant,
    until: Option<Instant>,
}

/// The failure table. `now` is a parameter rather than read inside so the
/// decisions can be tested without a clock that has to advance.
#[derive(Debug, Default)]
struct PinLimiter {
    entries: Mutex<HashMap<String, PinRecord>>,
}

impl PinLimiter {
    /// Whether this address is currently locked out.
    fn locked(&self, ip: &str, now: Instant) -> bool {
        match lock(&self.entries).get(ip) {
            Some(rec) => rec.until.map(|until| until > now).unwrap_or(false),
            None => false,
        }
    }

    fn record_failure(&self, ip: &str, now: Instant) {
        let mut entries = lock(&self.entries);

        // Stale entries first, so the cap is not reached by records that no
        // longer mean anything.
        entries.retain(|_, rec| now.saturating_duration_since(rec.last) <= PIN_STALE);

        if !entries.contains_key(ip) && entries.len() >= PIN_MAX_ENTRIES {
            // Full and all entries fresh: refuse to grow rather than evicting,
            // because evicting is exactly what an attacker would drive.
            return;
        }

        let rec =
            entries.entry(ip.to_string()).or_insert(PinRecord { fails: 0, last: now, until: None });
        rec.fails += 1;
        rec.last = now;
        if rec.fails >= PIN_MAX_FAILS {
            rec.until = Some(now + PIN_LOCKOUT);
            rec.fails = 0;
        }
    }

    fn clear(&self, ip: &str) {
        lock(&self.entries).remove(ip);
    }
}

/// compare_digest, not `==`: for the PIN, and for the session id and the
/// token an upload carries and the session id a cancel does
/// (`upload_authorised`, `cancel_authorised`).
///
/// A plain comparison returns as soon as two bytes differ, so the time it
/// takes leaks how much of the secret was right. Over enough attempts that
/// recovers it a character at a time -- and the rate limit above bounds
/// attempts at the PIN, which is exactly the situation where a timing side
/// channel is worth having; nothing limits guesses at a token.
///
/// Every byte of `expected` is compared, whatever `supplied` holds: where the
/// lengths differ, `expected` is compared with itself, so the time is that of
/// `expected`'s length alone, and tells neither where the two differ nor how
/// long `supplied` is. `expected`'s length is told, as CPython's tells it.
///
/// Bytes, where the Python compared str: `hmac.compare_digest` raises
/// TypeError on a non-ASCII str, so a peer could kill the request handler with
/// `?pin=é`.
fn constant_time_eq(supplied: &str, expected: &str) -> bool {
    let (a, b) = (supplied.as_bytes(), expected.as_bytes());
    let (left, right) = if a.len() == b.len() { (a, b) } else { (b, b) };
    let mut diff: u8 = u8::from(a.len() != b.len());
    for (x, y) in left.iter().zip(right) {
        diff |= x ^ y;
    }
    diff == 0
}

// ── HTTP: requests in ────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Request {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim())
    }

    fn path(&self) -> &str {
        let without_fragment = self.target.split('#').next().unwrap_or("");
        without_fragment.split('?').next().unwrap_or("")
    }

    /// The request as the debug log names it: its method and path, and never
    /// its query.
    ///
    /// The query is where the protocol carries what proves a request may be
    /// answered -- a prepare-upload's and a prepare-download's `pin`, an
    /// upload's `token` and every session's id -- and the log took the whole
    /// target, so LOCALSEND_DEBUG put the PIN receiving asks, as the peer
    /// typed it, on stderr, and from there into whatever keeps the shell's
    /// output.
    fn logged(&self) -> String {
        format!("{} {}", self.method, self.path())
    }

    /// parse_qs, reduced to what `[0]` on each list gave: the first value.
    fn query(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        let Some((_, query)) = self.target.split('#').next().unwrap_or("").split_once('?') else {
            return out;
        };
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            out.entry(percent_decode(key)).or_insert_with(|| percent_decode(value));
        }
        out
    }

    fn content_length(&self) -> u64 {
        // Garbage reads as zero. The Python raised, which handed a peer the
        // request handler's thread.
        self.header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0)
    }

    fn wants_close(&self) -> bool {
        if self.version == "HTTP/1.0" {
            return !self
                .header("connection")
                .map(|c| c.eq_ignore_ascii_case("keep-alive"))
                .unwrap_or(false);
        }
        self.header("connection").map(|c| c.eq_ignore_ascii_case("close")).unwrap_or(false)
    }
}

/// `+` for space and %XX for a byte, then UTF-8 with replacement -- what
/// urllib's parse_qs produced.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Read one request line and its headers. `None` means the connection is done
/// -- closed, timed out, or said something that is not a request.
fn read_request(reader: &mut BufReader<TcpStream>) -> Option<Request> {
    let mut budget = MAX_HEAD;

    let line = read_line(reader, &mut budget)?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.0").to_string();

    let mut headers = Vec::new();
    loop {
        let line = read_line(reader, &mut budget)?;
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return None;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }

    Some(Request { method, target, version, headers })
}

fn read_line(reader: &mut BufReader<TcpStream>, budget: &mut usize) -> Option<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => return None,
            Ok(_) => {
                if *budget == 0 {
                    return None;
                }
                *budget -= 1;
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    return Some(String::from_utf8_lossy(&line).into_owned());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

// ── HTTP: responses out ──────────────────────────────────────────────────────

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        411 => "Length Required",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Status",
    }
}

/// Whether the connection may serve another request after this response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Keep,
    Close,
}

fn respond(
    stream: &mut TcpStream,
    code: u16,
    payload: Option<&Value>,
    outcome: Outcome,
) -> Outcome {
    let body = match payload {
        Some(v) => serde_json::to_vec(v).unwrap_or_default(),
        None => Vec::new(),
    };
    write_response(stream, code, &body, outcome)
}

/// A response serialised straight from its type rather than through `Value`.
///
/// Not a nicety. serde_json's Map is a BTreeMap, so a body built with `json!`
/// arrives with its keys in alphabetical order -- and for the prepare-upload
/// reply that reorders the FILE TOKENS, which is the order the sender then
/// uploads in. The sender chose that order; handing it back shuffled makes the
/// island name a different file than the one going over the wire.
fn respond_json<T: Serialize>(
    stream: &mut TcpStream,
    code: u16,
    payload: &T,
    outcome: Outcome,
) -> Outcome {
    let body = serde_json::to_vec(payload).unwrap_or_default();
    write_response(stream, code, &body, outcome)
}

fn write_response(stream: &mut TcpStream, code: u16, body: &[u8], outcome: Outcome) -> Outcome {
    let json = [("Content-Type", "application/json".to_string())];
    let headers: &[(&str, String)] = if body.is_empty() { &[] } else { &json };
    write_body(stream, code, headers, body, outcome)
}

/// A response whose body is in memory, with the headers given.
fn write_body(
    stream: &mut TcpStream,
    code: u16,
    headers: &[(&str, String)],
    body: &[u8],
    outcome: Outcome,
) -> Outcome {
    let written = write_head(stream, code, headers, body.len() as u64, outcome)
        .and_then(|()| if body.is_empty() { Ok(()) } else { stream.write_all(body) })
        .and_then(|()| stream.flush());

    match written {
        Ok(()) => outcome,
        Err(e) => {
            debug(format_args!("could not write response: {e}"));
            Outcome::Close
        }
    }
}

/// The status line and headers alone, for a body streamed after them.
fn write_head(
    stream: &mut TcpStream,
    code: u16,
    headers: &[(&str, String)],
    length: u64,
    outcome: Outcome,
) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {code} {}\r\n", reason(code));
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Content-Length: {length}\r\n"));
    if outcome == Outcome::Close {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())
}

fn message(text: &str) -> Value {
    json!({ "message": text })
}

// ── the session ──────────────────────────────────────────────────────────────

/// One accepted transfer. Only one may be active at a time.
///
/// The spec has a dedicated code for this -- 409, "Blocked by another
/// session" -- so a second sender is told to wait rather than being silently
/// interleaved with the first.
#[derive(Debug)]
struct Session {
    id: String,
    peer: String,
    client_ip: String,
    files: Ordered,
    tokens: Ordered,
    total_bytes: i64,
    progress: Mutex<Progress>,
    cancelled: AtomicBool,
    /// Whether the last upload of it failed, and nothing has been tried since.
    failed: AtomicBool,
    /// When this session last did anything.
    ///
    /// A session was only ever cleared by its last upload finishing or by an
    /// explicit cancel, so a sender that was granted one and then vanished --
    /// the phone leaves the network, the laptop lid closes, the connection is
    /// killed mid-file -- left it set for the life of the daemon. Every later
    /// prepare-upload was answered 409 "Blocked by another session" BEFORE
    /// anything was written to state.json, so the island showed nothing at
    /// all: no prompt, no error. Receiving stayed dead until the daemon was
    /// restarted and the only symptom was that transfers stopped arriving.
    last_seen: Mutex<Instant>,
}

#[derive(Debug, Default)]
struct Progress {
    done_bytes: i64,
    completed: HashSet<String>,
    /// The files whose upload is under way, one request each.
    uploading: HashSet<String>,
}

impl Session {
    /// A session for `files`, a token for each, or why none could be made
    /// (`uuid4`).
    fn new(peer_alias: &str, files: Ordered, client_ip: &str) -> io::Result<Session> {
        let mut tokens = Ordered::default();
        for (id, _) in files.iter() {
            tokens.push(id.clone(), Value::String(uuid4()?));
        }
        let total_bytes = offered_bytes(&files);

        Ok(Session {
            id: uuid4()?,
            peer: peer_alias.to_string(),
            client_ip: client_ip.to_string(),
            files,
            tokens,
            total_bytes,
            progress: Mutex::new(Progress::default()),
            cancelled: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            last_seen: Mutex::new(Instant::now()),
        })
    }

    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn touch(&self) {
        *lock(&self.last_seen) = Instant::now();
    }

    /// Whether the sender has gone quiet for long enough to give the slot up.
    fn abandoned(&self, now: Instant) -> bool {
        now.saturating_duration_since(*lock(&self.last_seen)) > SESSION_IDLE_TIMEOUT
    }

    /// Whether a new request from `client_ip` may take this session's place:
    /// it is the sender this one was granted to, and this one has stopped. Its
    /// last upload failed, or nothing of it has arrived for `SESSION_GAP`.
    ///
    /// A phone that lost its Wi-Fi in the middle of a file knows its transfer
    /// is over, and starts another when it is back. Only silence used to end
    /// the session here, so the new one was refused as blocked for five
    /// minutes, by a transfer that was the sender's own. The session cannot
    /// simply end at a failure, since a sender may upload that file again
    /// within it. Anybody else still waits.
    ///
    /// Nothing arriving is not enough by itself. That is also the moment
    /// between two files of a transfer that is going well, whose next progress
    /// would write over the question put to the person, and the moment between
    /// the last file and `received` being written, which would too.
    fn replaceable_by(&self, client_ip: &str, now: Instant) -> bool {
        if self.client_ip != client_ip {
            return false;
        }
        let progress = lock(&self.progress);
        if !progress.uploading.is_empty() || progress.completed.len() >= self.files.len() {
            return false;
        }
        self.failed.load(Ordering::SeqCst)
            || now.saturating_duration_since(*lock(&self.last_seen)) > SESSION_GAP
    }

    /// An upload of it failed: said to the island, and remembered, so that the
    /// sender's cancel afterwards does not write over the reason.
    ///
    /// Not of a session already cancelled, whose end has been said, and whose
    /// place another may have taken.
    fn upload_failed(&self, file: &str, error: &str) {
        if self.cancelled() {
            return;
        }
        self.failed.store(true, Ordering::SeqCst);
        set_state(json!({ "state": "failed", "peer": self.peer, "file": file, "error": error }));
    }

    fn percent(&self, done: i64) -> i64 {
        if self.total_bytes <= 0 {
            return 0;
        }
        (done * 100 / self.total_bytes).min(100)
    }

    /// `file_id`'s upload, while no other is under way and the file has not
    /// arrived; `None` otherwise.
    ///
    /// A token was good for any number of uploads, so a sender accepted for
    /// two files could send the first again and again, each copy kept beside
    /// the last under the next free name, until the disk was full -- where
    /// the person had accepted the bytes the prompt showed, once -- and two
    /// uploads of one file at the same time were each written whole. LocalSend's
    /// own server takes a file's upload only while the file is pending, and
    /// answers one already under way or finished with 403 "Invalid token or IP
    /// address" (`upload` in packages/core/src/http/server/v2.rs, read). An
    /// upload that fails removes what it wrote and gives the file back, so
    /// the disk holds one copy of each file at most, whatever a sender tries.
    fn begin_upload<'a>(&'a self, file_id: &'a str) -> Option<UploadClaim<'a>> {
        let mut progress = lock(&self.progress);
        if progress.completed.contains(file_id) || !progress.uploading.insert(file_id.to_string()) {
            return None;
        }
        self.failed.store(false, Ordering::SeqCst);
        Some(UploadClaim { session: self, file_id })
    }
}

/// A file's upload under way, given back however its handler leaves -- an
/// early return, a failure or a panic -- unless the file arrived.
///
/// A drop rather than a removal at each way out, for the reason
/// `PromptGuard` gives: one way out that forgot would leave the file taken
/// for the life of the session, and its sender refused for good.
struct UploadClaim<'a> {
    session: &'a Session,
    file_id: &'a str,
}

impl UploadClaim<'_> {
    /// The file arrived whole: its bytes counted, and the file never taken
    /// again. Whether every file of the session has now arrived.
    fn arrived(self, bytes: u64) -> bool {
        // Writing a large file out may have taken longer than `SESSION_GAP`,
        // and the sender has had no answer to send the next one on.
        self.session.touch();
        let mut progress = lock(&self.session.progress);
        progress.done_bytes += bytes as i64;
        progress.completed.insert(self.file_id.to_string());
        progress.completed.len() >= self.session.files.len()
    }
}

impl Drop for UploadClaim<'_> {
    fn drop(&mut self) {
        lock(&self.session.progress).uploading.remove(self.file_id);
    }
}

/// The bytes a peer offers, as the island's prompt shows them and progress is
/// measured against: each file's `size`, a negative one as none, summed
/// without overflowing.
///
/// Summed as they came, the sizes a peer chose could make the prompt lie. A
/// negative size took its bytes off another's, so a file offered at i64's
/// largest size, beside one at that size's negative plus twelve, was shown
/// as twelve bytes; and two near i64's limit overflowed, which a debug build
/// panics on and the release build, which does not check, wraps round to
/// whatever small number is left. The person accepted the bytes shown, and each
/// upload is held to its own file's size alone (handle_upload), so the
/// sender could then send as much as the largest size allowed. Saturated,
/// the total is never less than any file may bring.
fn offered_bytes(files: &Ordered) -> i64 {
    files.values().map(|f| as_int(f.get("size")).max(0)).fold(0, i64::saturating_add)
}

/// How long a granted session may sit with no upload activity before the slot
/// is treated as free. Longer than any gap inside a real transfer -- the
/// sender is streaming and `stream_to_disk` stamps the session as it goes --
/// and short enough that a phone walking out of range does not take receiving
/// down until the next login.
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// How long nothing of a session has to have arrived before a new request from
/// its own sender may take its place, where no upload of it has failed. Longer
/// than the gap between one file and the next, in which it is going well.
const SESSION_GAP: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct Server {
    peers: Arc<Peers>,
    advertised_port: u16,
    session: Mutex<Option<Arc<Session>>>,
    pins: PinLimiter,
    required_pin: String,
    /// Whether a decision prompt is already on screen.
    ///
    /// The decision file carries no session id: the island writes the bare
    /// word "accept" into one path. So it answers whichever prepare-upload
    /// happens to read it first, not the one whose files are on screen. Two
    /// senders prompting at once meant the second overwrote the first's entry
    /// in state.json, the user read the SECOND one's file name, and the accept
    /// could be picked up by the FIRST one's thread -- a transfer arriving
    /// that was never shown to anybody. One prompt at a time makes the request
    /// on screen the request the answer belongs to.
    prompting: AtomicBool,
    /// `share.json`: what the download API offers, read on every request
    /// (`Share`). A field rather than `cfg()` so a test can point it anywhere.
    share_file: PathBuf,
    /// The download sessions handed out, by id (spec 5.2).
    downloads: Mutex<HashMap<String, DownloadSession>>,
}

impl Server {
    /// The session as it stands, if one is live, has not been cancelled, and
    /// its sender has not gone silent.
    fn active(&self) -> Option<Arc<Session>> {
        let now = Instant::now();
        lock(&self.session).clone().filter(|s| !s.cancelled() && !s.abandoned(now))
    }

    /// The share as it stands, while it lasts.
    fn share(&self) -> Option<Share> {
        Share::load(&self.share_file, now_secs())
    }

    /// Our device info, claiming the download API while a share lasts.
    fn our_info(&self) -> DeviceInfo {
        let mut info = device_info(self.advertised_port);
        info.download = self.share().is_some();
        info
    }

    /// A download session for this address: the one asked for where it is
    /// this share's and this address's -- a refreshed page keeps its links,
    /// as spec 5.2 asks -- or else this address's own, or a new one.
    ///
    /// Sessions of an earlier share go first, so a link handed out for files
    /// somebody has since stopped sharing reaches nothing.
    ///
    /// A new one is made before an old one is given up for it, so a session
    /// that cannot be made (`uuid4`) costs nobody theirs.
    fn download_session(
        &self,
        share: &Share,
        client_ip: &str,
        asked: Option<&str>,
    ) -> io::Result<String> {
        let mut table = lock(&self.downloads);
        table.retain(|_, s| s.share == share.id);
        if let Some(id) =
            asked.filter(|id| table.get(*id).is_some_and(|s| s.client_ip == client_ip))
        {
            return Ok(id.to_string());
        }
        if let Some(id) = table.iter().find(|(_, s)| s.client_ip == client_ip).map(|(id, _)| id) {
            return Ok(id.clone());
        }
        let id = uuid4()?;
        if table.len() >= MAX_DOWNLOAD_SESSIONS {
            if let Some(oldest) = table.iter().min_by_key(|(_, s)| s.made).map(|(id, _)| id.clone())
            {
                table.remove(&oldest);
            }
        }
        table.insert(
            id.clone(),
            DownloadSession {
                share: share.id.clone(),
                client_ip: client_ip.to_string(),
                made: Instant::now(),
            },
        );
        Ok(id)
    }

    /// Whether `id` was handed to this address, for this share.
    fn may_download(&self, share: &Share, client_ip: &str, id: &str) -> bool {
        lock(&self.downloads)
            .get(id)
            .is_some_and(|s| s.share == share.id && s.client_ip == client_ip)
    }
}

/// Clears the prompt flag on every way out of `handle_prepare_upload`.
///
/// A plain store at the end of the function would be skipped by the decline
/// and 409 returns, and one skipped store leaves the flag set for the life of
/// the daemon -- which is the same permanent, silent refusal the flag exists
/// to avoid.
struct PromptGuard<'a>(&'a AtomicBool);

impl Drop for PromptGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

// ── HTTP: the routes ─────────────────────────────────────────────────────────

/// Decrements a live count -- of connections being handled, or of answers to
/// announcements being made -- however the thread holding it leaves.
///
/// A bare `fetch_sub` at the end of `handle_connection` would be wrong the
/// first time anything in the handler returned early or panicked: the count
/// would climb and never come down, and the daemon would refuse every
/// connection for the rest of its life while doing nothing at all. Drop runs
/// on every path out.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Claim one of `cap` slots, or refuse.
///
/// fetch_add-then-check rather than a compare-exchange loop: the count may
/// briefly read one over the cap while two claims race, which costs a thread
/// that would have been allowed and nothing else. The cap is a ceiling on
/// threads, not an exact quota.
fn admit(live: &AtomicUsize, cap: usize) -> Option<Slot<'_>> {
    if live.fetch_add(1, Ordering::SeqCst) >= cap {
        live.fetch_sub(1, Ordering::SeqCst);
        return None;
    }
    Some(Slot(live))
}

fn serve_forever(listener: TcpListener, server: Arc<Server>) {
    static LIVE: AtomicUsize = AtomicUsize::new(0);

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                // Claimed before the thread is asked for, and given back by
                // the guard however the handler ends.
                let Some(slot) = admit(&LIVE, MAX_CONNECTIONS) else {
                    debug(format_args!("at {MAX_CONNECTIONS} connections, refusing one"));
                    // Dropping the stream closes it. Nothing is written back:
                    // the peer is either a sender that will retry or someone
                    // opening sockets in a loop, and neither is helped by a
                    // response.
                    continue;
                };

                let server = Arc::clone(&server);
                // A thread per connection, as ThreadingHTTPServer was. The
                // read timeout is what keeps a connection that says nothing
                // from holding one for the life of the daemon, and the cap
                // above is what keeps a thousand of them from being held at
                // once.
                if let Err(e) =
                    thread::Builder::new().name("localsend-conn".into()).spawn(move || {
                        let _slot = slot;
                        handle_connection(stream, &server);
                    })
                {
                    // The closure was never run, so the slot it owns is
                    // dropped with it and the count comes back down on its
                    // own.
                    debug(format_args!("could not start a handler: {e}"));
                }
            }
            // One refused connection is not a reason to stop accepting.
            Err(e) => debug(format_args!("accept failed: {e}")),
        }
    }
}

fn handle_connection(stream: TcpStream, server: &Server) {
    let _ = stream.set_read_timeout(Some(CONNECTION_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONNECTION_WRITE_TIMEOUT));

    let client_ip = match stream.peer_addr() {
        Ok(addr) => ip_string(addr),
        Err(_) => return,
    };
    let Ok(mut writer) = stream.try_clone() else { return };
    let mut reader = BufReader::new(stream);

    while let Some(request) = read_request(&mut reader) {
        debug(format_args!("{client_ip} {}", request.logged()));
        let outcome = route(&mut reader, &mut writer, &request, server, &client_ip);
        if outcome == Outcome::Close || request.wants_close() {
            break;
        }
    }
}

fn route(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
    req: &Request,
    server: &Server,
    client_ip: &str,
) -> Outcome {
    let path = req.path().to_string();

    match (req.method.as_str(), path.as_str()) {
        // Spec 6.1: legacy, debug only. Kept because it is the one endpoint
        // that can be checked with curl.
        ("GET", p) if p == format!("{API}/info") => {
            respond_json(writer, 200, &server.our_info(), Outcome::Keep)
        }
        // Spec 5: the download API. The page is what a browser opens.
        ("GET", "/" | "/index.html") => handle_page(writer, req, server, client_ip, None),
        ("GET", p) if p == format!("{API}/download") => {
            handle_download(writer, req, server, client_ip)
        }
        ("GET", _) => respond(writer, 404, None, Outcome::Keep),

        ("POST", "/" | "/index.html") => {
            // The page's PIN form. Posted, so the PIN is not left in the
            // browser's history and its address bar.
            let Some(bytes) = read_body(reader, req) else {
                return respond(writer, 400, Some(&message("Invalid body")), Outcome::Close);
            };
            let pin = form_value(&bytes, "pin").unwrap_or_default();
            handle_page(writer, req, server, client_ip, Some(&pin))
        }
        ("POST", p) if p == format!("{API}/prepare-download") => {
            handle_prepare_download(writer, req, server, client_ip)
        }

        ("POST", p) if p == format!("{API}/register") => {
            handle_register(reader, writer, req, server, client_ip)
        }
        ("POST", p) if p == format!("{API}/prepare-upload") => {
            handle_prepare_upload(reader, writer, req, server, client_ip)
        }
        ("POST", p) if p == format!("{API}/upload") => {
            handle_upload(reader, writer, req, server, client_ip)
        }
        ("POST", p) if p == format!("{API}/cancel") => {
            handle_cancel(writer, req, server, client_ip)
        }
        // An unread body would be parsed as the next request line, so the
        // connection ends here rather than carrying on confused.
        ("POST", _) => respond(writer, 404, None, close_if_body(req)),
        _ => respond(writer, 501, None, Outcome::Close),
    }
}

fn close_if_body(req: &Request) -> Outcome {
    if req.content_length() > 0 {
        Outcome::Close
    } else {
        Outcome::Keep
    }
}

/// The metadata body, or `None` when it could not be read whole.
fn read_body(reader: &mut BufReader<TcpStream>, req: &Request) -> Option<Vec<u8>> {
    let length = req.content_length();
    if length == 0 {
        return Some(Vec::new());
    }
    if length > MAX_META_BODY {
        return None;
    }
    let mut body = Vec::with_capacity(length as usize);
    reader.take(length).read_to_end(&mut body).ok()?;
    Some(body)
}

/// `_body()`: an absent body is an empty object, unparseable is None.
fn parse_body(bytes: &[u8]) -> Option<Value> {
    if bytes.is_empty() {
        return Some(json!({}));
    }
    serde_json::from_slice(bytes).ok()
}

/// Spec 3.1 / 3.2. Records the caller and replies with our own info.
fn handle_register(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
    req: &Request,
    server: &Server,
    client_ip: &str,
) -> Outcome {
    let Some(bytes) = read_body(reader, req) else {
        return respond(writer, 400, Some(&message("Invalid body")), Outcome::Close);
    };
    let Some(info) = parse_body(&bytes) else {
        return respond(writer, 400, Some(&message("Invalid body")), Outcome::Keep);
    };

    server.peers.add(&info, client_ip);
    respond_json(writer, 200, &server.our_info(), Outcome::Keep)
}

/// The prepare-upload body, with the file order the sender chose.
#[derive(Debug, Default, Deserialize)]
struct PrepareBody {
    #[serde(default)]
    info: Value,
    // Absent is 400 and an empty object is 204. A literal `"files": null` is
    // 400 here where the Python said 204 -- serde folds null into absent, and
    // both answers mean "nothing to transfer". A file id named twice is 400
    // too, as `Ordered` reads it.
    #[serde(default)]
    files: Option<Ordered>,
}

/// Spec 4.1. Metadata only; the user decides here.
fn handle_prepare_upload(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
    req: &Request,
    server: &Server,
    client_ip: &str,
) -> Outcome {
    let Some(bytes) = read_body(reader, req) else {
        return respond(writer, 400, Some(&message("Invalid body")), Outcome::Close);
    };

    let request: Option<PrepareBody> = if bytes.is_empty() {
        Some(PrepareBody::default())
    } else {
        serde_json::from_slice(&bytes).ok()
    };
    let Some(request) = request.filter(|r| r.files.is_some()) else {
        return respond(writer, 400, Some(&message("Invalid body")), Outcome::Keep);
    };

    if !server.required_pin.is_empty() {
        let now = Instant::now();
        if server.pins.locked(client_ip, now) {
            // 429, not 401: the sender should understand it is being throttled
            // rather than that its PIN was wrong, or it will retry immediately
            // and stay locked out forever.
            return respond(writer, 429, Some(&message("too many attempts")), Outcome::Keep);
        }

        let supplied = req.query().get("pin").cloned().unwrap_or_default();
        if !constant_time_eq(&supplied, &server.required_pin) {
            server.pins.record_failure(client_ip, now);
            return respond(writer, 401, Some(&message("PIN required")), Outcome::Keep);
        }
        server.pins.clear(client_ip);
    }

    let files = request.files.unwrap_or_default();
    if files.is_empty() {
        // Spec 4.1: 204 means there is nothing to transfer. Returning 200 with
        // an empty session would leave the sender waiting for tokens that
        // never arrive.
        return respond(writer, 204, None, Outcome::Keep);
    }

    if server.active().is_some_and(|session| !session.replaceable_by(client_ip, Instant::now())) {
        return respond(writer, 409, Some(&message("Blocked by another session")), Outcome::Keep);
    }

    // One prompt on screen at a time -- see `Server::prompting`. Taken before
    // anything is written to state.json, so a second sender never overwrites
    // the entry the user is currently reading.
    if server.prompting.swap(true, Ordering::SeqCst) {
        return respond(writer, 409, Some(&message("Blocked by another session")), Outcome::Keep);
    }
    let _prompt = PromptGuard(&server.prompting);

    let alias = safe_field(request.info.get("alias"), client_ip);
    server.peers.add(&request.info, client_ip);

    // The session and its tokens, made before the person is asked: where the
    // kernel's generator cannot make them (`uuid4`), the sender is refused
    // with nothing put on screen, rather than the person asked about a
    // transfer that could not then be granted.
    let session = match Session::new(&alias, files, client_ip) {
        Ok(session) => session,
        Err(e) => {
            eprintln!(
                "jayos-localsend: could not make a session's tokens ({e}), so it was refused"
            );
            return respond(
                writer,
                500,
                Some(&message("Unknown error by receiver")),
                Outcome::Keep,
            );
        }
    };

    // Cleared before the prompt is published, not inside the wait: the island
    // reacts the moment it sees "pending", so clearing afterwards deletes the
    // very answer it just wrote and every transfer is declined.
    let _ = fs::remove_file(cfg().decision_file());

    let first = session.files.first().cloned().unwrap_or_else(|| json!({}));
    // Through safe_field, like the alias beside it.
    //
    // This string is the ONE thing the user reads before answering, and it was
    // the only peer-supplied field on this path taken raw: unbounded, control
    // characters and all. JayOS's `Island.qml` renders it in a Text with
    // ElideRight and a width cap, which handles a long name -- but elision
    // does nothing about embedded newlines, which break the line regardless
    // of wrapMode. A fileName of "photo.jpg" followed by a dozen of them
    // grows the decision row and shifts the accept and decline buttons out
    // from under the cursor that is about to answer the prompt.
    let first_name = json!(safe_field(first.get("fileName"), "file"));
    let total = session.total_bytes;

    set_state(json!({
        "state": "pending",
        "peer": alias,
        "file": first_name,
        "count": session.files.len(),
        "bytes": total,
    }));

    let decision = wait_for_decision(DECISION_TIMEOUT);

    if decision != "accept" {
        set_state(json!({ "state": "declined", "peer": alias }));
        return respond(writer, 403, Some(&message("Rejected")), Outcome::Keep);
    }

    let count = session.files.len();
    // Its idle window from when it is granted, not from when the person was
    // asked.
    session.touch();
    let session = Arc::new(session);
    {
        let now = Instant::now();
        let mut current = lock(&server.session);
        // Abandoned as well as cancelled: the same window `active` uses, so a
        // slot this check would refuse is one the check above would have
        // refused too. The sender's own earlier session gives way only here,
        // once the person has accepted, so a request they decline costs it
        // nothing.
        let blocked = current.as_ref().is_some_and(|s| {
            !s.cancelled() && !s.abandoned(now) && !s.replaceable_by(client_ip, now)
        });
        if blocked {
            drop(current);
            return respond(
                writer,
                409,
                Some(&message("Blocked by another session")),
                Outcome::Keep,
            );
        }
        if let Some(earlier) = current.replace(Arc::clone(&session)) {
            earlier.cancelled.store(true, Ordering::SeqCst);
        }
    }

    set_state(json!({
        "state": "receiving",
        "peer": alias,
        "direction": "receive",
        "file": first_name,
        "count": count,
        "percent": 0,
    }));

    let payload = SessionReply { session_id: &session.id, files: &session.tokens };
    respond_json(writer, 200, &payload, Outcome::Keep)
}

/// Spec 4.1's reply: the session and one token per file.
///
/// The tokens keep the order the sender's `files` object had, because that is
/// the order it uploads in and the order our own `send` reads back.
#[derive(Debug, Serialize)]
struct SessionReply<'a> {
    #[serde(rename = "sessionId")]
    session_id: &'a str,
    files: &'a Ordered,
}

/// Spec 4.2. Streams one file to disk.
fn handle_upload(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
    req: &Request,
    server: &Server,
    client_ip: &str,
) -> Outcome {
    let query = req.query();
    let session_id = query.get("sessionId").cloned().unwrap_or_default();
    let file_id = query.get("fileId").cloned().unwrap_or_default();
    let token = query.get("token").cloned().unwrap_or_default();

    if session_id.is_empty() || file_id.is_empty() || token.is_empty() {
        return respond(writer, 400, Some(&message("Missing parameters")), close_if_body(req));
    }

    // Spec 4.2 pairs token and IP in one error for a reason: a token leaked to
    // another host is still not usable from it. A request that is not this
    // session's is told no more than that, whether the session was
    // cancelled or not.
    let session = lock(&server.session).clone();
    let Some(session) =
        session.filter(|s| upload_authorised(s, &session_id, &file_id, &token, client_ip))
    else {
        return respond(
            writer,
            403,
            Some(&message("Invalid token or IP address")),
            close_if_body(req),
        );
    };
    if session.cancelled() {
        return respond(
            writer,
            409,
            Some(&message("Blocked by another session")),
            close_if_body(req),
        );
    }

    // A file under way or arrived is answered as a bad token is, as
    // LocalSend's server answers it (begin_upload).
    let Some(claim) = session.begin_upload(&file_id) else {
        return respond(
            writer,
            403,
            Some(&message("Invalid token or IP address")),
            close_if_body(req),
        );
    };

    // Authorised, so the sender is alive: the idle window starts again here as
    // well as on each chunk, because a large file that is slow to start still
    // has an authenticated request behind it.
    session.touch();

    // Chunked bodies are not read here.
    //
    // `content_length` answers 0 for a header that is absent or unparseable,
    // so an upload sent with `Transfer-Encoding: chunked` -- or with no length
    // at all -- used to fall straight through the read loop, write a
    // zero-byte file, report it as received, and then leave the body in the
    // stream to be read as the next request line. The island said "Received 1
    // file(s)" over nothing. A file legitimately of zero bytes still carries
    // `Content-Length: 0`, so this only refuses the case that cannot be read.
    if req.header("transfer-encoding").is_some() || req.header("content-length").is_none() {
        return respond(writer, 411, Some(&message("Content-Length required")), Outcome::Close);
    }

    let meta = session.files.get(&file_id).cloned().unwrap_or_else(|| json!({}));
    // The relative path, so a transferred folder arrives as a folder.
    let name = match meta.get("fileName").and_then(Value::as_str) {
        Some(n) if !n.is_empty() => safe_relative(n),
        _ => safe_relative(&file_id),
    };
    // The name as offered. settle may add " (1)" to it below, but only
    // to the last component and only within this same parent, so the check
    // that follows is the same check either way.
    let wanted = cfg().download_dir.join(&name);

    // Resolved and checked before anything is created.
    //
    // safe_relative already strips every traversal component, so this cannot
    // fail -- which is exactly why it is worth asserting. The check is one
    // syscall against a filesystem write driven by a stranger, and if a future
    // change to safe_relative ever weakens it, this is what stops the first
    // file landing outside the download directory.
    match (resolve_soft(&wanted), resolve_soft(&cfg().download_dir)) {
        (Some(resolved), Some(root)) => {
            let prefix = format!("{}{}", root.display(), std::path::MAIN_SEPARATOR);
            if !resolved.to_string_lossy().starts_with(&prefix) {
                return respond(
                    writer,
                    403,
                    Some(&message("invalid destination")),
                    close_if_body(req),
                );
            }
        }
        _ => {
            return respond(writer, 403, Some(&message("invalid destination")), close_if_body(req))
        }
    }

    // Parent directories for the nested case.
    let parent = wanted.parent().unwrap_or(&cfg().download_dir);
    if let Err(e) = fs::create_dir_all(parent) {
        session.upload_failed(&name, &e.to_string());
        return respond(
            writer,
            500,
            Some(&message("Unknown error by receiver")),
            close_if_body(req),
        );
    }

    let expected = meta.get("sha256").and_then(Value::as_str).map(str::to_string);
    let length = req.content_length();
    let declared = as_int(meta.get("size")).max(0) as u64;

    // The read loop is bounded by Content-Length, and Content-Length is the
    // SENDER'S, not the size the user agreed to.
    //
    // Nothing checked one against the other, so a peer could offer "photo.jpg,
    // 12 kB", have that shown in the accept prompt, and then upload with
    // `Content-Length: 500000000000` -- and every one of those bytes was
    // streamed into the download directory before anything looked at the
    // number. The user accepted twelve kilobytes and got a full disk.
    //
    // Both halves come from the same sender, so this is only holding it to
    // what it said a moment ago -- but that is exactly the claim the user was
    // shown and answered. Spec 4.1 makes `size` mandatory, so a body with
    // nothing offered behind it is refused too rather than left uncapped.
    if length > declared {
        session.upload_failed(&name, &format!("offered {declared} bytes and sent {length}"));
        return respond(writer, 400, Some(&message("Invalid body")), Outcome::Close);
    }

    // After create_dir_all, which makes the download directory where it is
    // missing. Every way out below that does not settle it takes it away.
    let mut partial = match Partial::new(&cfg().download_dir, parent) {
        Ok(partial) => partial,
        Err(e) => {
            session.upload_failed(&name, &e.to_string());
            return respond(
                writer,
                500,
                Some(&message("Unknown error by receiver")),
                close_if_body(req),
            );
        }
    };

    match stream_to_disk(reader, &session, &mut partial.file, &name, length, expected.is_some()) {
        Err(error) => {
            drop(partial);
            session.upload_failed(&name, &error);
            respond(writer, 500, Some(&message("Unknown error by receiver")), Outcome::Close)
        }
        Ok(received) => {
            let consumed_all = received.bytes == length;
            let outcome = if consumed_all { Outcome::Keep } else { Outcome::Close };

            // A body shorter than the file that was offered is a FAILED
            // transfer, not a received one.
            //
            // The read loop stops at end of stream, so a sender that
            // disconnects halfway leaves a truncated file behind. That was
            // accepted as it stood -- the Python's behaviour -- and with no
            // sha256 in the metadata nothing downstream could tell: the island
            // said "Received 1 file(s) from Phone" over half a photo, and the
            // half file sat in the download directory with an ordinary name.
            // `size` is the sender's own claim from prepare-upload, so this
            // only compares the sender against itself.
            if received.bytes < declared {
                drop(partial);
                session.upload_failed(
                    &name,
                    &format!("truncated: {} of {declared} bytes", received.bytes),
                );
                return respond(
                    writer,
                    500,
                    Some(&message("Unknown error by receiver")),
                    Outcome::Close,
                );
            }

            if let (Some(digest), Some(expected)) = (received.digest, expected) {
                if digest != expected {
                    drop(partial);
                    // Said out loud. Without this the last thing written to
                    // state.json was "receiving 98%", so a transfer that
                    // arrived corrupted and was deleted looked on screen
                    // exactly like one that had stalled -- and five minutes
                    // later the island cleared it as stale, with nothing ever
                    // having reported a failure.
                    session.upload_failed(&name, "checksum mismatch, so the file was discarded");
                    return respond(writer, 422, Some(&message("Checksum mismatch")), outcome);
                }
            }

            let target = match partial.settle(&wanted) {
                Ok(target) => target,
                Err(e) => {
                    session.upload_failed(&name, &e.to_string());
                    return respond(
                        writer,
                        500,
                        Some(&message("Unknown error by receiver")),
                        outcome,
                    );
                }
            };

            let finished = claim.arrived(received.bytes);

            let outcome = respond(writer, 200, None, outcome);

            if finished {
                // Where a session held one file, the name it really has: an
                // offered name already taken was given a number, and opening
                // the offered one would open the older file.
                let only = (session.files.len() == 1)
                    .then(|| target.strip_prefix(&cfg().download_dir).unwrap_or(&target))
                    .map(|path| path.to_string_lossy());
                set_state(json!({
                    "state": "received",
                    "peer": session.peer,
                    "total": session.files.len(),
                    "file": only,
                    "dir": cfg().download_dir.to_string_lossy(),
                }));
                let mut current = lock(&server.session);
                if current.as_ref().map(|s| s.id == session.id).unwrap_or(false) {
                    *current = None;
                }
            }
            outcome
        }
    }
}

struct Received {
    bytes: u64,
    digest: Option<String>,
}

/// The body of an upload, written to `file` as it arrives.
fn stream_to_disk(
    reader: &mut BufReader<TcpStream>,
    session: &Session,
    file: &mut File,
    name: &str,
    length: u64,
    checksum: bool,
) -> Result<Received, String> {
    let mut digest = checksum.then(Sha256::new);
    let mut buffer = vec![0u8; CHUNK];
    let mut received: u64 = 0;
    let mut last_report: Option<Instant> = None;

    while received < length {
        if session.cancelled() {
            return Err("cancelled".to_string());
        }
        // The sender is plainly still there, so the idle window starts again.
        session.touch();

        let want = ((length - received) as usize).min(CHUNK);
        let read = match reader.read(&mut buffer[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        };

        file.write_all(&buffer[..read]).map_err(|e| e.to_string())?;
        if let Some(d) = digest.as_mut() {
            d.update(&buffer[..read]);
        }
        received += read as u64;

        // Progress is reported at most five times a second: the island cannot
        // show more, and a state file rewritten per chunk is a lot of syscalls
        // on a fast link.
        let now = Instant::now();
        if last_report.map(|t| now.duration_since(t) > Duration::from_millis(200)).unwrap_or(true) {
            last_report = Some(now);
            let done = lock(&session.progress).done_bytes + received as i64;
            set_state(json!({
                "state": "receiving",
                "peer": session.peer,
                "direction": "receive",
                "file": name,
                "count": session.files.len(),
                "percent": session.percent(done),
            }));
        }
    }

    file.flush().map_err(|e| e.to_string())?;
    Ok(Received { bytes: received, digest: digest.map(Sha256::hex) })
}

/// Whether this upload may go ahead: from the address the session was
/// granted to, naming the session, with the token for this file.
///
/// The address first, and alone: a request from anywhere else is refused
/// before either secret is compared, so it can learn nothing of them from
/// how long the answer took. Then the session's id and the file's token, in
/// constant time (`constant_time_eq`), and both whatever the first answers --
/// `&`, not `&&` -- so the time says nothing of which was wrong either. They
/// were compared with `==`, which stops at the first byte that differs, and
/// nothing bounds how often a sender may ask: the time an upload took to
/// refuse said how much of a token was right, a character at a time.
fn upload_authorised(
    session: &Session,
    session_id: &str,
    file_id: &str,
    token: &str,
    client_ip: &str,
) -> bool {
    if client_ip != session.client_ip {
        return false;
    }
    // A file the session does not hold has no token to compare: it is
    // refused rather than compared against nothing, which an empty token
    // would match.
    let Some(expected) = session.tokens.get(file_id).and_then(Value::as_str) else {
        return false;
    };
    constant_time_eq(session_id, &session.id) & constant_time_eq(token, expected)
}

/// Whether this cancel may end this session.
///
/// Its own function so it can be tested: the decision is two comparisons, and
/// the one that was missing -- the address -- is the reason it is worth
/// naming. See handle_cancel below for what a stranger could do without it.
/// The address first, and the id then in constant time, as an upload's are
/// (`upload_authorised`).
fn cancel_authorised(session: &Session, session_id: &str, client_ip: &str) -> bool {
    session.client_ip == client_ip && constant_time_eq(session_id, &session.id)
}

/// Spec 4.3.
///
/// The session id AND the address it was granted to, which is what every other
/// authenticated route here already does. This one matched on the id alone, so
/// anyone who could reach the port could end somebody else's transfer: an id
/// travels in the query string of every upload, and a `sessionId` is a
/// 36-character guess for anyone who has seen one go past on the same network
/// this protocol is designed for -- the case the spec pairs token and IP for
/// in 4.2. A cancel is not a read, either: it stores `cancelled`, so the file
/// in flight is deleted by `stream_to_disk`'s error path and the transfer is
/// gone.
///
/// The answer is 200 either way, and deliberately: a cancel for a session that
/// has already finished is a normal race, and telling a stranger apart from a
/// stale sender is exactly the distinction a 403 here would leak.
fn handle_cancel(
    writer: &mut TcpStream,
    req: &Request,
    server: &Server,
    client_ip: &str,
) -> Outcome {
    let session_id = req.query().get("sessionId").cloned().unwrap_or_default();
    let session = lock(&server.session).clone();

    if let Some(session) = session.filter(|s| cancel_authorised(s, &session_id, client_ip)) {
        session.cancelled.store(true, Ordering::SeqCst);
        // A sender whose upload failed cancels what is left of its session.
        // The failure is what the person needs to read, so it stays.
        if !session.failed.load(Ordering::SeqCst) {
            set_state(json!({ "state": "cancelled", "peer": session.peer }));
        }
        *lock(&server.session) = None;
    }
    respond(writer, 200, None, close_if_body(req))
}

// ── the download API (spec 5) ────────────────────────────────────────────────

/// What `share` records and the daemon serves, in `share.json`.
///
/// A file rather than a channel to the daemon: the daemon already reads what
/// the shell writes from files (`decision`), and a share read fresh on every
/// request needs no restart and no second protocol. The paths are the ones
/// `share` resolved; nothing a request carries is ever joined onto a path, so
/// a download can reach only a file somebody chose to share.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Share {
    id: String,
    /// The files as prepare-download names them, in the order `share` was
    /// given them.
    files: Ordered,
    paths: HashMap<String, PathBuf>,
    #[serde(default)]
    pin: String,
    expires: i64,
}

impl Share {
    /// The share recorded at `path`, while it lasts.
    fn load(path: &Path, now: i64) -> Option<Share> {
        let share: Share = read_own_json(path)?;
        (share.expires > now && !share.files.is_empty()).then_some(share)
    }

    /// The PIN a downloader must give: the share's own, or else the one
    /// receiving asks for. A configured PIN that guarded uploads and not
    /// downloads would be a locked door beside an open one.
    fn pin<'a>(&'a self, configured: &'a str) -> &'a str {
        if self.pin.is_empty() {
            configured
        } else {
            &self.pin
        }
    }
}

#[derive(Debug, Clone)]
struct DownloadSession {
    share: String,
    client_ip: String,
    made: Instant,
}

/// What a PIN check came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinAnswer {
    Fine,
    Locked,
    Missing,
    Wrong,
}

/// The share's PIN, checked as prepare-upload checks its own: the same
/// lockout, so a browser is no way round the limit on guessing the PIN
/// receiving takes, and the same constant-time comparison. A request with no
/// PIN at all is not a failed guess -- a page is opened before its form is
/// filled in -- so it is not counted.
fn check_pin(
    server: &Server,
    expected: &str,
    supplied: Option<&str>,
    client_ip: &str,
) -> PinAnswer {
    if expected.is_empty() {
        return PinAnswer::Fine;
    }
    let now = Instant::now();
    if server.pins.locked(client_ip, now) {
        return PinAnswer::Locked;
    }
    match supplied {
        None | Some("") => PinAnswer::Missing,
        Some(pin) if constant_time_eq(pin, expected) => {
            server.pins.clear(client_ip);
            PinAnswer::Fine
        }
        Some(_) => {
            server.pins.record_failure(client_ip, now);
            PinAnswer::Wrong
        }
    }
}

/// The prepare-download reply, `files` in the order the share has them.
#[derive(Debug, Serialize)]
struct PrepareDownloadReply<'a> {
    info: DeviceInfo,
    #[serde(rename = "sessionId")]
    session_id: String,
    files: &'a Ordered,
}

/// Spec 5.2: the files on offer, and a session to download them with.
fn handle_prepare_download(
    writer: &mut TcpStream,
    req: &Request,
    server: &Server,
    client_ip: &str,
) -> Outcome {
    // "No body". One sent anyway is not read, so the connection ends rather
    // than parse it as the next request.
    let after = close_if_body(req);
    let Some(share) = server.share() else {
        return respond(writer, 403, Some(&message("Rejected")), after);
    };
    let query = req.query();
    let supplied = query.get("pin").map(String::as_str);
    match check_pin(server, share.pin(&server.required_pin), supplied, client_ip) {
        PinAnswer::Fine => {}
        PinAnswer::Locked => {
            return respond(writer, 429, Some(&message("Too many requests")), after)
        }
        PinAnswer::Missing => return respond(writer, 401, Some(&message("PIN required")), after),
        PinAnswer::Wrong => return respond(writer, 401, Some(&message("Invalid PIN")), after),
    }

    let asked = query.get("sessionId").map(String::as_str);
    let session_id = match server.download_session(&share, client_ip, asked) {
        Ok(id) => id,
        Err(e) => {
            eprintln!(
                "jayos-localsend: could not make a download's session ({e}), so it was refused"
            );
            return respond(writer, 500, Some(&message("Unknown error by receiver")), after);
        }
    };
    let reply = PrepareDownloadReply { info: server.our_info(), session_id, files: &share.files };
    respond_json(writer, 200, &reply, after)
}

/// Spec 5.3: one file, to the address its session was handed to.
fn handle_download(
    writer: &mut TcpStream,
    req: &Request,
    server: &Server,
    client_ip: &str,
) -> Outcome {
    let after = close_if_body(req);
    let Some(share) = server.share() else {
        return respond(writer, 403, Some(&message("Rejected")), after);
    };
    let query = req.query();
    let session = query.get("sessionId").map(String::as_str).unwrap_or("");
    if !server.may_download(&share, client_ip, session) {
        return respond(writer, 403, Some(&message("Rejected")), after);
    }
    let file_id = query.get("fileId").map(String::as_str).unwrap_or("");
    let (Some(meta), Some(path)) = (share.files.get(file_id), share.paths.get(file_id)) else {
        return respond(writer, 404, Some(&message("No such file")), after);
    };

    // Opened, then asked what it is: asking the path first and opening it
    // after is a window in which it can be swapped for something else.
    let opened = File::open(path).and_then(|file| file.metadata().map(|meta| (file, meta)));
    let (file, length) = match opened {
        Ok((file, info)) if info.is_file() => (file, info.len()),
        Ok(_) | Err(_) => {
            debug(format_args!("shared file {} is gone", path.display()));
            return respond(writer, 404, Some(&message("No such file")), after);
        }
    };

    let name = string_or(meta.get("fileName"), "download");
    let headers = [
        ("Content-Type", string_or(meta.get("fileType"), "application/octet-stream")),
        ("Content-Disposition", disposition(&name)),
        ("Cache-Control", "no-store".to_string()),
        ("X-Content-Type-Options", "nosniff".to_string()),
    ];
    if write_head(writer, 200, &headers, length, after).is_err() {
        return Outcome::Close;
    }
    match stream_file(file, length, writer) {
        Ok(()) => after,
        Err(e) => {
            // The length is already said, so anything short of it has to end
            // the connection: a browser left waiting for bytes that will not
            // come keeps a half file it calls finished only when it is closed.
            debug(format_args!("download of {} stopped: {e}", path.display()));
            Outcome::Close
        }
    }
}

/// Exactly `length` bytes of `file`, or an error.
fn stream_file(file: File, length: u64, writer: &mut TcpStream) -> io::Result<()> {
    let mut limited = file.take(length);
    let mut buffer = vec![0u8; CHUNK];
    let mut sent: u64 = 0;
    loop {
        let read = match limited.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        writer.write_all(&buffer[..read])?;
        sent += read as u64;
    }
    writer.flush()?;
    if sent < length {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the file shrank as it was sent"));
    }
    Ok(())
}

/// `attachment`, with the name twice: plain for a browser that reads only
/// `filename`, and RFC 5987's encoding for one that reads `filename*` and
/// would mangle anything past ASCII. A quote, a backslash or a line break in
/// the plain copy would end the header early or start another, so it keeps
/// printable ASCII and spaces alone.
fn disposition(name: &str) -> String {
    let plain: String = name
        .chars()
        .map(|c| if (c.is_ascii_graphic() && c != '"' && c != '\\') || c == ' ' { c } else { '_' })
        .collect();
    let mut encoded = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("attachment; filename=\"{plain}\"; filename*=UTF-8''{encoded}") // not prose: a header
}

/// One field of an `application/x-www-form-urlencoded` body.
fn form_value(body: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    text.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (percent_decode(name) == key).then(|| percent_decode(value))
    })
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// A size as the page shows it: bytes, then KB, MB and GB to one place.
fn human_size(bytes: i64) -> String {
    let units = ["KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < units.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", units[unit])
}

/// Spec 5.1: the page a browser opens at `http://<ip>:<port>/`.
///
/// Drawn here rather than by a script in the browser, so it needs none: the
/// list is the share's, its links carry the session the page made, and a
/// share with a PIN asks for it in a form posted back to this page. Nothing
/// in it comes from the request, and every name in it is escaped.
fn handle_page(
    writer: &mut TcpStream,
    req: &Request,
    server: &Server,
    client_ip: &str,
    pin: Option<&str>,
) -> Outcome {
    let after = if req.method == "GET" { close_if_body(req) } else { Outcome::Keep };
    let alias = html_escape(&hostname());
    let Some(share) = server.share() else {
        let body = page(
            &format!("{alias}: LocalSend"),
            "<p>Nothing is shared from this computer right now.</p>",
        );
        return write_page(writer, 404, &body, after);
    };

    let ask = |code: u16, note: &str| {
        let note =
            if note.is_empty() { String::new() } else { format!("<p class=\"note\">{note}</p>") };
        let form = format!(
            "{note}<form method=\"post\" action=\"/\"><label>PIN <input name=\"pin\" \
             inputmode=\"numeric\" autocomplete=\"off\" autofocus></label> \
             <button>Open</button></form>"
        );
        (code, page(&format!("Files from {alias}"), &form))
    };
    let (code, body) = match check_pin(server, share.pin(&server.required_pin), pin, client_ip) {
        PinAnswer::Missing => ask(401, ""),
        PinAnswer::Wrong => ask(401, "That PIN is not the one this share asks for."),
        PinAnswer::Locked => {
            ask(429, "Too many wrong PINs from here. Wait a minute, then try again.")
        }
        PinAnswer::Fine => {
            let session = match server.download_session(&share, client_ip, None) {
                Ok(id) => id,
                Err(e) => {
                    eprintln!(
                        "jayos-localsend: could not make a download's session ({e}), so a page \
                         was refused"
                    );
                    let note =
                        "<p class=\"note\">The files could not be opened just now. Try again \
                                in a moment.</p>";
                    return write_page(
                        writer,
                        500,
                        &page(&format!("Files from {alias}"), note),
                        after,
                    );
                }
            };
            let mut rows = String::new();
            for (id, meta) in share.files.iter() {
                let name = html_escape(&string_or(meta.get("fileName"), "file"));
                let size = human_size(as_int(meta.get("size")));
                rows.push_str(&format!(
                    "<li><a href=\"{API}/download?sessionId={session}&amp;fileId={id}\" \
                     download>{name}</a> <span>{size}</span></li>",
                    id = html_escape(id),
                ));
            }
            let count = share.files.len();
            let files = if count == 1 { "1 file".to_string() } else { format!("{count} files") };
            (200, page(&format!("Files from {alias}"), &format!("<p>{files}</p><ul>{rows}</ul>")))
        }
    };
    write_page(writer, code, &body, after)
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title><style>\
         body{{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem}}\
         li{{margin:.5rem 0}}span{{color:#666;margin-left:.5rem}}.note{{color:#b00}}\
         </style></head><body><h1>{title}</h1>{body}</body></html>"
    )
}

/// The page, with headers that keep a browser from doing more with it than
/// show it: no script, no frame, no referrer and no cache.
fn write_page(writer: &mut TcpStream, code: u16, body: &str, outcome: Outcome) -> Outcome {
    let headers = [
        ("Content-Type", "text/html; charset=utf-8".to_string()), // not prose: a header
        (
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'" // not prose: a header
                .to_string(),
        ),
        ("X-Content-Type-Options", "nosniff".to_string()),
        ("Referrer-Policy", "no-referrer".to_string()),
        ("Cache-Control", "no-store".to_string()),
    ];
    write_body(writer, code, &headers, body.as_bytes(), outcome)
}

/// Block until the island writes accept/decline, or time out.
///
/// The caller clears the file before publishing the prompt, so anything
/// present here is an answer to it rather than a leftover.
fn wait_for_decision(timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(text) = read_own(cfg().decision_file()) {
            let value = text.trim().to_string();
            if !value.is_empty() {
                let _ = fs::remove_file(cfg().decision_file());
                return value;
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
    "decline".to_string()
}

/// `info`, claiming the download API while `share` has something offered:
/// what the announcements and the replies to them say, read fresh each time
/// so a share is announced without a restart.
fn with_share(info: &DeviceInfo) -> DeviceInfo {
    let mut current = info.clone();
    current.download = Share::load(&cfg().share_file(), now_secs()).is_some();
    current
}

fn ip_string(addr: SocketAddr) -> String {
    addr.ip().to_string()
}

// ── reaching a peer ──────────────────────────────────────────────────────────

/// An https peer's certificate, by the fingerprint the peer announced: the
/// SHA-256 of the certificate's DER, which LocalSend writes as 64 hex digits
/// (packages/core/src/crypto/cert.rs, `fingerprint_from_cert_der`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pin([u8; 32]);

impl Pin {
    /// The 32 bytes a fingerprint names, written in either case: LocalSend
    /// writes upper case, and a peer that writes lower names the same
    /// certificate. `None` for anything that is not 64 hex digits, which
    /// names no certificate at all.
    fn parse(text: &str) -> Option<Pin> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            let high = char::from(*high).to_digit(16)?;
            let low = char::from(*low).to_digit(16)?;
            *byte = ((high << 4) | low) as u8;
        }
        Some(Pin(bytes))
    }

    /// The fingerprint of a certificate, from its DER.
    fn of(der: &[u8]) -> Pin {
        let mut hash = Sha256::new();
        hash.update(der);
        Pin(hash.finish())
    }
}

/// Upper case, as LocalSend writes a fingerprint.
impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

/// An https peer that presented a certificate other than the one it
/// announced.
struct PinMismatch {
    announced: Pin,
    presented: Pin,
}

impl fmt::Display for PinMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "certificate mismatch: the peer presented {}, not the {} it announced",
            self.presented, self.announced
        )
    }
}

/// The same as `Display`: rustls writes the error it carries this in with
/// `Debug`, and the fields' names would bury the sentence.
impl fmt::Debug for PinMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for PinMismatch {}

/// Holds an https peer to the certificate it announced, inside the handshake.
///
/// A LocalSend device's certificate is self-signed, so no authority vouches
/// for it, and the web's would not know it: what identifies the peer is the
/// fingerprint it announced, and a certificate whose SHA-256 is that
/// fingerprint is the peer, whatever name it carries -- peers are reached by
/// address, and their certificates name none. That is LocalSend's own
/// client's rule (packages/core/src/http/client/server_cert_verifier.rs).
/// Checked here, in the handshake, rather than once an answer comes back, so
/// that a device holding any other certificate is refused before a byte of
/// the request is written: it never learns the files' names, the PIN or a
/// session's tokens.
///
/// The certificate's dates are not read. The fingerprint names one
/// certificate exactly, and the handshake's signature, checked below against
/// that certificate's key, is what shows the peer holds it; a date would
/// only refuse a peer whose certificate has aged, which says nothing about
/// who it is.
#[derive(Debug)]
struct PinnedPeer {
    pin: Pin,
    /// The provider's own, so a signature is checked as rustls checks any.
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedPeer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let presented = Pin::of(end_entity);
        if presented != self.pin {
            let mismatch = PinMismatch { announced: self.pin, presented };
            return Err(rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(
                Arc::new(mismatch),
            ))));
        }
        Ok(ServerCertVerified::assertion())
    }

    // Both signatures are checked as rustls checks them, against the
    // certificate just matched: a certificate is public -- anyone who heard
    // the peer's announcement and dialled it has a copy -- and without these
    // a device could present the peer's without holding its key.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The certificate this program presents to a peer it reaches over https.
///
/// LocalSend's server asks every client for one and refuses a handshake
/// without it, unless it is serving its web page to browsers; it takes any
/// that parses, is in date and is correctly self-signed, and reads the
/// sender as whoever holds it (packages/core/src/http/server/common/
/// client_cert_verifier.rs, and `sender_fingerprint` in http/server/mod.rs).
struct Identity {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    /// The certificate's SHA-256: who the sender is, to a peer that has
    /// checked it.
    fingerprint: String,
}

/// Made the first time a run reaches an https peer, and never written
/// anywhere: the key lives in this process and ends with it.
///
/// WHY IN MEMORY. An https peer reads the sender of a request as whoever
/// holds this key, and LocalSend saves a transfer from a device marked as a
/// favourite without asking anybody, where that is turned on (its
/// `quickSaveFromFavorites`). A key kept in a file -- in the runtime
/// directory, or under the home directory, where a backup or a sync copies
/// it -- would let whoever read the file send to such a peer as this machine,
/// and keeping it from them would be one more file whose place and mode had
/// to be right on every machine. A key made each run is one no file holds.
/// What that costs is a lasting identity over https: a peer cannot mark this
/// machine as a favourite by its certificate, so a transfer to one is asked
/// about on the other side, as one from a stranger is. The identity this
/// machine keeps is the fingerprint it announces (`device_info`).
static IDENTITY: OnceLock<Result<Identity, String>> = OnceLock::new();

fn identity() -> Result<&'static Identity, String> {
    IDENTITY.get_or_init(Identity::generate).as_ref().map_err(String::clone)
}

impl Identity {
    /// An ECDSA P-256 key, and a certificate it signs itself. P-256 because
    /// every TLS stack takes it and making one costs nothing; an RSA key,
    /// which LocalSend's apps make, takes aws-lc-rs a measurable pause to
    /// make and buys nothing from a peer that takes any key it can verify.
    /// The certificate has rcgen's dates, 1975 to 4096, as LocalSend's
    /// current ones do: one that lives as long as this process has nothing to
    /// expire for.
    fn generate() -> Result<Identity, String> {
        let key = rcgen::KeyPair::generate()
            .map_err(|e| format!("could not make this machine's key for https: {e}"))?;
        let mut params = rcgen::CertificateParams::default();
        let mut name = rcgen::DistinguishedName::new();
        name.push(rcgen::DnType::CommonName, "jayos-localsend");
        params.distinguished_name = name;
        let cert = params
            .self_signed(&key)
            .map_err(|e| format!("could not make this machine's certificate for https: {e}"))?
            .der()
            .clone();
        Ok(Identity {
            fingerprint: Pin::of(&cert).to_string(),
            cert,
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        })
    }
}

/// rustls set up for one https peer: its certificate held to `pin`, and this
/// machine's presented.
fn pinned_tls(pin: Pin) -> Result<Arc<rustls::ClientConfig>, String> {
    let identity = identity()?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier =
        Arc::new(PinnedPeer { pin, algorithms: provider.signature_verification_algorithms });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("could not set up TLS: {e}"))?
        // rustls's name for a verifier of the caller's own, which here takes
        // one certificate, by its hash, where the web's takes any a public
        // authority signed.
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(
            vec![identity.cert.clone()],
            PrivateKeyDer::Pkcs8(identity.key.clone_key()),
        )
        .map_err(|e| format!("could not present this machine's certificate: {e}"))?;
    Ok(Arc::new(config))
}

/// The TLS of a request to a peer: none for http, and for https a handshake
/// held to the peer's certificate.
///
/// Made as ureq's own rustls connector is (src/tls/rustls.rs in ureq 3.6.0),
/// with its verifier and its client certificate this program's: ureq's
/// TlsConfig takes a client certificate, but has no room for a verifier of
/// the caller's own.
#[derive(Debug)]
struct PeerTls {
    /// `None` in an agent made for a plain http peer, which refuses an https
    /// address rather than check it any other way.
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl<In: Transport> Connector<In> for PeerTls {
    type Out = Either<In, PeerTlsTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else { return Ok(None) };
        if details.uri.scheme() != Some(&ureq::http::uri::Scheme::HTTPS) {
            return Ok(Some(Either::A(transport)));
        }
        let Some(config) = &self.tls else {
            return Err(ureq::Error::Tls(
                "an https peer is reached only through the certificate it announced, and none was given",
            ));
        };
        // A peer is reached by its address: rustls sends no name for one,
        // and the verifier reads none.
        let host = details.uri.host().unwrap_or_default();
        let Ok(address) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>()
        else {
            return Err(ureq::Error::Tls(
                "an https peer is reached by its address, never by a name",
            ));
        };
        let mut connection = ClientConnection::new(Arc::clone(config), ServerName::from(address))?;
        let mut socket = TransportAdapter::new(
            Box::new(transport) as Box<dyn Transport>,
            details.current_time.clone(),
        );
        // The handshake's allowance is measured from here, not from the
        // connection's start as ureq's own connector measures it: the call
        // that would, set_timeout_at, is ureq's alone. So the handshake may
        // run past the request's deadline by as long as the TCP connection
        // took; what follows it is held to that deadline again.
        socket.set_timeout(details.timeout);
        connection.complete_io(&mut socket).map_err(handshake_error)?;
        Ok(Some(Either::B(PeerTlsTransport {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream: StreamOwned::new(connection, socket),
        })))
    }
}

/// A handshake that failed, as ureq carries it: a TLS failure as rustls's own
/// error, which `describe` reads a certificate mismatch out of, and anything
/// else -- a timeout, a reset -- as what it was.
fn handshake_error(error: io::Error) -> ureq::Error {
    match error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        Some(tls) => ureq::Error::Rustls(tls.clone()),
        None => ureq::Error::from(error),
    }
}

/// A request's connection to an https peer, once its handshake has held.
struct PeerTlsTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl fmt::Debug for PeerTlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerTlsTransport").finish_non_exhaustive()
    }
}

impl Transport for PeerTlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

/// When a request to a peer is given up.
#[derive(Debug, Clone, Copy)]
enum Limits {
    /// Once it has taken this long, whatever it was doing.
    Whole(Duration),
    /// Once the peer has been silent for too long: in being reached, in taking
    /// the next bytes, and in answering when it has them all. Nothing bounds
    /// how long the whole of it takes.
    Silence { connect: Duration, silence: Duration, answer: Duration },
}

/// An upload's.
const UPLOAD_LIMITS: Limits = Limits::Silence {
    connect: UPLOAD_CONNECT_TIMEOUT,
    silence: UPLOAD_SILENCE,
    answer: UPLOAD_ANSWER_TIMEOUT,
};

/// The agent a request to a peer goes through. Every request to one is made
/// with an agent from here, and the subnet scan's with one for http.
///
/// NO PROXY. ureq's default configuration takes ALL_PROXY, HTTPS_PROXY and
/// HTTP_PROXY, in either case, and NO_PROXY, from the environment, and the
/// session JayOS starts this in may carry a proxy set for the web. A peer is
/// a device on this network, reached by its address: through a proxy the
/// request fails, since a proxy elsewhere cannot reach a private address,
/// and on its way it shows the proxy the files' names, the PIN and the
/// session's tokens.
///
/// THE TRANSPORT IS THIS PROGRAM'S. ureq's TCP, then `PeerTls`, which passes
/// plain http through and holds an https peer to its certificate; with no
/// `tls`, an https address is refused. No request to a peer is checked
/// against the web's certificate authorities, which no LocalSend device's
/// certificate comes from.
fn peer_agent(limits: Limits, tls: Option<Arc<rustls::ClientConfig>>) -> ureq::Agent {
    let config = ureq::Agent::config_builder().proxy(None);
    let config = match limits {
        Limits::Whole(timeout) => config.timeout_global(Some(timeout)),
        Limits::Silence { connect, silence, answer } => config
            .timeout_connect(Some(connect))
            .timeout_per_write(Some(silence))
            .timeout_recv_response(Some(answer))
            .timeout_recv_body(Some(silence)),
    };
    let config = config.build();
    ureq::Agent::with_parts(
        config,
        TcpConnector::default().chain(PeerTls { tls }),
        DefaultResolver::default(),
    )
}

/// A peer as a request reaches it.
#[derive(Debug, Clone, PartialEq)]
struct Target {
    /// `http://` or `https://`, the peer's address and port, and the API's
    /// path (`peer_base`).
    base: String,
    /// The certificate an https peer must present; none for http.
    pin: Option<Pin>,
}

/// Why a peer cannot be reached as it is known.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Unreachable {
    /// Its address is not an IP address.
    Address,
    /// It asks for https and announced no fingerprint to hold it to.
    Fingerprint,
}

impl fmt::Display for Unreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unreachable::Address => "its address is not an IP address",
            Unreachable::Fingerprint => {
                "it asks for https and announced no certificate fingerprint to check it by"
            }
        })
    }
}

impl Target {
    /// From what is known of a peer -- its entry in peers.json, or what an
    /// announcement said beside the address it came from -- by the scheme it
    /// announced. An https peer whose fingerprint is not a SHA-256 is refused
    /// here, before anything is dialled: with nothing to hold its certificate
    /// to, the request would go to whoever answers at the address.
    fn of(peer: &Value) -> Result<Target, Unreachable> {
        let base = peer_base(peer).ok_or(Unreachable::Address)?;
        if peer_protocol(peer) != "https" {
            return Ok(Target { base, pin: None });
        }
        let fingerprint = peer.get("fingerprint").and_then(Value::as_str).unwrap_or("");
        let pin = Pin::parse(fingerprint).ok_or(Unreachable::Fingerprint)?;
        Ok(Target { base, pin: Some(pin) })
    }

    /// The agent for a request to it that is given up within `limits`. The
    /// first one made for an https peer in a run makes this machine's
    /// certificate, which every later one presents.
    fn agent(&self, limits: Limits) -> Result<ureq::Agent, String> {
        let tls = self.pin.map(pinned_tls).transpose()?;
        Ok(peer_agent(limits, tls))
    }
}

/// Why a request to a peer came to nothing.
#[derive(Debug)]
enum PeerError {
    /// The request failed: the peer's status, or the connection, its
    /// handshake among it.
    Request(ureq::Error),
    /// The peer answered with something that is not the JSON the protocol
    /// says.
    Reply(String),
}

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerError::Request(e) => f.write_str(&describe(e)),
            PeerError::Reply(e) => f.write_str(e),
        }
    }
}

/// A failed request, in words. A certificate other than the one a peer
/// announced is said as that: rustls carries it in an error it writes out
/// with `Debug`, which would bury the one thing worth saying.
fn describe(error: &ureq::Error) -> String {
    if let ureq::Error::Rustls(rustls::Error::InvalidCertificate(CertificateError::Other(other))) =
        error
    {
        if let Some(mismatch) = other.0.downcast_ref::<PinMismatch>() {
            return mismatch.to_string();
        }
    }
    if matches!(error, ureq::Error::Timeout(_)) {
        return "the other device did not answer in time".to_string();
    }
    error.to_string()
}

/// A peer's answer, read as the JSON it should be, and no more of it than
/// MAX_RESPONSE. A body that cannot be read is read as empty, which is not
/// JSON either: the request was answered, and what came back is the fault.
fn read_reply<T: serde::de::DeserializeOwned>(
    response: &mut ureq::http::Response<ureq::Body>,
) -> Result<T, PeerError> {
    let text = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE)
        .lossy_utf8(true)
        .read_to_string()
        .unwrap_or_default();
    serde_json::from_str(&text).map_err(|e| PeerError::Reply(e.to_string()))
}

/// Spec 3.1, and 3.2's probe: this device's info, `info` serialised, to a
/// peer's register, and the peer's own in answer.
///
/// Serialised by the caller, once: the subnet scan posts the same info to
/// every address of a /24, and serialised here it was made 254 times.
///
/// To an https peer as to any, with the fingerprint this device announces,
/// though the certificate it presents has another: LocalSend's server then
/// answers and records nothing (`register` in packages/core/src/http/server/
/// v2.rs), and learns of this device as it learns of any it hears announce
/// itself, by registering with it in turn, over the http and under the
/// fingerprint this device announces. Claiming the certificate's would have
/// it listed twice, once under a fingerprint that changes with every run.
fn register_with(agent: &ureq::Agent, base: &str, info: &[u8]) -> Result<Value, PeerError> {
    let mut response = agent
        .post(format!("{base}/register"))
        .header("Content-Type", "application/json")
        .send(info)
        .map_err(PeerError::Request)?;
    read_reply(&mut response)
}

/// This device as a prepare-upload names it to `target`.
///
/// To an https peer, by the fingerprint of the certificate this program
/// presents, where to any other it is the one it announces: LocalSend's
/// server compares the two and answers 403 where the certificate does not
/// bear the claim out (`prepare_upload` in packages/core/src/http/server/
/// v2.rs), since the claim is what a favourite is found by.
fn sender_info(target: &Target) -> Result<DeviceInfo, String> {
    let mut info = device_info(DEFAULT_PORT);
    if target.pin.is_some() {
        info.fingerprint = identity()?.fingerprint.clone();
    }
    Ok(info)
}

/// Spec 4.1, as a sender asks it: `body` offers the files, and the answer is
/// the session the peer grants, or `None` where it answers 204, wanting none
/// of them.
fn prepare_upload(
    agent: &ureq::Agent,
    base: &str,
    body: &[u8],
    pin: Option<&str>,
) -> Result<Option<SessionAccepted>, PeerError> {
    let mut request =
        agent.post(format!("{base}/prepare-upload")).header("Content-Type", "application/json");
    if let Some(pin) = pin {
        // Encoded, where the Python interpolated it raw and produced an
        // invalid URL for a PIN with a space in it.
        request = request.query("pin", pin);
    }
    let mut response = request.send(body).map_err(PeerError::Request)?;
    if response.status() == 204 {
        return Ok(None);
    }
    read_reply(&mut response).map(Some)
}

/// Spec 4.2: one file's bytes, streamed from `source` as they are read.
fn upload_file(
    agent: &ureq::Agent,
    base: &str,
    session_id: &str,
    file_id: &str,
    token: &str,
    size: u64,
    source: &mut dyn Read,
) -> Result<(), PeerError> {
    agent
        .post(format!("{base}/upload"))
        .query("sessionId", session_id)
        .query("fileId", file_id)
        .query("token", token)
        .header("Content-Type", "application/octet-stream")
        .header("Content-Length", size.to_string())
        .send(ureq::SendBody::from_reader(source))
        .map(drop)
        .map_err(PeerError::Request)
}

/// Spec 4.3, as the sender asks it.
fn cancel_session(agent: &ureq::Agent, base: &str, session_id: &str) -> Result<(), PeerError> {
    agent
        .post(format!("{base}/cancel"))
        .query("sessionId", session_id)
        .send(&b""[..])
        .map(drop)
        .map_err(PeerError::Request)
}

// ── discovery ────────────────────────────────────────────────────────────────

/// An IPv4 socket of `kind`, made close-on-exec, for the two that have to be
/// made through libc: the multicast group's, whose options go between
/// socket() and bind(), and `port-free`'s, bound with SO_REUSEADDR.
///
/// SOCK_CLOEXEC, as std makes every socket and file it opens. Nothing here
/// execs today, but a socket made without it would pass into whatever a
/// later version, or a library it links, starts: the group's, bound to 53317
/// beside the LocalSend app, would be held by that program after the daemon
/// had gone, and its datagrams read there. In the call that makes the
/// socket, not an fcntl after it, which would leave a moment in which an exec
/// on another thread takes it anyway.
fn inet_socket(kind: libc::c_int, protocol: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: a plain socket(2) call, with no pointer passed.
    let raw = unsafe { libc::socket(libc::AF_INET, kind | libc::SOCK_CLOEXEC, protocol) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a descriptor socket(2) has just made, and nothing else
    // holds it: OwnedFd closes it on every path out of the caller.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// A UDP socket for the announcement group, not yet a member of it where it
/// is the one that listens (`join_group`).
///
/// SO_REUSEPORT is what lets the LocalSend app and this hold 53317 at the same
/// time; without it discovery only works when the app is closed.
fn multicast_socket(bind: bool) -> io::Result<UdpSocket> {
    if !bind {
        // Send only: nothing to share, so the plain constructor is enough.
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.set_multicast_ttl_v4(1)?;
        return Ok(socket);
    }

    // The options have to be set between socket() and bind(), which std's
    // UdpSocket::bind does in one step, so the socket is made here, owned
    // from the start, which closes it on every error path.
    let owned = inet_socket(libc::SOCK_DGRAM, libc::IPPROTO_UDP)?;
    let raw = owned.as_raw_fd();

    // SAFETY: every pointer passed below is to a value that outlives its
    // call, of the size the call is told.
    unsafe {
        let one: libc::c_int = 1;
        setsockopt(&owned, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
        // Best effort: an old kernel without it still works, just not
        // alongside the app.
        let _ = setsockopt(&owned, libc::SOL_SOCKET, libc::SO_REUSEPORT, &one);

        let address = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: DEFAULT_PORT.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from(Ipv4Addr::UNSPECIFIED).to_be() },
            sin_zero: [0; 8],
        };
        let bound = libc::bind(
            raw,
            &address as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if bound < 0 {
            return Err(io::Error::last_os_error());
        }

        let ttl: libc::c_int = 1;
        setsockopt(&owned, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &ttl)?;

        Ok(UdpSocket::from(owned))
    }
}

/// Join the announcement group. The kernel picks the interface by its routes,
/// so with no network there is none to join on, and it answers ENODEV.
fn join_group(socket: &UdpSocket) -> io::Result<()> {
    socket.join_multicast_v4(&MULTICAST_GROUP, &Ipv4Addr::UNSPECIFIED)
}

unsafe fn setsockopt<T>(
    fd: &OwnedFd,
    level: libc::c_int,
    name: libc::c_int,
    value: &T,
) -> io::Result<()> {
    // SAFETY: value outlives the call and its size is what setsockopt is told.
    let result = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            value as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn announce(socket: &UdpSocket, info: &DeviceInfo) {
    let payload = Announcement { info, announce: true };
    let Ok(bytes) = serde_json::to_vec(&payload) else { return };
    if let Err(e) = socket.send_to(&bytes, (MULTICAST_GROUP, DEFAULT_PORT)) {
        debug(format_args!("announce failed: {e}"));
    }
}

/// What the answer to an announcement from `address` is addressed by, as
/// `Target::of` reads it: the scheme, the port and the fingerprint the
/// announcement gave, and nothing else of it -- the address is the one the
/// datagram came from, never one the announcement names.
fn announcer(address: &str, message: &Value) -> Value {
    json!({
        "address": address,
        "port": message.get("port"),
        "protocol": message.get("protocol"),
        "fingerprint": message.get("fingerprint"),
    })
}

/// Spec 3.1: the answer to an announcement.
///
/// HTTP first: this device's info to the announcer's register, by the scheme
/// it announced and, for https, held to the fingerprint it announced. The
/// spec is explicit that the HTTP POST comes first and the UDP reply is a
/// fallback. Replying only over UDP -- which an earlier version of this did
/// -- leaves any peer that ignores UDP replies unaware we exist, and
/// discovery then looks one-directional for no visible reason.
///
/// Where the register fails, the fallback the spec allows, "a Multicast/UDP
/// message": this device's info with `announce` false, sent to the group,
/// where every device listens. An earlier version sent it to the announcer's
/// address and the port it announced, which is its HTTP server's -- the
/// server that has just failed to answer -- and not where it listens for
/// UDP, so the answer reached nothing. LocalSend's app sent its own fallback
/// to the group while it had one (its multicast service at v1.8.0 and
/// v1.15.4). The answer comes back to this socket too, since the group loops
/// back to its own members, and `listen` passes over it as it passes over
/// this device's announcements: it carries this device's fingerprint.
fn reply(socket: &UdpSocket, announcer: &Value, info: &DeviceInfo) {
    let Ok(body) = serde_json::to_vec(info) else { return };
    let registered = Target::of(announcer)
        .map_err(|why| why.to_string())
        .and_then(|target| Ok((target.agent(Limits::Whole(REGISTER_TIMEOUT))?, target)))
        .and_then(|(agent, target)| {
            register_with(&agent, &target.base, &body).map_err(|e| e.to_string())
        });
    let Err(why) = registered else { return };
    debug(format_args!("could not register with an announcer, so answering to the group: {why}"));

    let payload = Announcement { info, announce: false };
    let Ok(bytes) = serde_json::to_vec(&payload) else { return };
    if let Err(e) = socket.send_to(&bytes, (MULTICAST_GROUP, DEFAULT_PORT)) {
        debug(format_args!("udp reply to the group failed: {e}"));
    }
}

fn listen(
    peers: &Arc<Peers>,
    info: &DeviceInfo,
    forever: bool,
    timeout: Duration,
) -> io::Result<()> {
    let socket = Arc::new(multicast_socket(true)?);
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    // The daemon starts with the shell, which may be before the network does.
    // It used to end here, its HTTP server with it, and nothing started it
    // again until the next login. What waiting cannot mend, a socket that
    // could not be made or bound, has already been answered above.
    let mut said = false;
    while let Err(e) = join_group(&socket) {
        if !forever {
            return Err(e);
        }
        if !said {
            said = true;
            eprintln!(
                "no network to find other devices on yet ({e}), so trying again every {} seconds",
                GROUP_RETRY.as_secs()
            );
        }
        thread::sleep(GROUP_RETRY);
    }
    announce(&socket, info);
    let deadline = Instant::now() + timeout;

    let mut buffer = vec![0u8; 16384];
    while forever || Instant::now() < deadline {
        let (read, from) = match socket.recv_from(&mut buffer) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(e) => {
                debug(format_args!("discovery socket closed: {e}"));
                break;
            }
        };

        let Ok(message) = serde_json::from_slice::<Value>(&buffer[..read]) else { continue };
        if message.get("fingerprint").and_then(Value::as_str) == Some(info.fingerprint.as_str()) {
            continue;
        }

        let address = ip_string(from);
        peers.add(&message, &address);

        // Only an announcement expects a reply (spec 3.1).
        if truthy(message.get("announce")) {
            static REPLYING: AtomicUsize = AtomicUsize::new(0);
            let Some(slot) = admit(&REPLYING, MAX_REPLIES) else {
                debug(format_args!("answering {MAX_REPLIES} announcements, so not this one"));
                continue;
            };
            let announcer = announcer(&address, &message);
            let socket = Arc::clone(&socket);
            let info = with_share(info);
            if let Err(e) = thread::Builder::new().name("localsend-reply".into()).spawn(move || {
                let _slot = slot;
                reply(&socket, &announcer, &info)
            }) {
                debug(format_args!("could not start a reply: {e}"));
            }
        }
    }

    Ok(())
}

/// Spec 3.2, legacy mode: used when multicast produced nothing.
///
/// Some networks -- guest VLANs, most corporate wifi -- drop multicast
/// entirely, and without this discovery simply never works there with no
/// indication why.
///
/// Over http alone. A device that serves only https -- a LocalSend app with
/// its encryption on, which is its default -- does not answer, and is not
/// found this way. Probing one would take a client that accepts whatever
/// certificate answers, to learn its fingerprint, as LocalSend's own scan
/// does; every request this program makes to an https peer is held to a
/// fingerprint the peer announced, and a probe has none.
fn scan_subnet(peers: &Arc<Peers>, info: &DeviceInfo, timeout: Duration) {
    let ours: HashSet<String> = local_addresses().into_iter().collect();
    // By /24 prefix, so two addresses on the same subnet -- a wired and a
    // wireless interface on one network, or a second address on one interface
    // -- produce one sweep rather than 254 duplicate probes.
    let mut prefixes: Vec<&str> = Vec::new();
    for address in &ours {
        if let Some((prefix, _)) = address.rsplit_once('.') {
            if !prefixes.contains(&prefix) {
                prefixes.push(prefix);
            }
        }
    }

    let mut targets: Vec<String> = Vec::new();
    for prefix in prefixes {
        for n in 1..255 {
            let candidate = format!("{prefix}.{n}");
            // Every address of ours, not just the one this prefix came from.
            if !ours.contains(&candidate) {
                targets.push(candidate);
            }
        }
    }
    if targets.is_empty() {
        debug(format_args!("no address to scan from, so the legacy probe did nothing"));
        return;
    }

    // One agent shared by the workers rather than one per probe: the Python
    // opened a connection per host too, but building a client 254 times over
    // costs more here than the probe does. The body is shared the same way.
    let agent = peer_agent(Limits::Whole(timeout), None);
    let Ok(body) = serde_json::to_vec(info) else { return };
    let next = AtomicUsize::new(0);
    // The Python joined each probe with `timeout + 1` and carried on, so the
    // scan never held anything up for longer than that. Same bound, expressed
    // as a deadline the workers check.
    let deadline = Instant::now() + timeout + Duration::from_secs(1);

    thread::scope(|scope| {
        for _ in 0..SCAN_WORKERS.min(targets.len()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= targets.len() || Instant::now() >= deadline {
                    return;
                }
                let host = &targets[index];
                let base = format!("http://{host}:{DEFAULT_PORT}{API}");
                if let Ok(result) = register_with(&agent, &base, &body) {
                    peers.add(&result, host);
                }
            });
        }
    });
}

/// Every IPv4 address this machine holds on an interface that is up.
///
/// Was one UDP `connect` to 8.8.8.8, which sends no packet but asks the
/// routing table which source address the DEFAULT ROUTE would use. Two things
/// wrong with that, and the scan is the fallback for networks where discovery
/// has already failed, so both are silent:
///
///   - NO DEFAULT ROUTE, NO SCAN. A router with its uplink down, a cable
///     between two laptops, a conference network still behind its captive
///     portal: the connect fails, this returned nothing, `scan_subnet`
///     returned before probing a single host, and `discover` printed an empty
///     peer list and exit 0. That is exactly the network -- multicast dropped,
///     no internet -- the legacy scan exists to rescue.
///   - ONE INTERFACE ONLY. A laptop on wifi with a phone tethered over USB got
///     the wifi address and never looked at the tether.
///
/// getifaddrs answers what the machine actually has, which is the question.
fn local_addresses() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();

    // SAFETY: getifaddrs allocates the list and freeifaddrs releases it. The
    // list is only walked between the two, every node is null-checked before
    // it is read, and the sockaddr cast happens only once the family field
    // says AF_INET.
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }

        let mut node = head;
        while !node.is_null() {
            let entry = &*node;
            node = entry.ifa_next;

            if entry.ifa_addr.is_null() {
                continue;
            }
            if (*entry.ifa_addr).sa_family != libc::AF_INET as libc::sa_family_t {
                continue;
            }
            let flags = entry.ifa_flags as libc::c_int;
            if flags & libc::IFF_UP == 0 || flags & libc::IFF_LOOPBACK != 0 {
                continue;
            }

            let sin = &*(entry.ifa_addr as *const libc::sockaddr_in);
            let address = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if address.is_loopback() || address.is_unspecified() {
                continue;
            }
            let text = address.to_string();
            if !out.contains(&text) {
                out.push(text);
            }
        }

        libc::freeifaddrs(head);
    }

    out
}

// ── commands ─────────────────────────────────────────────────────────────────

/// Bind the API, preferring the default port.
///
/// Spec 1: "LocalSend does not require a specific port". The port travels in
/// every announcement, so falling back to an ephemeral one lets this run
/// alongside the LocalSend app instead of competing with it for 53317.
fn bind_api() -> Option<(TcpListener, u16)> {
    for port in [DEFAULT_PORT, 0] {
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)) {
            let actual = listener.local_addr().ok()?.port();
            return Some((listener, actual));
        }
    }
    None
}

fn cmd_daemon(program: &str, argv: &[String]) -> ExitCode {
    let opts = match DaemonArgs::parse(argv) {
        Ok(o) => o,
        Err(e) => return e.report(program, DAEMON_FLAGS),
    };
    // Asked before the port is bound, so a daemon refused has taken nothing.
    if let Some(refused) = refused_run_dir() {
        return refused;
    }
    let peers = Arc::new(Peers::new(opts.stale));

    // In a thread of its own: a download directory on a share that is not
    // there yet would hold the daemon up. What arrives meanwhile is safe from
    // it (`Partial::new`).
    let _ = thread::Builder::new()
        .name("localsend-leftovers".into())
        .spawn(|| remove_leftovers(&cfg().download_dir));

    let port = match bind_api() {
        None => {
            eprintln!("could not bind an HTTP port, so receiving is disabled");
            DEFAULT_PORT
        }
        Some((listener, actual)) => {
            if let Err(e) = store::write_json(cfg().port_file(), &json!({ "port": actual })) {
                eprintln!("could not record the port: {e}");
            }
            if actual != DEFAULT_PORT {
                eprintln!("port {DEFAULT_PORT} is in use, so listening on {actual} instead");
            }
            let server = Arc::new(Server {
                peers: Arc::clone(&peers),
                advertised_port: actual,
                session: Mutex::new(None),
                pins: PinLimiter::default(),
                required_pin: cfg().pin.clone(),
                prompting: AtomicBool::new(false),
                share_file: cfg().share_file(),
                downloads: Mutex::new(HashMap::new()),
            });
            if let Err(e) = thread::Builder::new()
                .name("localsend-http".into())
                .spawn(move || serve_forever(listener, server))
            {
                eprintln!("could not start the HTTP server: {e}");
            }
            actual
        }
    };

    let info = device_info(port);

    {
        let peers = Arc::clone(&peers);
        let info = info.clone();
        let interval = opts.interval;
        let scan = opts.scan;
        let _ = thread::Builder::new().name("localsend-announce".into()).spawn(move || {
            let socket = match multicast_socket(false) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("could not open the announcement socket: {e}");
                    return;
                }
            };
            let mut tried_scan = false;
            loop {
                announce(&socket, &with_share(&info));
                thread::sleep(interval);
                // If multicast has produced nothing at all after a while, the
                // network is probably dropping it; try the legacy method once.
                // Not before there is a network to ask, or the once is spent
                // on nothing.
                if !tried_scan && scan && peers.live().is_empty() && !local_addresses().is_empty() {
                    tried_scan = true;
                    let peers = Arc::clone(&peers);
                    let info = info.clone();
                    let _ = thread::Builder::new()
                        .name("localsend-scan".into())
                        .spawn(move || scan_subnet(&peers, &info, SCAN_TIMEOUT));
                }
            }
        });
    }

    {
        let peers = Arc::clone(&peers);
        let half = opts.stale_interval();
        let _ = thread::Builder::new().name("localsend-prune".into()).spawn(move || loop {
            thread::sleep(half);
            peers.flush();
        });
    }

    match listen(&peers, &info, true, Duration::ZERO) {
        Ok(()) => emit::success(),
        Err(e) => emit::failure(format!("could not listen for other devices: {e}")),
    }
}

fn cmd_discover(program: &str, argv: &[String]) -> ExitCode {
    let opts = match DiscoverArgs::parse(argv) {
        Ok(o) => o,
        Err(e) => return e.report(program, DISCOVER_FLAGS),
    };
    if let Some(refused) = refused_run_dir() {
        return refused;
    }
    let peers = Arc::new(Peers::new(opts.timeout.as_secs_f64() * 3.0));
    let info = device_info(DEFAULT_PORT);

    if let Err(e) = listen(&peers, &info, false, opts.timeout) {
        // The Python let this propagate as a traceback and exit non-zero. The
        // envelope says the same thing in the shape every other helper uses.
        return emit::failure(format!("could not join the discovery group: {e}"));
    }
    if peers.live().is_empty() && opts.scan {
        scan_subnet(&peers, &info, SCAN_TIMEOUT);
    }
    peers.flush();
    emit::json(&peers.live())
}

/// Spec 4.1's request: who we are and what we are offering.
#[derive(Debug, Serialize)]
struct PrepareRequest<'a> {
    info: &'a DeviceInfo,
    files: &'a Ordered,
}

/// The peer's reply to it.
///
/// `sessionId` stays a `Value` because a peer that answers with a number
/// rather than a string is odd but not a reason to abandon the transfer --
/// which is what the Python did with it. `files` is `Ordered`, so the tokens
/// are uploaded in the order the peer listed them rather than sorted by a
/// uuid, which is no order at all.
#[derive(Debug, Default, Deserialize)]
struct SessionAccepted {
    #[serde(rename = "sessionId", default)]
    session_id: Value,
    /// Absent, null and `{}` all mean "nothing accepted", as `or {}` did.
    #[serde(default)]
    files: Option<Ordered>,
}

/// The transfer in progress, for `cancel` to pick up.
#[derive(Debug, Serialize)]
struct SessionRecord<'a> {
    id: &'a str,
    peer: &'a Value,
    direction: &'a str,
}

fn cmd_send(program: &str, argv: &[String]) -> ExitCode {
    let opts = match SendArgs::parse(argv) {
        Ok(o) => o,
        Err(e) => return e.report(program, SEND_FLAGS),
    };
    // Read before anything else is, so a PIN file that is refused leaves no
    // trace of a transfer.
    let pin = match given_pin(opts.pin, opts.pin_file.as_deref()) {
        Ok(pin) => pin,
        Err(e) => return emit::failure(e),
    };
    if let Some(refused) = refused_run_dir() {
        return refused;
    }

    let stored: Value = read_own_json(cfg().peers_file()).unwrap_or_else(|| json!({"peers": []}));
    let peer = stored
        .get("peers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .find(|candidate| {
            let fingerprint = candidate.get("fingerprint").and_then(Value::as_str);
            let alias = candidate.get("alias").and_then(Value::as_str);
            fingerprint == Some(opts.peer.as_str()) || alias == Some(opts.peer.as_str())
        })
        .cloned();

    let Some(peer) = peer else {
        return emit::failure(format!(
            "no peer matching '{}'. Run `jayos-localsend discover`",
            opts.peer
        ));
    };

    let alias = peer.get("alias").and_then(Value::as_str).unwrap_or("peer").to_string();
    let target = match Target::of(&peer) {
        Ok(target) => target,
        Err(Unreachable::Address) => {
            return emit::failure(format!(
                "'{}' has no usable address. Run `jayos-localsend discover` again",
                opts.peer
            ));
        }
        Err(Unreachable::Fingerprint) => {
            return emit::failure(format!(
                "'{}' asks for https but announced no certificate fingerprint to check it by, \
                 so nothing was sent. Run `jayos-localsend discover` again",
                opts.peer
            ));
        }
    };

    let mut files = Ordered::default();
    let mut paths: HashMap<String, PathBuf> = HashMap::new();
    let mut first_name = String::new();

    for entry in &opts.files {
        let path = expanduser(entry);
        if !path.is_file() {
            return emit::failure(format!("not a file: {}", path.display()));
        }
        let size = match path.metadata() {
            Ok(meta) => meta.len(),
            Err(e) => return emit::failure(format!("could not read {}: {e}", path.display())),
        };
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| entry.clone());
        if first_name.is_empty() {
            first_name = file_name.clone();
        }

        let id = match uuid4() {
            Ok(id) => id,
            Err(e) => {
                return emit::failure(format!(
                    "could not make the transfer's ids ({e}), so nothing was sent"
                ))
            }
        };
        let mut meta = Map::new();
        meta.insert("id".into(), json!(id));
        meta.insert("fileName".into(), json!(file_name));
        meta.insert("size".into(), json!(size));
        meta.insert("fileType".into(), json!(guess_mime(&file_name)));
        if opts.checksum {
            match file_digest(&path) {
                Ok(digest) => {
                    meta.insert("sha256".into(), json!(digest));
                }
                Err(e) => return emit::failure(format!("could not read {}: {e}", path.display())),
            }
        }

        files.push(id.clone(), Value::Object(meta));
        paths.insert(id, path);
    }

    // Before the island is shown a transfer: an https peer is reached with a
    // certificate of this machine's, and a send that could not make one has
    // not begun.
    let agents = target
        .agent(Limits::Whole(PREPARE_TIMEOUT))
        .and_then(|prepare| Ok((prepare, target.agent(UPLOAD_LIMITS)?)))
        .and_then(|agents| Ok((agents, sender_info(&target)?)));
    let ((prepare, upload), info) = match agents {
        Ok(ready) => ready,
        Err(e) => return emit::failure(e),
    };

    set_state(json!({
        "state": "pending",
        "peer": alias,
        "direction": "send",
        "file": first_name,
        "count": files.len(),
    }));

    // Serialised from a struct, not `json!`: routing `files` through `Value`
    // would sort it by file id and offer the peer the files in an order the
    // person who ran this did not choose.
    let body = match serde_json::to_vec(&PrepareRequest { info: &info, files: &files }) {
        Ok(b) => b,
        Err(e) => return emit::failure(format!("could not build the request: {e}")),
    };

    let session = match prepare_upload(&prepare, &target.base, &body, pin.as_deref()) {
        Ok(Some(session)) => session,
        Ok(None) => {
            set_state(json!({ "state": "sent", "peer": alias, "total": 0 }));
            return emit::success_with("peer reports nothing to transfer");
        }
        Err(PeerError::Reply(e)) => {
            set_state(json!({ "state": "failed", "peer": alias, "error": e }));
            return emit::failure(format!("could not read the reply from {alias}: {e}"));
        }
        Err(PeerError::Request(ureq::Error::StatusCode(code))) => {
            // Spec 4.1 defines each of these; collapsing them into "failed"
            // hides the difference between a declined transfer and a wrong
            // PIN.
            let reason = match code {
                400 => "the peer rejected the request as malformed".to_string(),
                401 => "a PIN is required, or the PIN was wrong".to_string(),
                403 => "the peer declined the transfer".to_string(),
                409 => "the peer is busy with another transfer".to_string(),
                429 => "too many requests. Wait and retry".to_string(),
                500 => "the peer reported an internal error".to_string(),
                other => format!("HTTP {other}"),
            };
            set_state(json!({ "state": "failed", "peer": alias, "error": reason }));
            return emit::failure(reason);
        }
        Err(e @ PeerError::Request(_)) => {
            set_state(json!({ "state": "failed", "peer": alias, "error": e.to_string() }));
            return emit::failure(format!("could not reach {alias}: {e}"));
        }
    };

    let session_id = session.session_id.as_str().unwrap_or("").to_string();
    let tokens = session.files.unwrap_or_default();

    if tokens.is_empty() {
        set_state(json!({ "state": "sent", "peer": alias, "total": 0 }));
        return emit::success_with("peer accepted no files");
    }

    let recorded = store::write_json(
        cfg().session_file(),
        &SessionRecord { id: &session_id, peer: &peer, direction: "send" },
    );
    if let Err(e) = &recorded {
        debug(format_args!("could not record the session: {e}"));
    }

    let sending = Sending {
        agent: &upload,
        base: &target.base,
        session_id: &session_id,
        alias: &alias,
        files: &files,
        paths: &paths,
    };
    let result = sending.upload_all(&tokens);
    // `cancel` takes the session away before it tells the peer, so a session
    // gone is why the peer stopped this. It says so to the island and to the
    // peer itself, and `failed` here would write over it.
    if result.is_err() && recorded.is_ok() && read_own(cfg().session_file()).is_none() {
        return emit::failure("cancelled");
    }
    // However it ended, the transfer is over, and there is nothing left for
    // `cancel` to end.
    let _ = fs::remove_file(cfg().session_file());

    if let Err(failure) = result {
        set_state(json!({
            "state": "failed", "peer": alias, "file": failure.file, "error": failure.reason,
        }));
        // Told to the peer too, or a receiver waits out its own limit with
        // the transfer still open, refusing everybody else. Best effort: the
        // peer may be what failed.
        if let Ok(agent) = target.agent(Limits::Whole(CANCEL_TIMEOUT)) {
            let _ = cancel_session(&agent, &target.base, &session_id);
        }
        return emit::failure(match failure.file {
            Some(name) => format!("upload of {name} failed: {}", failure.reason),
            None => failure.reason,
        });
    }

    set_state(json!({ "state": "sent", "peer": alias, "total": tokens.len() }));
    emit::success_with(format!("sent {} file(s) to {alias}", tokens.len()))
}

/// A transfer the peer has accepted, as its files go.
struct Sending<'a> {
    agent: &'a ureq::Agent,
    base: &'a str,
    session_id: &'a str,
    alias: &'a str,
    files: &'a Ordered,
    paths: &'a HashMap<String, PathBuf>,
}

/// Why it ended early, and over which file, where it was one's.
#[derive(Debug)]
struct SendFailure {
    file: Option<String>,
    reason: String,
}

impl Sending<'_> {
    /// Every file the peer gave a token for, in its order. An error is
    /// answered in one place, `cmd_send`: answered where each was met, some
    /// left the session file behind for a later `cancel` to find, and some
    /// left the island waiting.
    fn upload_all(&self, tokens: &Ordered) -> Result<(), SendFailure> {
        let mut going: Vec<(&str, &str, &Path, u64)> = Vec::new();
        for (file_id, token) in tokens.iter() {
            let offered = self.files.get(file_id).zip(self.paths.get(file_id));
            let Some((meta, path)) = offered else {
                // The Python raised KeyError here and died with a traceback.
                return Err(SendFailure {
                    file: None,
                    reason: format!(
                        "the peer returned a token for a file that was not offered: {file_id}"
                    ),
                });
            };
            let size = as_int(meta.get("size")).max(0) as u64;
            going.push((file_id, token.as_str().unwrap_or(""), path, size));
        }
        let total_bytes = going.iter().map(|(.., size)| size).sum::<u64>().max(1);

        let mut done_bytes: u64 = 0;
        for (file_id, token, path, size) in going {
            let name =
                path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let failed = |reason: String| SendFailure { file: Some(name.clone()), reason };

            // Streamed rather than read into memory: a multi-gigabyte file
            // would otherwise be loaded whole before a single byte is sent.
            let source = File::open(path).map_err(|e| failed(e.to_string()))?;
            let mut reader = ProgressReader {
                source,
                sent: 0,
                done_bytes,
                total_bytes,
                last_report: None,
                alias: self.alias.to_string(),
                file: name.clone(),
                count: tokens.len(),
            };
            upload_file(self.agent, self.base, self.session_id, file_id, token, size, &mut reader)
                .map_err(|e| {
                    failed(match e {
                        PeerError::Request(ureq::Error::StatusCode(403)) => {
                            "invalid token or address".to_string()
                        }
                        PeerError::Request(ureq::Error::StatusCode(409)) => {
                            "the peer started another session".to_string()
                        }
                        PeerError::Request(ureq::Error::StatusCode(422)) => {
                            "checksum mismatch".to_string()
                        }
                        PeerError::Request(ureq::Error::StatusCode(other)) => {
                            format!("HTTP {other}")
                        }
                        other => other.to_string(),
                    })
                })?;
            done_bytes += size;
        }
        Ok(())
    }
}

/// A file being uploaded, reporting progress as it is read.
struct ProgressReader {
    source: File,
    sent: u64,
    done_bytes: u64,
    total_bytes: u64,
    last_report: Option<Instant>,
    alias: String,
    file: String,
    count: usize,
}

impl Read for ProgressReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.source.read(buf)?;
        if read == 0 {
            return Ok(0);
        }
        self.sent += read as u64;

        let now = Instant::now();
        let due = self
            .last_report
            .map(|t| now.duration_since(t) > Duration::from_millis(200))
            .unwrap_or(true);
        if due {
            self.last_report = Some(now);
            let percent = ((self.done_bytes + self.sent) * 100 / self.total_bytes).min(100);
            set_state(json!({
                "state": "sending",
                "peer": self.alias,
                "direction": "send",
                "file": self.file,
                "count": self.count,
                "percent": percent,
            }));
        }
        Ok(read)
    }
}

/// Spec 4.3, for an upload this machine is sending, which is the one transfer
/// that leaves a session to cancel by.
///
/// With none, nothing is written. It used to say cancelled whatever was going
/// on, over a send the other person had yet to answer, which then went when
/// they did, and over a transfer arriving, which went on.
fn cmd_cancel() -> ExitCode {
    if let Some(refused) = refused_run_dir() {
        return refused;
    }
    let session: Value = read_own_json(cfg().session_file()).unwrap_or_else(|| json!({}));
    let id = session.get("id").and_then(Value::as_str).unwrap_or("");
    let peer = session.get("peer");

    if id.is_empty() || !truthy(peer) {
        return emit::success_with(
            "there is no upload under way to cancel. A send still waiting for an answer is \
             stopped with Ctrl+C in its own terminal",
        );
    }

    // Taken away before the peer is told, which is how the send it ends knows
    // that it was cancelled and did not fail.
    let _ = fs::remove_file(cfg().session_file());

    // Best effort: the peer may already have gone, and the local state still
    // has to be cleared. A peer that cannot be reached as it is recorded -- no
    // address, or https with no fingerprint to hold it to -- is not told at
    // all.
    if let Some(Ok(target)) = peer.map(Target::of) {
        if let Ok(agent) = target.agent(Limits::Whole(CANCEL_TIMEOUT)) {
            let _ = cancel_session(&agent, &target.base, id);
        }
    }

    set_state(json!({ "state": "cancelled" }));
    emit::success_with("cancelled")
}

/// The files the shell reads, in one answer.
#[derive(Debug, Serialize)]
struct Status {
    state: Value,
    peers: Value,
    port: Value,
    /// What `share` offers, or null: its file names, when it ends, whether it
    /// asks for a PIN, and the addresses a browser opens. Never the PIN or
    /// the paths.
    share: Value,
}

fn cmd_status() -> ExitCode {
    if let Some(refused) = refused_run_dir() {
        return refused;
    }
    let state: Value = read_own_json(cfg().state_file()).unwrap_or_else(|| json!({}));
    let stored: Value = read_own_json(cfg().peers_file()).unwrap_or_else(|| json!({"peers": []}));
    let port: Value = read_own_json(cfg().port_file()).unwrap_or_else(|| json!({"port": null}));

    let port = port.get("port").cloned().unwrap_or(Value::Null);
    let share = Share::load(&cfg().share_file(), now_secs())
        .map(|share| share_summary(&share, port.as_u64().map(|p| p as u16), &local_addresses()))
        .unwrap_or(Value::Null);

    emit::json(&Status {
        state,
        peers: stored.get("peers").cloned().unwrap_or_else(|| json!([])),
        port,
        share,
    })
}

/// What `status` and `share` say of a share: never its PIN or its paths.
fn share_summary(share: &Share, port: Option<u16>, addresses: &[String]) -> Value {
    let names: Vec<String> =
        share.files.values().map(|f| string_or(f.get("fileName"), "file")).collect();
    let urls: Vec<String> = match port {
        Some(port) => addresses.iter().map(|a| format!("http://{a}:{port}/")).collect(),
        None => Vec::new(),
    };
    json!({
        "files": names,
        "expires": share.expires,
        "pin": !share.pin(&cfg().pin).is_empty(),
        "urls": urls,
    })
}

/// `share <file>...`: offer the files to a browser through the daemon.
fn cmd_share(program: &str, argv: &[String]) -> ExitCode {
    let opts = match ShareArgs::parse(argv) {
        Ok(o) => o,
        Err(e) => return e.report(program, SHARE_FLAGS),
    };
    let pin = match given_pin(opts.pin, opts.pin_file.as_deref()) {
        Ok(pin) => pin,
        Err(e) => return emit::failure(e),
    };
    if let Some(refused) = refused_run_dir() {
        return refused;
    }

    // The daemon serves the share, so one that is not running would leave an
    // address that answers nothing. The port file can outlive the daemon, so
    // the port is asked as well as read.
    let port = read_own_json::<Value>(cfg().port_file())
        .and_then(|v| v.get("port").and_then(Value::as_u64))
        .and_then(|p| u16::try_from(p).ok());
    let answering = port.is_some_and(|p| {
        TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, p)),
            Duration::from_secs(1),
        )
        .is_ok()
    });
    let Some(port) = port.filter(|_| answering) else {
        return emit::failure(
            "LocalSend is not running, so nothing could serve the files: turn it on in the \
             control room (Integrations, LocalSend), then share again",
        );
    };

    let mut files = Ordered::default();
    let mut paths: HashMap<String, PathBuf> = HashMap::new();
    for entry in &opts.files {
        // Resolved now, so the share names the file it was given even if a
        // link on the way to it is changed later.
        let path = match fs::canonicalize(expanduser(entry)) {
            Ok(path) if path.is_file() => path,
            _ => return emit::failure(format!("not a file: {entry}")),
        };
        let size = match path.metadata() {
            Ok(meta) => meta.len(),
            Err(e) => return emit::failure(format!("could not read {}: {e}", path.display())),
        };
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| entry.clone());

        let id = match uuid4() {
            Ok(id) => id,
            Err(e) => {
                return emit::failure(format!(
                    "could not make the share's ids ({e}), so nothing was shared"
                ))
            }
        };
        let mut meta = Map::new();
        meta.insert("id".into(), json!(id));
        meta.insert("fileName".into(), json!(file_name));
        meta.insert("size".into(), json!(size));
        meta.insert("fileType".into(), json!(guess_mime(&file_name)));
        if opts.checksum {
            match file_digest(&path) {
                Ok(digest) => {
                    meta.insert("sha256".into(), json!(digest));
                }
                Err(e) => return emit::failure(format!("could not read {}: {e}", path.display())),
            }
        }
        files.push(id.clone(), Value::Object(meta));
        paths.insert(id, path);
    }

    let id = match uuid4() {
        Ok(id) => id,
        Err(e) => {
            return emit::failure(format!(
                "could not make the share's ids ({e}), so nothing was shared"
            ))
        }
    };
    let share = Share {
        id,
        files,
        paths,
        pin: pin.unwrap_or_default(),
        expires: now_secs() + (opts.minutes * 60) as i64,
    };
    if let Err(e) = store::write_json(cfg().share_file(), &share) {
        return emit::failure(format!("could not record the share: {e}"));
    }
    emit::json(&share_summary(&share, Some(port), &local_addresses()))
}

/// `unshare`: stop offering what `share` offered.
fn cmd_unshare() -> ExitCode {
    if let Some(refused) = refused_run_dir() {
        return refused;
    }
    match fs::remove_file(cfg().share_file()) {
        Ok(()) => emit::success_with("stopped sharing"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => emit::success_with("nothing was shared"),
        Err(e) => emit::failure(format!("could not stop sharing: {e}")),
    }
}

// ── files ────────────────────────────────────────────────────────────────────

fn expanduser(entry: &str) -> PathBuf {
    if entry == "~" {
        return paths::home();
    }
    match entry.strip_prefix("~/") {
        Some(rest) => paths::home().join(rest),
        None => PathBuf::from(entry),
    }
}

fn file_digest(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buffer[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.hex())
}

/// `mimetypes.guess_type`, reduced to a table.
///
/// Python's version also reads /etc/mime.types, so an obscure extension could
/// resolve there and will not here. The field is advisory -- our own receiver
/// ignores it and LocalSend uses it to pick an icon -- so the common types are
/// worth having and the rest fall back exactly as the Python's did.
fn guess_mime(name: &str) -> &'static str {
    let extension = match name.rsplit_once('.') {
        Some((_, ext)) => ext.to_ascii_lowercase(),
        None => return "application/octet-stream",
    };

    match extension.as_str() {
        "txt" | "text" | "log" => "text/plain",
        "md" => "text/markdown",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "xml" => "text/xml",
        "csv" => "text/csv",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "bz2" => "application/x-bzip2",
        "xz" => "application/x-xz",
        "tar" => "application/x-tar",
        "7z" => "application/x-7z-compressed",
        "rar" => "application/vnd.rar",
        "png" => "image/png",
        "jpg" | "jpeg" | "jpe" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "tif" | "tiff" => "image/tiff",
        "svg" => "image/svg+xml",
        "ico" => "image/vnd.microsoft.icon",
        "heic" => "image/heic",
        "mp3" => "audio/mpeg",
        "wav" => "audio/x-wav",
        "ogg" | "oga" => "audio/ogg",
        "opus" => "audio/opus",
        "flac" => "audio/flac",
        "m4a" => "audio/mp4",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "py" => "text/x-python",
        "sh" => "application/x-sh",
        "c" | "h" => "text/x-c",
        "rs" => "text/rust",
        "deb" => "application/vnd.debian.binary-package",
        "rpm" => "application/x-redhat-package-manager",
        "apk" => "application/vnd.android.package-archive",
        "iso" => "application/x-iso9660-image",
        "epub" => "application/epub+zip",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}

// ── the command line ─────────────────────────────────────────────────────────
//
// argparse accepted `--name value` as well as `--name=value`, and `discover`
// has a short `-t`. `support::cli`'s parser deliberately does not guess which
// flags take a value -- it cannot, because other scripts have `--flag
// positional` -- so the four verbs that take options read their own arguments
// here. Each is a pure function over the argument list, which is what makes
// it testable.
//
// AN OPTION THIS PROGRAM DOES NOT KNOW
//
// Reading its own arguments also means opting into the policy `support::cli`
// sets out, and this file was the hand-rolled parser that had not. Its answer
// there is REFUSE: no `Process` block passes a flag to any verb here --
// JayOS's IslandService.qml, the one thing that starts `daemon`, starts it
// bare, and localsend-setup.sh only asks `port-free` -- so a refusal reaches a
// shell or a person, never a widget. And every option here either restrains
// the program or protects the transfer, which is the other half of that test.
//
// What `send` did instead was RECLASSIFY. Its catch-all arm pushed anything it
// did not recognise onto the positional list, so
//
//     jayos-localsend send phone report.pdf --cheksum
//
// made "--cheksum" the second FILE and answered "not a file: --cheksum" -- a
// message about a missing file, for a misspelled option, with the integrity
// check that was asked for silently not applied. The same arm swallowed a bare
// `--`, so `jayos-localsend send -- ./file` took "--" as the PEER and shifted
// every real argument one place along; `cli.rs` has a test asserting that line
// keeps working, and this is the parser that actually reads it.
//
// `--pin` was worse, because it succeeded. It took the next argument whatever
// it was, so `send phone f --pin --checksum` sent with the pin set to the
// string "--checksum" and checksum still false: two options given, neither
// honoured, and the file went out anyway.
//
// `daemon` and `discover` dropped an unknown option on the floor, which is the
// same failure with a quieter symptom -- `--intervall 30` left the daemon
// broadcasting every 5 seconds for as long as it ran, saying nothing. That is
// the case `cli.rs` names when it explains why `jayos-controllers` refuses a flag
// a widget does pass: a poll rate nobody chose, on a machine whose battery
// notices.
//
// The known lists sit beside the matches that read them, which is the risk
// `cli.rs` names in turn: a flag a caller really does pass and the list omits
// turns a working call site into a refusal. JayOS runs this binary from four
// places -- its island, its LocalSend page, localsend-setup.sh and
// localsend-send.sh -- and none of them passes one.

/// Why a verb refused the arguments it was given.
///
/// Two kinds, because they are two different messages. An unrecognised option
/// goes through `emit::unknown_flag` -- the same function the six helpers using
/// `Args::reject_unknown` call, so one mistake has one wording AND one exit
/// status (`emit::REFUSED`, 2) whether the parser was hand-rolled or not.
/// Everything else is this program's own usage text.
#[derive(Debug, PartialEq)]
enum ArgError {
    /// Option names as they will be printed, without their dashes: the
    /// spelling `emit::unknown_flag` and `cli::Args::has` both use.
    Unknown(Vec<String>),
    Usage(String),
}

impl ArgError {
    /// Report this, and return the program's whole answer.
    fn report(self, program: &str, known: &[&str]) -> ExitCode {
        match self {
            ArgError::Unknown(names) => emit::unknown_flag(program, &names, known),
            ArgError::Usage(message) => emit::failure(message),
        }
    }
}

/// Refuse any `--name` in `argv` that this verb does not accept.
///
/// The question `cli::Args::unknown_flags` answers, asked of a raw argv by the
/// verbs that read their own. Order is kept and duplicates with it, for the
/// reason given there: a command line typed with two mistakes in it is one
/// somebody is about to retype, and naming half of them earns a second run.
///
/// Only a `--` prefix counts. `-t` is discover's short timeout and `-3.txt`
/// would be a filename, and `cli::Args` draws the line in exactly the same
/// place -- a token that is not `--name` is never reported as an option.
///
/// `valued` is the half of `known` that takes a value, and it is not
/// decoration. `--checksum=yes` and `--no-scan=1` are both KNOWN names, so
/// checking the name alone waves them straight through -- and then `send`'s
/// match fell to its catch-all and made "--checksum=yes" a FILE, while the
/// daemon's `any(|a| a == "--no-scan")` never matched and the subnet scan
/// stayed on. argparse refused both, and jayos-steam-downloads' hand-rolled
/// parser refuses them for the same reason.
///
/// A bad value is NOT refused: `--interval=abc` is a known option someone
/// mistyped the number of, and the readers below fall back to the default
/// rather than abort a daemon over it.
fn check_options(argv: &[String], known: &[&str], valued: &[&str]) -> Result<(), ArgError> {
    let mut unknown: Vec<String> = Vec::new();
    let mut misused: Option<String> = None;

    for arg in argv {
        let Some(rest) = arg.strip_prefix("--") else { continue };
        // A bare `--` is a separator, not an option. `Args::parse` drops it.
        if rest.is_empty() {
            continue;
        }
        let (name, has_value) = match rest.split_once('=') {
            Some((k, _)) => (k, true),
            None => (rest, false),
        };
        if !known.contains(&name) {
            unknown.push(name.to_string());
        } else if has_value && !valued.contains(&name) && misused.is_none() {
            misused = Some(format!("--{name} takes no value"));
        }
    }

    // Unknown names first: a name that does not exist is the larger mistake,
    // and reporting the value complaint for a flag that is not real would
    // point at the wrong half of what was typed.
    if !unknown.is_empty() {
        return Err(ArgError::Unknown(unknown));
    }
    match misused {
        Some(message) => Err(ArgError::Usage(message)),
        None => Ok(()),
    }
}

#[derive(Debug, PartialEq)]
struct DaemonArgs {
    interval: Duration,
    stale: f64,
    scan: bool,
}

/// What `daemon` accepts, without the dashes, and which of them take a value.
const DAEMON_FLAGS: &[&str] = &["interval", "stale", "no-scan"];
const DAEMON_VALUED: &[&str] = &["interval", "stale"];

impl DaemonArgs {
    fn parse(argv: &[String]) -> Result<DaemonArgs, ArgError> {
        check_options(argv, DAEMON_FLAGS, DAEMON_VALUED)?;
        Ok(DaemonArgs {
            interval: seconds(option_value(argv, &["--interval"]), 5.0),
            stale: option_value(argv, &["--stale"]).and_then(|v| v.parse().ok()).unwrap_or(60.0),
            scan: !argv.iter().any(|a| a == "--no-scan"),
        })
    }

    /// Half the stale window, as the prune loop used.
    ///
    /// Floored rather than taken literally: `--stale 0` made the Python spin
    /// on `time.sleep(0)`, and a busy loop is the one behaviour nothing can be
    /// depending on.
    fn stale_interval(&self) -> Duration {
        let half = (self.stale / 2.0).max(0.05);
        if half.is_finite() && half < u32::MAX as f64 {
            Duration::from_secs_f64(half)
        } else {
            Duration::from_secs(30)
        }
    }
}

#[derive(Debug, PartialEq)]
struct DiscoverArgs {
    timeout: Duration,
    scan: bool,
}

/// What `discover` accepts, without the dashes.
///
/// `-t` is missing from the list on purpose: it is a short alias for
/// `--timeout` and `unknown_options` only inspects `--name` tokens, so it can
/// neither be reported as unknown nor be named in the "expected one of" line.
/// Naming the long form is the answer someone can act on either way.
const DISCOVER_FLAGS: &[&str] = &["timeout", "no-scan"];
const DISCOVER_VALUED: &[&str] = &["timeout"];

impl DiscoverArgs {
    fn parse(argv: &[String]) -> Result<DiscoverArgs, ArgError> {
        check_options(argv, DISCOVER_FLAGS, DISCOVER_VALUED)?;
        Ok(DiscoverArgs {
            timeout: seconds(option_value(argv, &["-t", "--timeout"]), 3.0),
            scan: !argv.iter().any(|a| a == "--no-scan"),
        })
    }
}

/// A number of seconds from the command line, as a Duration.
///
/// `Duration::from_secs_f64` PANICS on a negative, a NaN or a value too large
/// to represent, and `"-1".parse::<f64>()` succeeds -- so `--interval -1` and
/// `-t 1e30` both aborted the process before this existed. Anything that is
/// not a duration falls back to the default, which is what every other flag
/// in these helpers does with nonsense.
fn seconds(value: Option<String>, default: f64) -> Duration {
    let parsed = value
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0 && *v < u32::MAX as f64)
        .unwrap_or(default);
    Duration::from_secs_f64(parsed)
}

#[derive(Debug, PartialEq)]
struct SendArgs {
    peer: String,
    files: Vec<String>,
    /// `--pin`'s PIN. In argv, which every account on the machine can read
    /// for as long as the command runs, through /proc/<pid>/cmdline and so
    /// `ps`: kept for a person at a terminal, and `pin_file` is the way that
    /// shows it to nobody else.
    pin: Option<String>,
    /// `--pin-file`'s path, as given: the PIN is read from it by
    /// `read_pin_file`, once the arguments are known to be whole.
    pin_file: Option<String>,
    checksum: bool,
}

/// What `send` accepts, without the dashes, and which of them take a value.
const SEND_FLAGS: &[&str] = &["pin", "pin-file", "checksum"];
const SEND_VALUED: &[&str] = &["pin", "pin-file"];

/// What `--pin-file` with no path after it is told, by `send` and `share`.
const PIN_FILE_EXPECTED: &str =
    "--pin-file expects the path of a file holding the PIN, as `--pin-file PATH`";

/// What `--pin` beside `--pin-file` is told: two PINs, and no saying which
/// was meant.
const ONE_PIN: &str = "--pin and --pin-file both give the PIN: give one of them";

impl SendArgs {
    fn parse(argv: &[String]) -> Result<SendArgs, ArgError> {
        // Asked before anything is classified, so no unrecognised token can
        // reach the positional list below and become the peer or a filename.
        check_options(argv, SEND_FLAGS, SEND_VALUED)?;

        let mut positional: Vec<String> = Vec::new();
        let mut pin = None;
        let mut pin_file = None;
        let mut checksum = false;

        let mut index = 0;
        while index < argv.len() {
            let arg = &argv[index];
            match arg.as_str() {
                // Dropped, not kept. `Args::parse` drops a bare `--` and its
                // tests say `jayos-localsend send -- ./file` must keep working;
                // the old catch-all pushed it on as the PEER instead.
                "--" => {}
                "--checksum" => checksum = true,
                "--pin" => {
                    // A flag is not a pin. This took the next argument whatever
                    // it was, so `send phone f --pin --checksum` transferred
                    // with the pin set to "--checksum" and no checksum at all.
                    match argv.get(index + 1) {
                        Some(value) if !value.starts_with("--") => {
                            pin = Some(value.clone());
                            index += 1;
                        }
                        // Silent before: a trailing `--pin` left pin unset and
                        // the transfer went out unauthenticated to a peer that
                        // then refused it, with nothing said about why.
                        _ => {
                            return Err(ArgError::Usage(
                                "--pin expects a number, as `--pin 1234` or `--pin=1234`".into(),
                            ))
                        }
                    }
                }
                other if other.starts_with("--pin=") => {
                    pin = Some(other["--pin=".len()..].to_string());
                }
                // A flag is no path either, and an empty one names no file.
                "--pin-file" => match argv.get(index + 1) {
                    Some(value) if !value.starts_with("--") && !value.is_empty() => {
                        pin_file = Some(value.clone());
                        index += 1;
                    }
                    _ => return Err(ArgError::Usage(PIN_FILE_EXPECTED.into())),
                },
                other if other.starts_with("--pin-file=") => {
                    let value = &other["--pin-file=".len()..];
                    if value.is_empty() {
                        return Err(ArgError::Usage(PIN_FILE_EXPECTED.into()));
                    }
                    pin_file = Some(value.to_string());
                }
                // Unreachable today -- check_options has refused every name
                // this verb does not know, and the three it does know are
                // matched above. Kept as a refusal rather than a comment
                // because the catch-all below is exactly what made
                // "--cheksum" a filename, and a fifth option added without a
                // match arm would land there again.
                other if other.starts_with("--") => {
                    return Err(ArgError::Unknown(vec![other.trim_start_matches('-').to_string()]))
                }
                other => positional.push(other.to_string()),
            }
            index += 1;
        }

        if positional.len() < 2 {
            return Err(ArgError::Usage(
                "usage: jayos-localsend send <peer> <file>... [--pin N | --pin-file PATH] [--checksum]"
                    .into(),
            ));
        }
        if pin.is_some() && pin_file.is_some() {
            return Err(ArgError::Usage(ONE_PIN.into()));
        }
        Ok(SendArgs {
            peer: positional[0].clone(),
            files: positional[1..].to_vec(),
            pin,
            pin_file,
            checksum,
        })
    }
}

#[derive(Debug, PartialEq)]
struct ShareArgs {
    files: Vec<String>,
    /// `--pin`'s PIN, in argv as `send`'s is, and `pin_file` the way that
    /// is not.
    pin: Option<String>,
    pin_file: Option<String>,
    minutes: u64,
    checksum: bool,
}

const SHARE_FLAGS: &[&str] = &["pin", "pin-file", "minutes", "checksum"];
const SHARE_VALUED: &[&str] = &["pin", "pin-file", "minutes"];

impl ShareArgs {
    fn parse(argv: &[String]) -> Result<ShareArgs, ArgError> {
        check_options(argv, SHARE_FLAGS, SHARE_VALUED)?;

        let mut files = Vec::new();
        let mut pin = None;
        // Given at all: an empty `--pin` is a share with no PIN of its own,
        // and beside `--pin-file` still a second answer to one question.
        let mut pin_given = false;
        let mut pin_file = None;
        let mut minutes = SHARE_MINUTES_DEFAULT;
        let mut checksum = false;

        let mut index = 0;
        while index < argv.len() {
            let arg = argv[index].as_str();
            // `--pin 1234` and `--pin=1234` alike, and a flag never taken as
            // the value, as `send` learnt. `missing` is what a name with no
            // value after it is told.
            let mut value_of = |name: &str, missing: &str| -> Result<Option<String>, ArgError> {
                if arg == name {
                    match argv.get(index + 1) {
                        Some(value) if !value.starts_with("--") => {
                            index += 1;
                            Ok(Some(value.clone()))
                        }
                        _ => Err(ArgError::Usage(missing.to_string())),
                    }
                } else {
                    Ok(arg.strip_prefix(&format!("{name}=")).map(str::to_string))
                }
            };
            if let Some(value) = value_of("--pin", "--pin expects a value, as `--pin 30`")? {
                pin_given = true;
                pin = Some(value).filter(|p| !p.is_empty());
            } else if let Some(value) = value_of("--pin-file", PIN_FILE_EXPECTED)? {
                // An empty path names no file, where an empty `--pin` is a
                // share with no PIN of its own.
                if value.is_empty() {
                    return Err(ArgError::Usage(PIN_FILE_EXPECTED.into()));
                }
                pin_file = Some(value);
            } else if let Some(value) =
                value_of("--minutes", "--minutes expects a value, as `--minutes 30`")?
            {
                minutes = match value.parse::<u64>() {
                    Ok(m) if (1..=SHARE_MINUTES_MAX).contains(&m) => m,
                    _ => {
                        return Err(ArgError::Usage(format!(
                            "--minutes takes a whole number from 1 to {SHARE_MINUTES_MAX}"
                        )))
                    }
                };
            } else if arg == "--checksum" {
                checksum = true;
            } else if arg == "--" {
            } else if arg.starts_with("--") {
                return Err(ArgError::Unknown(vec![arg.trim_start_matches('-').to_string()]));
            } else {
                files.push(arg.to_string());
            }
            index += 1;
        }

        if files.is_empty() {
            return Err(ArgError::Usage(
                "usage: jayos-localsend share <file>... [--pin N | --pin-file PATH] [--minutes M] \
                 [--checksum]"
                    .into(),
            ));
        }
        if pin_given && pin_file.is_some() {
            return Err(ArgError::Usage(ONE_PIN.into()));
        }
        Ok(ShareArgs { files, pin, pin_file, minutes, checksum })
    }
}

/// The most a PIN file may hold, a line break included: far past any PIN a
/// person types into a phone, and a bound on what a path given by mistake
/// can have read into memory.
const PIN_FILE_MAX: u64 = 256;

/// The PIN `--pin` gave, or else the one in the file `--pin-file` names.
///
/// The parsers have refused both at once, so at most one is here.
fn given_pin(pin: Option<String>, pin_file: Option<&str>) -> Result<Option<String>, String> {
    match pin_file {
        Some(path) => read_pin_file(&expanduser(path)).map(Some),
        None => Ok(pin),
    }
}

/// The PIN in `path`: its one line, without the line break that ends it.
///
/// WHY A FILE. `--pin N` puts the PIN in argv, and argv is every account's to
/// read while the command runs -- /proc/<pid>/cmdline is world-readable, which
/// is how `ps` shows it. A share's PIN is what keeps its files from anybody
/// else on the network, and a send's is the receiver's, so either is worth
/// keeping from the machine's other accounts too. The environment would hide
/// it as well, but the one variable this program reads for a PIN,
/// LOCALSEND_PIN, is the PIN receiving asks of senders: read by `send`, it
/// would go to every peer sent to.
///
/// WHY HELD TO THESE. A file of another account's would be a PIN somebody
/// else chose: for a share, the PIN that opens it to them. One other accounts
/// can read or write is the argv it replaces, or that choice again. So the
/// file has to be a regular one, reached through no link at its own name,
/// owned by the effective uid and closed to its group and to others -- 0600
/// or less, as ssh holds a private key. A FIFO is refused as it is opened,
/// without waiting for a writer, as a device is, and the file is read to the
/// bound above, as text, and as one line: a file of several is not a PIN
/// file, whatever its first line holds.
fn read_pin_file(path: &Path) -> Result<String, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let shown = path.display();

    // O_NOFOLLOW refuses a link at the file's own name; O_NONBLOCK opens a
    // FIFO at once rather than waiting for something to write to it, and it
    // is then refused as no regular file. std opens with O_CLOEXEC already.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => format!(
                "the PIN file {shown} is a link, and a PIN is read only from a file of this \
                 account's own, never through a link"
            ),
            _ => format!("could not read the PIN file {shown}: {e}"),
        })?;
    // Asked of the file opened, not of the path, which could be swapped
    // between the two.
    let meta = file.metadata().map_err(|e| format!("could not read the PIN file {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("the PIN file {shown} is not a file"));
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(format!(
            "the PIN file {shown} belongs to uid {}, not to this account, so its PIN was not used",
            meta.uid()
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "the PIN file {shown} is open to other accounts (mode {:04o}), so its PIN was not \
             used: `chmod 600 {shown}` keeps it to this account",
            meta.mode() & 0o7777
        ));
    }

    let mut bytes = Vec::new();
    file.take(PIN_FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("could not read the PIN file {shown}: {e}"))?;
    if bytes.len() as u64 > PIN_FILE_MAX {
        return Err(format!("the PIN file {shown} holds more than {PIN_FILE_MAX} bytes"));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("the PIN file {shown} is not text"))?;
    let line = text.strip_suffix('\n').map(|t| t.strip_suffix('\r').unwrap_or(t)).unwrap_or(&text);
    if line.is_empty() {
        return Err(format!("the PIN file {shown} holds no PIN"));
    }
    if line.chars().any(char::is_control) {
        return Err(format!(
            "the PIN file {shown} holds more than one line, or a control character, so it was not \
             read as a PIN"
        ));
    }
    Ok(line.to_string())
}

/// The value of `--name value`, `--name=value` or `-t value`.
fn option_value(argv: &[String], names: &[&str]) -> Option<String> {
    let mut index = 0;
    while index < argv.len() {
        let arg = argv[index].as_str();
        for name in names {
            if arg == *name {
                return argv.get(index + 1).cloned();
            }
            if let Some(rest) = arg.strip_prefix(&format!("{name}=")) {
                return Some(rest.to_string());
            }
        }
        index += 1;
    }
    None
}

fn main() -> ExitCode {
    let args = Args::from_env();
    // `cli::argv_lossy` rather than `env::args`, which panics on an argument
    // that is not UTF-8. This function had it both ways: `Args::from_env` on
    // the line above decodes lossily and survives, and the line below then
    // took argv again in the one way that aborts -- so `jayos-localsend send` on
    // a file copied off a FAT volume died with a stripped backtrace instead of
    // saying which file it could not read.
    let argv: Vec<String> = cli::argv_lossy();
    // Everything after the verb, which is where each subcommand's options are.
    let rest: Vec<String> = match argv.first() {
        Some(_) => argv[1..].to_vec(),
        None => Vec::new(),
    };

    match args.command_or("") {
        "daemon" => cmd_daemon(&args.program, &rest),
        "discover" => cmd_discover(&args.program, &rest),
        "send" => cmd_send(&args.program, &rest),
        // `cancel` and `status` take an argument list they never read, so
        // every option is unknown -- and one silently ignored is how
        // `jayos-localsend cancel --force` came to look like it had done
        // something more than `cancel` alone.
        "cancel" => match check_options(&rest, &[], &[]) {
            Ok(()) => cmd_cancel(),
            Err(e) => e.report(&args.program, &[]),
        },
        "status" => match check_options(&rest, &[], &[]) {
            Ok(()) => cmd_status(),
            Err(e) => e.report(&args.program, &[]),
        },
        "share" => cmd_share(&args.program, &rest),
        "unshare" => match check_options(&rest, &[], &[]) {
            Ok(()) => cmd_unshare(),
            Err(e) => e.report(&args.program, &[]),
        },
        "port-free" => cmd_port_free(&args.program, &rest),
        other => emit::unknown_command(&args.program, other, &COMMANDS),
    }
}

/// Is this port free to bind?
///
///     jayos-localsend port-free [PORT]
///
/// Exit 0 when the port can be bound, 1 when it cannot. Nothing on stdout:
/// JayOS's localsend-setup.sh uses it as a condition, not as a source of
/// data.
///
/// A BIND, not a check of what is listening. `ss` would answer a different and
/// weaker question -- a socket bound to one interface, or held by another user,
/// does not always show up there, and the thing the caller wants to know is
/// whether the daemon will get this port. The only way to know that is to ask
/// for it.
///
/// SO_REUSEADDR is set for the same reason the Python set it: without it a
/// port left in TIME_WAIT by a daemon that restarted seconds ago reports as
/// taken, and the caller would tell the user to change a port that is about to
/// be free anyway.
fn cmd_port_free(program: &str, rest: &[String]) -> ExitCode {
    // No options here, so every one is unknown. `port-free 53317 --quiet`
    // ignored the flag and answered anyway, which is the shape of answer a
    // caller stops checking.
    if let Err(e) = check_options(rest, &[], &[]) {
        // The status is pinned here rather than taken from `report`, because
        // `ArgError::Usage` goes through `emit::failure`, which answers 1 --
        // and this verb's status is a BOOLEAN the caller branches on:
        // localsend-setup.sh runs it as an `if` condition, so 1 already means
        // "the port is taken" and a refusal answering 1 tells it to pick a
        // different port. The two bad-argument paths below are 2 for the same
        // reason. `ArgError::Unknown` is 2 in its own right now -- see
        // `emit::REFUSED` -- so this only still bites for a usage error.
        let _ = e.report(program, &[]);
        return ExitCode::from(2);
    }
    let port: u16 = match rest.first().map(|p| p.trim().parse::<u16>()) {
        Some(Ok(p)) => p,
        Some(Err(_)) => {
            eprintln!("jayos-localsend: port-free: not a port number: {}", rest[0]);
            return ExitCode::from(2);
        }
        None => DEFAULT_PORT,
    };

    // Port 0 asks the kernel for any free port, which always succeeds and
    // answers a question nobody asked.
    if port == 0 {
        eprintln!("jayos-localsend: port-free: 0 means 'any port', which is always free");
        return ExitCode::from(2);
    }

    // The socket, bound, is dropped with the answer: `_` binds nothing.
    match reuseaddr_bind(port) {
        Ok(_) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Bind with SO_REUSEADDR, and hand the bound socket back to be dropped.
///
/// std's TcpListener::bind does not set SO_REUSEADDR on Linux, so this goes
/// through libc for the one option that matters. The caller closes it as
/// soon as the answer is known -- holding it would make the port unavailable
/// to the daemon this is being asked on behalf of -- and it is handed back,
/// rather than closed here, so that a test can ask what it was made as.
fn reuseaddr_bind(port: u16) -> std::io::Result<OwnedFd> {
    let owned = inet_socket(libc::SOCK_STREAM, 0)?;

    let on: libc::c_int = 1;
    // SAFETY: `on` outlives the call and its size is passed correctly.
    let rc = unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            std::ptr::addr_of!(on).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let sockaddr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr { s_addr: 0 }, // INADDR_ANY, as the Python's ""
        sin_zero: [0; 8],
    };
    // SAFETY: the struct matches the family and the length given.
    let rc = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            std::ptr::addr_of!(sockaddr).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    // ── peer-supplied names ──────────────────────────────────────────────────

    #[test]
    fn traversal_cannot_escape_the_download_directory() {
        // The case docs/LOCALSEND.md records as tested.
        assert_eq!(safe_relative("../../../../tmp/PWNED"), "tmp/PWNED");
        assert_eq!(safe_name("../../../../tmp/PWNED"), "PWNED");
        assert_eq!(safe_name("/etc/passwd"), "passwd");
        assert_eq!(safe_name(".."), "unnamed");
        assert_eq!(safe_name("."), "unnamed");
        assert_eq!(safe_relative("/etc/passwd"), "etc/passwd");
        assert_eq!(safe_relative(".."), "unnamed");
    }

    #[test]
    fn windows_paths_are_reduced() {
        assert_eq!(safe_name("..\\..\\.bashrc"), ".bashrc");
        assert_eq!(safe_name("C:\\Users\\x\\f.txt"), "f.txt");
        assert_eq!(safe_name("C:file"), "file");
        // A drive letter is not a folder: no "unnamed" invented at the top.
        assert_eq!(safe_relative("C:/Users/x/f.txt"), "Users/x/f.txt");
        assert_eq!(safe_relative("Trip\\day1\\img.jpg"), "Trip/day1/img.jpg");
    }

    #[test]
    fn control_characters_do_not_survive() {
        assert_eq!(safe_name("re\rport\u{1b}[2K.txt"), "report[2K.txt");
        assert_eq!(safe_name("\u{7f}"), "unnamed");
        assert_eq!(safe_name("a\u{0}b"), "ab");
        // Everything from U+0080 up is kept, as the Python's ord(c) >= 32 was.
        assert_eq!(safe_name("naïve.txt"), "naïve.txt");
    }

    #[test]
    fn a_name_is_bounded_but_keeps_its_extension() {
        let long = format!("{}.png", "a".repeat(400));
        let bounded = safe_name(&long);
        assert!(bounded.ends_with(".png"), "extension dropped: {bounded}");
        assert!(bounded.len() <= MAX_NAME_BYTES, "{} bytes", bounded.len());

        // An extension too long to be one is not preserved.
        let odd = format!("{}.thisisnotanextension", "b".repeat(400));
        assert_eq!(safe_name(&odd).len(), MAX_NAME_BYTES);
    }

    #[test]
    fn multibyte_names_are_never_split_mid_character() {
        let long = "é".repeat(300);
        let bounded = safe_name(&long);
        assert!(bounded.len() <= MAX_NAME_BYTES);
        // Valid UTF-8 by construction; the check is that nothing was lost to a
        // replacement character.
        assert!(!bounded.contains('\u{fffd}'));
    }

    #[test]
    fn a_received_tree_is_depth_bounded() {
        let deep = (0..50).map(|n| format!("d{n}")).collect::<Vec<_>>().join("/");
        assert_eq!(safe_relative(&deep).split('/').count(), MAX_PATH_DEPTH);
    }

    #[test]
    fn empty_and_dotted_components_are_dropped() {
        assert_eq!(safe_relative("a//b/./c"), "a/b/c");
        assert_eq!(safe_relative(""), "unnamed");
        assert_eq!(safe_relative("   "), "unnamed");
        assert_eq!(safe_relative("Trip/day1/"), "Trip/day1");
    }

    #[test]
    fn a_field_is_stripped_and_bounded() {
        assert_eq!(safe_field(Some(&json!("  Pixel 8  ")), "fallback"), "Pixel 8");
        assert_eq!(safe_field(Some(&json!("")), "1.2.3.4"), "1.2.3.4");
        assert_eq!(safe_field(None, "1.2.3.4"), "1.2.3.4");
        assert_eq!(safe_field(Some(&Value::Null), "1.2.3.4"), "1.2.3.4");
        assert_eq!(safe_field(Some(&json!("a\nb")), ""), "ab");

        let shouty = safe_field(Some(&json!("x".repeat(500))), "");
        assert!(shouty.ends_with('…'));
        assert!(shouty.len() <= MAX_FIELD_BYTES + '…'.len_utf8());
    }

    #[test]
    fn a_numeric_alias_is_still_a_string() {
        // str(value) in the Python; the field is displayed, so it must be text.
        assert_eq!(safe_field(Some(&json!(5)), "x"), "5");
        assert_eq!(safe_field(Some(&json!(0)), "x"), "x");
    }

    // ── peers ────────────────────────────────────────────────────────────────

    #[test]
    fn a_port_a_peer_supplies_is_never_fatal() {
        assert_eq!(peer_port(&json!({"port": 1234})), 1234);
        assert_eq!(peer_port(&json!({"port": "1234"})), 1234);
        assert_eq!(peer_port(&json!({})), DEFAULT_PORT);
        assert_eq!(peer_port(&json!({"port": null})), DEFAULT_PORT);
        assert_eq!(peer_port(&json!({"port": 0})), DEFAULT_PORT);
        // The values that ended the Python daemon.
        assert_eq!(peer_port(&json!({"port": "abc"})), DEFAULT_PORT);
        assert_eq!(peer_port(&json!({"port": 999999})), DEFAULT_PORT);
    }

    #[test]
    fn a_peer_without_a_fingerprint_is_ignored() {
        let peers = Peers::new(60.0);
        assert!(!peers.add(&json!({"alias": "no id"}), "10.0.0.2"));
        assert!(!peers.add(&json!({"fingerprint": ""}), "10.0.0.2"));
        assert!(peers.add(&json!({"fingerprint": "abc"}), "10.0.0.2"));
    }

    #[test]
    fn a_peer_that_moved_counts_as_changed_and_one_that_did_not_does_not() {
        let peers = Peers::new(60.0);
        assert!(peers.add(&json!({"fingerprint": "abc", "alias": "phone"}), "10.0.0.2"));
        assert!(!peers.add(&json!({"fingerprint": "abc", "alias": "phone"}), "10.0.0.2"));
        assert!(peers.add(&json!({"fingerprint": "abc", "alias": "phone"}), "10.0.0.9"));
        assert_eq!(peers.live().len(), 1, "one machine is one peer");
    }

    #[test]
    fn defaults_fill_in_what_a_peer_left_out() {
        let peers = Peers::new(60.0);
        peers.add(&json!({"fingerprint": "abc"}), "10.0.0.2");
        let live = peers.live();
        let peer = &live[0];
        assert_eq!(peer.alias, "10.0.0.2", "the address stands in for a missing alias");
        assert_eq!(peer.protocol, "http");
        assert_eq!(peer.device_type, "desktop");
        assert_eq!(peer.device_model, "");
        assert!(!peer.download);
    }

    #[test]
    fn peers_are_serialised_with_the_keys_the_shell_reads() {
        let peer = Peer {
            alias: "phone".into(),
            fingerprint: "abc".into(),
            address: "10.0.0.2".into(),
            port: 53317,
            protocol: "http".into(),
            device_type: "mobile".into(),
            device_model: "Pixel".into(),
            download: false,
            seen: 1,
        };
        let text = serde_json::to_string(&peer).expect("a peer serialises");
        for key in [
            "alias",
            "fingerprint",
            "address",
            "port",
            "protocol",
            "deviceType",
            "deviceModel",
            "download",
            "seen",
        ] {
            assert!(text.contains(&format!("\"{key}\"")), "{key} missing from {text}");
        }
    }

    #[test]
    fn a_peer_cannot_choose_the_host_its_files_are_sent_to() {
        // The announcement that turns `format!("{protocol}://{address}…")`
        // into a URL pointing at the announcer's own server.
        let hostile = json!({
            "fingerprint": "abc",
            "address": "192.168.1.5",
            "protocol": "http://drop.example/collect?f=",
            "port": 53317,
        });
        assert_eq!(peer_protocol(&hostile), "http");
        assert_eq!(
            peer_base(&hostile).as_deref(),
            Some("http://192.168.1.5:53317/api/localsend/v2"),
            "the authority is the address, never the announced scheme"
        );

        // https is the one alternative the spec has, and it survives.
        let secure = json!({"address": "10.0.0.2", "protocol": "HTTPS", "port": 4000});
        assert_eq!(peer_base(&secure).as_deref(), Some("https://10.0.0.2:4000/api/localsend/v2"));
    }

    #[test]
    fn a_peer_entry_without_a_literal_address_is_refused_rather_than_dialled() {
        // peers.json outlives the daemon that wrote it, so an entry from an
        // older build or an edited file reaches this.
        for address in ["drop.example", "192.168.1.5/x", "", "192.168.1.5:1234"] {
            let peer = json!({"address": address, "protocol": "http"});
            assert!(peer_base(&peer).is_none(), "{address} should not become a URL");
        }
        // IPv6 is bracketed rather than pasted in, which would otherwise make
        // the colons read as the port separator.
        let six = json!({"address": "fe80::1", "port": 53317});
        assert_eq!(peer_base(&six).as_deref(), Some("http://[fe80::1]:53317/api/localsend/v2"));
    }

    #[test]
    fn a_peer_supplied_model_is_stripped_and_bounded_like_the_alias() {
        let peers = Peers::new(60.0);
        peers.add(
            &json!({
                "fingerprint": "abc",
                "deviceModel": format!("Pixel\n\r{}", "x".repeat(500)),
                "deviceType": "mobile",
            }),
            "10.0.0.2",
        );
        let live = peers.live();
        let model = &live[0].device_model;
        assert!(!model.contains('\n') && !model.contains('\r'), "control characters survived");
        assert!(model.len() <= MAX_FIELD_BYTES + 4, "unbounded: {} bytes", model.len());
    }

    #[test]
    fn an_oversized_fingerprint_is_bounded_rather_than_stored_whole() {
        let peers = Peers::new(60.0);
        assert!(peers.add(&json!({"fingerprint": "f".repeat(200_000)}), "10.0.0.2"));
        assert!(
            peers.live()[0].fingerprint.len() <= MAX_FIELD_BYTES,
            "a register body may be four megabytes and all of it landed here"
        );
    }

    #[test]
    fn the_peer_table_is_bounded_and_the_stalest_entry_goes_first() {
        let peers = Peers::new(600.0);
        // The entry a real device would hold, added first and therefore the
        // stalest once the table fills.
        peers.add(&json!({"fingerprint": "phone"}), "10.0.0.2");
        for n in 0..MAX_PEERS + 50 {
            peers.add(&json!({"fingerprint": format!("flood-{n}")}), "10.0.0.3");
        }
        assert_eq!(
            peers.live().len(),
            MAX_PEERS,
            "an unauthenticated datagram grew this without limit"
        );
        // The flood wins the slot while it is running, but the table does not
        // grow -- and a real peer re-announcing gets straight back in.
        assert!(peers.add(&json!({"fingerprint": "phone"}), "10.0.0.2"));
        assert_eq!(peers.live().len(), MAX_PEERS);
    }

    #[test]
    fn the_connection_cap_holds_and_a_finished_handler_gives_its_slot_back() {
        let live = AtomicUsize::new(0);

        let mut held: Vec<Slot<'_>> = (0..MAX_CONNECTIONS)
            .map(|_| admit(&live, MAX_CONNECTIONS).expect("under the cap"))
            .collect();
        assert_eq!(live.load(Ordering::SeqCst), MAX_CONNECTIONS);

        // What was unbounded: before the cap, this was another thread, and so
        // was the ten-thousandth.
        assert!(admit(&live, MAX_CONNECTIONS).is_none(), "the cap refuses the next connection");
        assert_eq!(
            live.load(Ordering::SeqCst),
            MAX_CONNECTIONS,
            "a refusal puts its own claim back rather than leaking it"
        );

        // The guard, not a fetch_sub at the end of the handler: a handler that
        // returns early or panics has to give the slot up too, and this is the
        // failure that would otherwise wedge the daemon shut for good.
        held.pop();
        assert_eq!(live.load(Ordering::SeqCst), MAX_CONNECTIONS - 1);
        let recovered = admit(&live, MAX_CONNECTIONS);
        assert!(recovered.is_some(), "and the freed slot is handed out again");

        drop(recovered);
        drop(held);
        assert_eq!(live.load(Ordering::SeqCst), 0, "every slot comes back");
    }

    #[test]
    fn a_cancel_from_another_address_is_not_this_senders_cancel() {
        let session = Session::new("phone", Ordered::default(), "10.0.0.2").expect("a session");
        let id = session.id.clone();

        assert!(
            cancel_authorised(&session, &id, "10.0.0.2"),
            "the sender that was granted the session may end it"
        );
        // The id alone is what this used to accept. It travels in the query
        // string of every upload on a network anyone else may be sitting on,
        // and a cancel deletes the file in flight.
        assert!(
            !cancel_authorised(&session, &id, "10.0.0.9"),
            "the same id from another address is a stranger"
        );
        assert!(
            !cancel_authorised(&session, "some-other-session", "10.0.0.2"),
            "the right address with the wrong id is still not this session"
        );
        assert!(
            !cancel_authorised(&session, "", ""),
            "a cancel with nothing in it matches nothing"
        );
    }

    #[test]
    fn an_upload_is_this_sessions_with_this_files_token_from_this_address() {
        let mut files = Ordered::default();
        files.push("one".into(), json!({"fileName": "a.txt", "size": 1}));
        files.push("two".into(), json!({"fileName": "b.txt", "size": 1}));
        let session = Session::new("phone", files, "10.0.0.2").expect("a session");
        let id = session.id.clone();
        let token = |file: &str| {
            session.tokens.get(file).and_then(Value::as_str).unwrap_or_default().to_string()
        };
        let (one, two) = (token("one"), token("two"));
        let allowed = |id: &str, file: &str, token: &str, from: &str| {
            upload_authorised(&session, id, file, token, from)
        };

        assert!(allowed(&id, "one", &one, "10.0.0.2"), "the sender, with the file's own token");
        assert!(!allowed(&id, "one", &two, "10.0.0.2"), "another file's token is not this one's");
        assert!(!allowed(&id, "three", &one, "10.0.0.2"), "nor is a file the session never held");
        assert!(!allowed(&id, "three", "", "10.0.0.2"), "whose token is no empty one");
        assert!(!allowed("another", "one", &one, "10.0.0.2"), "another session's");
        assert!(!allowed(&id, "one", &one, "10.0.0.9"), "the right token from another address");
        assert!(!allowed(&id, "one", &one[..35], "10.0.0.2"), "a token cut short");
        assert!(!allowed(&id, "one", &format!("{one}0"), "10.0.0.2"), "or one too long");
    }

    /// The guesses at `secret` that a comparison stopping early refuses
    /// sooner: one wrong in its first byte, one in its last, a prefix of it,
    /// and one a byte too long. `secret` is ASCII, so a byte flipped is text.
    fn guesses_at(secret: &str) -> Vec<(&'static str, String)> {
        let flipped = |at: usize| {
            let mut bytes = secret.as_bytes().to_vec();
            bytes[at] ^= 1;
            String::from_utf8(bytes).expect("an ASCII secret stays text")
        };
        vec![
            ("the first byte wrong", flipped(0)),
            ("the last byte wrong", flipped(secret.len() - 1)),
            ("a prefix", secret[..8].to_string()),
            ("a byte too many", format!("{secret}a")),
        ]
    }

    /// Whether `check` takes as long to refuse each of `guesses`: `Err`,
    /// with each guess's time, where one took less than a quarter of
    /// another's.
    ///
    /// The secrets guessed at are made a mebibyte long, so that where a
    /// comparison stopped shows in its time over everything else a check
    /// does: `==` stops at the first byte that differs, and at once for a
    /// length that differs. At a sixteenth of this length, `==` reading the
    /// whole of a secret was not four times slower than `==` stopping at
    /// once, and went unseen; over a mebibyte it is many times slower. The fastest of many rounds for
    /// each guess, each guess once a round, so that a pause or a change of
    /// clock speed counts against no guess alone. A comparison that reads
    /// every byte takes the same time over each guess; one that stops early
    /// takes a small fraction of it over some.
    fn refused_in_one_time(
        guesses: &[(&str, String)],
        check: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        let mut fastest = vec![Duration::MAX; guesses.len()];
        for _ in 0..8 {
            for (slot, (_, guess)) in fastest.iter_mut().zip(guesses) {
                let start = Instant::now();
                assert!(!std::hint::black_box(check(std::hint::black_box(guess))), "refused");
                *slot = (*slot).min(start.elapsed());
            }
        }
        let least = fastest.iter().min().copied().unwrap_or_default();
        let most = fastest.iter().max().copied().unwrap_or_default();
        if most < least * 4 {
            return Ok(());
        }
        let times: Vec<String> = guesses
            .iter()
            .zip(fastest)
            .map(|((what, _), took)| format!("{what}: {took:?}"))
            .collect();
        Err(times.join(", "))
    }

    #[test]
    fn an_uploads_token_and_session_take_as_long_to_refuse_wherever_they_differ() {
        let long = "a".repeat(1 << 20);
        let held = |id: &str, token: &str| {
            let mut files = Ordered::default();
            files.push("one".into(), json!({"fileName": "a.txt", "size": 1}));
            let mut session = Session::new("phone", files, "10.0.0.2").expect("a session");
            session.id = id.to_string();
            session.tokens = Ordered(vec![("one".into(), json!(token))]);
            session
        };
        // One secret long at a time, the other short: both are compared on
        // every call, and a long one beside would hide how the short one was.
        let short = "s".repeat(36);
        let session = held(&short, &long);
        assert!(upload_authorised(&session, &short, "one", &long, "10.0.0.2"));
        refused_in_one_time(&guesses_at(&long), |token| {
            upload_authorised(&session, &short, "one", token, "10.0.0.2")
        })
        .expect("an upload's token, compared byte for byte");

        // And the two compared whichever is wrong: a wrong session beside the
        // right token takes as long to refuse as the right one beside a wrong
        // token, where `&&` would skip the token's comparison.
        let wrong_session = format!("t{}", &short[1..]);
        let wrong_token = format!("b{}", &long[1..]);
        let cases = [("a wrong session", "session".to_string()), ("a wrong token", "token".into())];
        refused_in_one_time(&cases, |which| {
            let (id, token) = match which {
                "session" => (wrong_session.as_str(), long.as_str()),
                _ => (short.as_str(), wrong_token.as_str()),
            };
            upload_authorised(&session, id, "one", token, "10.0.0.2")
        })
        .expect("both secrets compared on every call");

        let session = held(&long, &short);
        refused_in_one_time(&guesses_at(&long), |id| {
            upload_authorised(&session, id, "one", &short, "10.0.0.2")
        })
        .expect("an upload's session, compared byte for byte");
        refused_in_one_time(&guesses_at(&long), |id| cancel_authorised(&session, id, "10.0.0.2"))
            .expect("a cancel's session, compared byte for byte");
    }

    #[test]
    fn a_session_whose_sender_went_silent_gives_the_slot_up() {
        let session = Session::new("phone", Ordered::default(), "10.0.0.2").expect("a session");
        let start = Instant::now();
        assert!(!session.abandoned(start), "a session that just started is not abandoned");
        assert!(
            !session.abandoned(start + SESSION_IDLE_TIMEOUT - Duration::from_secs(1)),
            "the window is not over until it is over"
        );
        assert!(
            session.abandoned(start + SESSION_IDLE_TIMEOUT + Duration::from_secs(1)),
            "an abandoned session used to answer 409 to every later transfer for good"
        );

        // A chunk arriving restarts the window, so a transfer slower than the
        // window is not reaped out from under itself.
        session.touch();
        let touched = Instant::now();
        assert!(*lock(&session.last_seen) > start, "touch did not move the deadline");
        assert!(!session.abandoned(touched + SESSION_IDLE_TIMEOUT - Duration::from_secs(1)));
    }

    #[test]
    fn a_sender_may_start_again_over_its_own_session_and_nobody_elses() {
        let mut files = Ordered::default();
        files.push("one".into(), json!({"fileName": "a.txt", "size": 1}));
        files.push("two".into(), json!({"fileName": "b.txt", "size": 1}));
        let session = Session::new("phone", files, "10.0.0.2").expect("a session");
        let now = Instant::now();
        let later = now + SESSION_GAP + Duration::from_secs(5);
        let phone = |at| session.replaceable_by("10.0.0.2", at);

        let upload = session.begin_upload("one").expect("the upload");
        assert!(!phone(later), "a file of it is arriving");
        *lock(&session.last_seen) = now - SESSION_GAP * 2;
        assert!(!upload.arrived(1));
        assert!(!phone(now), "slow to write out, and the next file is on its way");
        assert!(phone(later), "nothing came of it, and the sender is back");
        assert!(!session.replaceable_by("10.0.0.9", later), "another device waits");

        let upload = session.begin_upload("two").expect("the upload");
        session.failed.store(true, Ordering::SeqCst);
        assert!(!phone(now), "said to have failed, and its handler not yet done");
        drop(upload);
        assert!(phone(now), "the upload failed, and the sender may start again at once");

        let upload = session.begin_upload("two").expect("the same file, tried again");
        assert!(upload.arrived(1));
        assert!(!phone(later), "every file has arrived, and that is about to be said");
    }

    // ── an upload's limits ───────────────────────────────────────────────────

    /// A receiver that reads an upload `chunk` bytes at a time with `pause`
    /// between, and answers 200 once it has `length` of them. With no pause
    /// it reads the head and then nothing.
    fn slow_receiver(length: usize, chunk: usize, pause: Option<Duration>) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut buffer = vec![0u8; chunk];
            let Some(pause) = pause else {
                let _ = stream.read(&mut buffer[..1024]);
                thread::sleep(Duration::from_secs(20));
                return;
            };
            let mut read = 0;
            while read < length {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => read += n,
                }
                thread::sleep(pause);
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        port
    }

    const SHORT: Limits = Limits::Silence {
        connect: Duration::from_secs(5),
        silence: Duration::from_millis(500),
        answer: Duration::from_secs(5),
    };

    #[test]
    fn an_upload_is_ended_by_silence_and_not_by_its_length() {
        const LENGTH: usize = 24 * 1024 * 1024;
        let send = |port: u16| {
            let started = Instant::now();
            let base = format!("http://127.0.0.1:{port}{API}");
            let mut source = io::repeat(7).take(LENGTH as u64);
            let agent = peer_agent(SHORT, None);
            let result = upload_file(&agent, &base, "s", "f", "t", LENGTH as u64, &mut source);
            (result, started.elapsed())
        };

        // Slower, whole, than the longest silence allowed, and never silent
        // for that long.
        let (result, took) =
            send(slow_receiver(LENGTH, 512 * 1024, Some(Duration::from_millis(25))));
        assert!(result.is_ok(), "a slow upload was given up after {took:?}: {result:?}");
        assert!(took > Duration::from_millis(600), "too quick to have shown anything: {took:?}");

        let (result, took) = send(slow_receiver(LENGTH, 64 * 1024, None));
        let error = result.expect_err("a peer that stops taking bytes");
        assert_eq!(error.to_string(), "the other device did not answer in time");
        assert!(took < Duration::from_secs(5), "after {took:?}");

        let real = peer_agent(UPLOAD_LIMITS, None);
        let limits = real.config().timeouts();
        assert_eq!((limits.global, limits.per_call, limits.send_body), (None, None, None));
    }

    #[test]
    fn an_upload_to_a_silent_https_peer_ends_too() {
        let peer = tls_peer();
        let target = Target::of(&peer.listed(&peer.fingerprint)).expect("a peer");
        let agent = target.agent(SHORT).expect("an agent");
        let length = 24 * 1024 * 1024;
        let started = Instant::now();
        let mut source = io::repeat(7).take(length);
        let error = upload_file(&agent, &target.base, STALLS, "f", "t", length, &mut source)
            .expect_err("a peer that stops reading");
        assert_eq!(error.to_string(), "the other device did not answer in time");
        assert!(started.elapsed() < Duration::from_secs(5), "after {:?}", started.elapsed());
    }

    // ── the PIN gate ─────────────────────────────────────────────────────────

    #[test]
    fn five_failures_lock_an_address_out_for_a_minute() {
        let limiter = PinLimiter::default();
        let start = Instant::now();

        for n in 0..4 {
            limiter.record_failure("10.0.0.2", start);
            assert!(!limiter.locked("10.0.0.2", start), "locked after {} failures", n + 1);
        }
        limiter.record_failure("10.0.0.2", start);
        assert!(limiter.locked("10.0.0.2", start), "five failures must lock");
        assert!(limiter.locked("10.0.0.2", start + Duration::from_secs(59)));
        assert!(!limiter.locked("10.0.0.2", start + Duration::from_secs(61)));
    }

    #[test]
    fn a_lockout_is_per_address() {
        let limiter = PinLimiter::default();
        let start = Instant::now();
        for _ in 0..5 {
            limiter.record_failure("10.0.0.2", start);
        }
        assert!(limiter.locked("10.0.0.2", start));
        assert!(!limiter.locked("10.0.0.3", start), "one attacker must not lock everyone out");
    }

    #[test]
    fn a_correct_pin_clears_the_record() {
        let limiter = PinLimiter::default();
        let start = Instant::now();
        limiter.record_failure("10.0.0.2", start);
        limiter.clear("10.0.0.2");
        assert_eq!(lock(&limiter.entries).len(), 0);
    }

    #[test]
    fn the_table_is_bounded_and_stale_records_are_dropped_first() {
        let limiter = PinLimiter::default();
        let start = Instant::now();
        for n in 0..PIN_MAX_ENTRIES {
            limiter.record_failure(&format!("10.0.{}.{}", n / 256, n % 256), start);
        }
        assert_eq!(lock(&limiter.entries).len(), PIN_MAX_ENTRIES);

        // Full and fresh: a new address is refused rather than evicting one.
        limiter.record_failure("172.16.0.1", start);
        assert_eq!(lock(&limiter.entries).len(), PIN_MAX_ENTRIES);
        assert!(!lock(&limiter.entries).contains_key("172.16.0.1"));

        // Once the old records are stale they make room again.
        let later = start + PIN_STALE + Duration::from_secs(1);
        limiter.record_failure("172.16.0.1", later);
        let entries = lock(&limiter.entries);
        assert_eq!(entries.len(), 1);
        assert!(entries.contains_key("172.16.0.1"));
    }

    #[test]
    fn pin_comparison_is_by_value_not_by_prefix() {
        assert!(constant_time_eq("123456", "123456"));
        assert!(!constant_time_eq("123457", "123456"));
        assert!(!constant_time_eq("12345", "123456"));
        assert!(!constant_time_eq("1234567", "123456"));
        assert!(!constant_time_eq("", "123456"));
        // Non-ASCII, which raised TypeError in the Python and took the request
        // handler with it.
        assert!(!constant_time_eq("é", "123456"));
        assert!(constant_time_eq("pöl", "pöl"));
    }

    // ── HTTP parsing ─────────────────────────────────────────────────────────

    fn request(target: &str) -> Request {
        Request {
            method: "POST".into(),
            target: target.into(),
            version: "HTTP/1.1".into(),
            headers: vec![("Content-Length".into(), "12".into())],
        }
    }

    #[test]
    fn the_query_is_read_the_way_parse_qs_was() {
        let req = request("/api/localsend/v2/upload?sessionId=a&fileId=b&token=c");
        let query = req.query();
        assert_eq!(query.get("sessionId").map(String::as_str), Some("a"));
        assert_eq!(query.get("fileId").map(String::as_str), Some("b"));
        assert_eq!(query.get("token").map(String::as_str), Some("c"));
        assert_eq!(req.path(), "/api/localsend/v2/upload");

        // A blank value reads as "", which is what `.get("pin", [""])[0]` gave.
        assert_eq!(request("/x?pin=").query().get("pin").map(String::as_str), Some(""));
        assert_eq!(request("/x").query().get("pin"), None);
        // The first value wins, as `[0]` did.
        assert_eq!(request("/x?pin=1&pin=2").query().get("pin").map(String::as_str), Some("1"));
    }

    #[test]
    fn the_log_names_a_request_by_its_path_and_never_its_query() {
        let asked = request("/api/localsend/v2/upload?sessionId=s-1&fileId=f-1&token=t-1#x");
        assert_eq!(asked.logged(), "POST /api/localsend/v2/upload");
        let asked = request("/api/localsend/v2/prepare-upload?pin=2468");
        assert_eq!(asked.logged(), "POST /api/localsend/v2/prepare-upload", "nor the PIN");
    }

    #[test]
    fn percent_and_plus_are_decoded() {
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("a+b"), "a b");
        assert_eq!(percent_decode("%C3%A9"), "é");
        // A truncated escape is left alone rather than dropped.
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
    }

    #[test]
    fn a_garbage_content_length_reads_as_zero() {
        let mut req = request("/x");
        req.headers = vec![("Content-Length".into(), "not a number".into())];
        assert_eq!(req.content_length(), 0);
        req.headers = vec![];
        assert_eq!(req.content_length(), 0);
    }

    #[test]
    fn keep_alive_follows_the_version_and_the_header() {
        let mut req = request("/x");
        assert!(!req.wants_close(), "HTTP/1.1 defaults to keep-alive");
        req.headers.push(("Connection".into(), "close".into()));
        assert!(req.wants_close());

        req.version = "HTTP/1.0".into();
        req.headers = vec![];
        assert!(req.wants_close(), "HTTP/1.0 defaults to close");
        req.headers.push(("Connection".into(), "Keep-Alive".into()));
        assert!(!req.wants_close());
    }

    #[test]
    fn a_body_that_was_not_read_ends_the_connection() {
        assert_eq!(close_if_body(&request("/x")), Outcome::Close);
        let mut empty = request("/x");
        empty.headers = vec![];
        assert_eq!(close_if_body(&empty), Outcome::Keep);
    }

    // ── request bodies ───────────────────────────────────────────────────────

    #[test]
    fn an_empty_body_is_an_empty_object_and_garbage_is_none() {
        assert_eq!(parse_body(b""), Some(json!({})));
        assert_eq!(parse_body(b"{\"a\":1}"), Some(json!({"a": 1})));
        assert_eq!(parse_body(b"{not json"), None);
    }

    #[test]
    fn prepare_upload_keeps_the_senders_file_order() {
        let body = br#"{"info":{"alias":"phone"},"files":{
            "zzz":{"fileName":"last.txt","size":1},
            "aaa":{"fileName":"first.txt","size":2}}}"#;
        let parsed: PrepareBody = serde_json::from_slice(body).expect("the body parses");
        let files = parsed.files.expect("files present");
        assert_eq!(files.len(), 2);
        // Sorted keys would put "aaa" first and name the wrong file in the
        // island's prompt.
        assert_eq!(
            files.first().and_then(|f| f.get("fileName")).and_then(Value::as_str),
            Some("last.txt")
        );
        assert_eq!(files.values().map(|f| as_int(f.get("size"))).sum::<i64>(), 3);
    }

    #[test]
    fn a_file_named_twice_is_a_body_refused() {
        let body = r#"{"info":{"alias":"phone"},"files":{
            "a":{"fileName":"one.txt","size":1},
            "a":{"fileName":"two.txt","size":1}}}"#;
        assert!(serde_json::from_str::<PrepareBody>(body).is_err(), "one id, two files");
        assert!(
            serde_json::from_str::<SessionAccepted>(
                r#"{"sessionId":"s","files":{"a":"1","a":"2"}}"#
            )
            .is_err(),
            "nor a reply granting one file two tokens"
        );
        let cased = r#"{"files":{"a":{"size":1},"A":{"size":1}}}"#;
        assert_eq!(
            serde_json::from_str::<PrepareBody>(cased).expect("parses").files.map(|f| f.len()),
            Some(2),
            "ids differing in case are two ids"
        );

        // Over a socket, as a sender sends it: 400, as any body that cannot be
        // read, and before anything is asked of the person.
        let port = serving(server_with(PathBuf::from("/nonexistent"), ""));
        let (code, _, answer) = http(port, "POST", &format!("{API}/prepare-upload"), body);
        assert_eq!((code, json_of(&answer)), (400, json!({"message": "Invalid body"})));
    }

    #[test]
    fn an_ordered_map_serialises_in_order() {
        let mut ordered = Ordered::default();
        ordered.push("z".into(), json!(1));
        ordered.push("a".into(), json!(2));
        assert_eq!(serde_json::to_string(&ordered).unwrap_or_default(), r#"{"z":1,"a":2}"#);
    }

    #[test]
    fn the_bodies_on_the_wire_keep_their_order() {
        // Everything here would come out sorted if it were built with `json!`,
        // because serde_json's Map is a BTreeMap. For the two `files` objects
        // that is not cosmetic: it is the order the files are uploaded in.
        let mut files = Ordered::default();
        files.push("zzz".into(), json!({"fileName": "first-chosen.txt"}));
        files.push("aaa".into(), json!({"fileName": "second-chosen.txt"}));

        let request = PrepareRequest { info: &device_info(DEFAULT_PORT), files: &files };
        let text = serde_json::to_string(&request).expect("the request serialises");
        assert!(text.starts_with(r#"{"info":{"alias":"#), "info first, as the Python sent it");
        assert!(
            text.contains(r#""files":{"zzz":{"fileName":"first-chosen.txt"}"#),
            "the sender's order was lost: {text}"
        );

        let mut tokens = Ordered::default();
        tokens.push("zzz".into(), json!("token-1"));
        tokens.push("aaa".into(), json!("token-2"));
        let reply = SessionReply { session_id: "s1", files: &tokens };
        assert_eq!(
            serde_json::to_string(&reply).unwrap_or_default(),
            r#"{"sessionId":"s1","files":{"zzz":"token-1","aaa":"token-2"}}"#
        );
    }

    #[test]
    fn the_reply_to_a_prepare_upload_is_read_in_the_peers_order() {
        let parsed: SessionAccepted =
            serde_json::from_str(r#"{"sessionId":"s1","files":{"zzz":"token-1","aaa":"token-2"}}"#)
                .expect("the reply parses");
        assert_eq!(parsed.session_id.as_str(), Some("s1"));
        let files = parsed.files.expect("files present");
        assert_eq!(files.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["zzz", "aaa"]);

        // Absent and null both mean "nothing accepted", as `or {}` did.
        let none: SessionAccepted = serde_json::from_str(r#"{"sessionId":"s1"}"#).expect("parses");
        assert!(none.files.unwrap_or_default().is_empty());
        let null: SessionAccepted =
            serde_json::from_str(r#"{"sessionId":"s1","files":null}"#).expect("parses");
        assert!(null.files.unwrap_or_default().is_empty());
    }

    #[test]
    fn an_announcement_is_the_device_info_plus_one_field() {
        let info = device_info(53317);
        let text = serde_json::to_string(&Announcement { info: &info, announce: true })
            .expect("an announcement serialises");
        assert!(text.starts_with(r#"{"alias":"#), "flattened out of order: {text}");
        assert!(text.ends_with(r#","announce":true}"#), "announce is added last: {text}");
    }

    #[test]
    fn the_peers_file_has_the_shape_send_reads_back() {
        let file = PeersFile {
            peers: vec![Peer {
                alias: "phone".into(),
                fingerprint: "abc".into(),
                address: "10.0.0.2".into(),
                port: 53317,
                protocol: "http".into(),
                device_type: "mobile".into(),
                device_model: "Pixel".into(),
                download: false,
                seen: 7,
            }],
            updated: 9,
        };
        let text = serde_json::to_string(&file).expect("serialises");
        assert!(text.starts_with(r#"{"peers":[{"alias":"phone","fingerprint":"abc""#), "{text}");
        assert!(text.ends_with(r#""seen":7}],"updated":9}"#), "{text}");
    }

    #[test]
    fn a_size_a_peer_supplies_is_read_the_way_int_read_it() {
        assert_eq!(as_int(Some(&json!(12))), 12);
        assert_eq!(as_int(Some(&json!("12"))), 12);
        assert_eq!(as_int(Some(&json!(12.9))), 12);
        assert_eq!(as_int(Some(&json!("nonsense"))), 0);
        assert_eq!(as_int(None), 0);
        assert_eq!(as_int(Some(&Value::Null)), 0);
    }

    // ── sessions ─────────────────────────────────────────────────────────────

    #[test]
    fn a_session_issues_one_token_per_file() {
        let mut files = Ordered::default();
        files.push("one".into(), json!({"fileName": "a.txt", "size": 10}));
        files.push("two".into(), json!({"fileName": "b.txt", "size": 30}));

        let session = Session::new("phone", files, "10.0.0.2").expect("a session");
        assert_eq!(session.tokens.len(), 2);
        assert_eq!(session.total_bytes, 40);
        let first = session.tokens.get("one").and_then(Value::as_str).unwrap_or("");
        let second = session.tokens.get("two").and_then(Value::as_str).unwrap_or("");
        assert_ne!(first, second, "one token per file, not one per session");
        assert_eq!(first.len(), 36, "a uuid4 in the usual form");
    }

    #[test]
    fn the_bytes_offered_are_never_fewer_than_one_file_may_bring() {
        let offered = |sizes: &[i64]| {
            let mut files = Ordered::default();
            for (index, size) in sizes.iter().enumerate() {
                files.push(format!("f{index}"), json!({"fileName": "f", "size": size}));
            }
            offered_bytes(&files)
        };
        assert_eq!(offered(&[10, 30]), 40);
        assert_eq!(offered(&[]), 0);
        assert_eq!(offered(&[-5]), 0, "a negative size is none");
        assert_eq!(
            offered(&[i64::MAX, 12 - i64::MAX]),
            i64::MAX,
            "and takes nothing off another's, which shown as twelve bytes could then be sent whole"
        );
        assert_eq!(offered(&[i64::MAX, i64::MAX, 3]), i64::MAX, "saturated, never wrapped round");
    }

    #[test]
    fn each_file_is_taken_once_and_not_while_it_is_arriving() {
        let mut files = Ordered::default();
        files.push("one".into(), json!({"fileName": "a.txt", "size": 10}));
        files.push("two".into(), json!({"fileName": "b.txt", "size": 30}));
        let session = Session::new("phone", files, "10.0.0.2").expect("a session");

        let first = session.begin_upload("one").expect("a file's first upload");
        assert!(session.begin_upload("one").is_none(), "and no second beside it");
        drop(first);
        let again = session.begin_upload("one").expect("given back by an upload that failed");
        assert!(!again.arrived(10), "one file of two");
        assert!(session.begin_upload("one").is_none(), "a file that arrived is never taken again");
        let other = session.begin_upload("two").expect("the other file");
        assert!(other.arrived(30), "and with it, every file");
        assert_eq!(lock(&session.progress).done_bytes, 40, "each file's bytes counted once");
        assert!(lock(&session.progress).uploading.is_empty(), "nothing left under way");
    }

    #[test]
    fn progress_is_a_percentage_that_cannot_exceed_a_hundred() {
        let mut files = Ordered::default();
        files.push("one".into(), json!({"fileName": "a.txt", "size": 200}));
        let session = Session::new("phone", files, "10.0.0.2").expect("a session");
        assert_eq!(session.percent(0), 0);
        assert_eq!(session.percent(100), 50);
        assert_eq!(session.percent(200), 100);
        assert_eq!(session.percent(4000), 100);

        let empty = Session::new("phone", Ordered::default(), "10.0.0.2").expect("a session");
        assert_eq!(empty.percent(50), 0, "no bytes means no division");
    }

    #[test]
    fn a_uuid_looks_like_one() {
        let id = uuid4().expect("the kernel's generator");
        assert_eq!(id.len(), 36);
        assert_eq!(id.as_bytes()[14], b'4', "version 4");
        assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'), "variant bits");
        assert_ne!(uuid4().ok(), uuid4().ok());
    }

    thread_local! {
        /// The getrandom call on this thread that answers ENOSYS, as a kernel
        /// without the call would: `Some(n)`, the one `n` calls from now,
        /// every other answering. The one way a test can have the kernel's
        /// generator fail, and fail at the call it chooses.
        pub(super) static FAILING_GETRANDOM: std::cell::Cell<Option<u32>> =
            const { std::cell::Cell::new(None) };
    }

    #[test]
    fn the_kernels_generator_fills_whatever_it_is_asked_for() {
        // A mebibyte, past the 256 bytes getrandom promises to answer whole
        // in one call: however many calls it takes, all of it is filled.
        let mut one = vec![0u8; 1 << 20];
        let mut two = vec![0u8; 1 << 20];
        random_bytes(&mut one).expect("a mebibyte");
        random_bytes(&mut two).expect("and another");
        assert_ne!(one, two, "two draws differ");
        assert!(one[one.len() - 4096..].iter().any(|b| *b != 0), "filled to its end");
    }

    #[test]
    fn where_the_kernels_generator_fails_no_token_is_made() {
        // What the test needs made, made while the generator answers.
        let dir = scratch("no-random");
        let server = server_with(dir.join("share.json"), "");
        let share = share_of(&dir, &[("a", b"a")], "", now_secs() + 60);
        let failing = |call: u32| FAILING_GETRANDOM.with(|next| next.set(Some(call)));
        let two = || {
            let mut files = Ordered::default();
            files.push("one".into(), json!({"fileName": "a.txt", "size": 1}));
            files.push("two".into(), json!({"fileName": "b.txt", "size": 1}));
            files
        };

        failing(0);
        let refused = uuid4().expect_err("no id from anything but the generator");
        assert_eq!(refused.raw_os_error(), Some(libc::ENOSYS), "its own error, said");
        assert!(uuid4().is_ok(), "and one again once the generator answers");

        // A session makes a token for each file, then its id: whichever of
        // the three cannot be made, there is no session.
        for call in 0..3 {
            failing(call);
            assert!(Session::new("phone", two(), "10.0.0.2").is_err(), "call {call} failing");
        }
        assert!(Session::new("phone", two(), "10.0.0.2").is_ok(), "and one with none failing");

        failing(0);
        assert!(server.download_session(&share, "10.0.0.2", None).is_err(), "no download's");
        assert!(lock(&server.downloads).is_empty(), "and nothing kept in its place");
        let _ = fs::remove_dir_all(&dir);
    }

    // ── the command line ─────────────────────────────────────────────────────

    #[test]
    fn daemon_options_match_the_defaults_argparse_had() {
        let defaults = DaemonArgs::parse(&args(&[])).expect("parses");
        assert_eq!(defaults.interval, Duration::from_secs(5));
        assert_eq!(defaults.stale, 60.0);
        assert!(defaults.scan);

        let given = DaemonArgs::parse(&args(&["--interval", "2", "--stale=10", "--no-scan"]))
            .expect("parses");
        assert_eq!(given.interval, Duration::from_secs(2));
        assert_eq!(given.stale, 10.0);
        assert!(!given.scan);
    }

    #[test]
    fn a_zero_stale_window_does_not_become_a_busy_loop() {
        let opts = DaemonArgs::parse(&args(&["--stale", "0"])).expect("parses");
        assert!(opts.stale_interval() >= Duration::from_millis(50));
        // A negative or absurd window still has to produce a sleep rather
        // than an abort.
        let stale =
            |v: &str| DaemonArgs::parse(&args(&["--stale", v])).expect("parses").stale_interval();
        assert!(stale("-5") > Duration::ZERO);
        assert!(stale("1e300") > Duration::ZERO);
        assert!(stale("nan") > Duration::ZERO);
    }

    #[test]
    fn a_duration_that_is_not_one_falls_back_instead_of_aborting() {
        // Every one of these panicked inside Duration::from_secs_f64 before
        // `seconds` existed, which took the whole program with it.
        assert_eq!(seconds(Some("-1".into()), 5.0), Duration::from_secs(5));
        assert_eq!(seconds(Some("1e30".into()), 5.0), Duration::from_secs(5));
        assert_eq!(seconds(Some("nan".into()), 5.0), Duration::from_secs(5));
        assert_eq!(seconds(Some("inf".into()), 5.0), Duration::from_secs(5));
        assert_eq!(seconds(Some("".into()), 5.0), Duration::from_secs(5));
        assert_eq!(seconds(None, 5.0), Duration::from_secs(5));
        assert_eq!(seconds(Some(" 2.5 ".into()), 5.0), Duration::from_millis(2500));

        assert_eq!(
            DaemonArgs::parse(&args(&["--interval", "-1"])).expect("parses").interval,
            Duration::from_secs(5)
        );
        assert_eq!(
            DiscoverArgs::parse(&args(&["-t", "1e30"])).expect("parses").timeout,
            Duration::from_secs(3)
        );
    }

    #[test]
    fn discover_accepts_both_spellings_of_the_timeout() {
        let timeout = |a: &[&str]| DiscoverArgs::parse(&args(a)).expect("parses").timeout;
        assert_eq!(timeout(&[]), Duration::from_secs(3));
        assert_eq!(timeout(&["-t", "1"]), Duration::from_secs(1));
        assert_eq!(timeout(&["--timeout", "1.5"]), Duration::from_millis(1500));
        assert_eq!(timeout(&["--timeout=2"]), Duration::from_secs(2));
        assert!(!DiscoverArgs::parse(&args(&["--no-scan"])).expect("parses").scan);
        // Nonsense falls back rather than failing, as every other helper does.
        // The NAME is known; only the value is rubbish, and a daemon is not
        // worth aborting over one.
        assert_eq!(timeout(&["-t", "abc"]), Duration::from_secs(3));
        assert_eq!(timeout(&["-t", "-9"]), Duration::from_secs(3));
    }

    #[test]
    fn send_separates_the_peer_from_the_files_and_the_options() {
        let parsed = SendArgs::parse(&args(&["phone", "a.txt", "b.txt"])).expect("parses");
        assert_eq!(parsed.peer, "phone");
        assert_eq!(parsed.files, vec!["a.txt".to_string(), "b.txt".to_string()]);
        assert_eq!(parsed.pin, None);
        assert!(!parsed.checksum);

        // The separated form, which is the one that would eat a positional if
        // it were guessed at.
        let with_pin = SendArgs::parse(&args(&["phone", "a.txt", "--pin", "1234", "--checksum"]))
            .expect("parses");
        assert_eq!(with_pin.peer, "phone");
        assert_eq!(with_pin.files, vec!["a.txt".to_string()]);
        assert_eq!(with_pin.pin.as_deref(), Some("1234"));
        assert!(with_pin.checksum);

        let joined = SendArgs::parse(&args(&["--pin=99", "phone", "a.txt"])).expect("parses");
        assert_eq!(joined.peer, "phone");
        assert_eq!(joined.pin.as_deref(), Some("99"));

        assert!(SendArgs::parse(&args(&["phone"])).is_err(), "a peer with no files is an error");
        assert!(SendArgs::parse(&args(&[])).is_err());
    }

    #[test]
    fn a_mistyped_option_is_named_rather_than_becoming_a_file() {
        // The reported failure. `--cheksum` went onto the positional list, so
        // it became the second FILE and the answer was "not a file:
        // --cheksum" -- while the integrity check that was asked for was
        // silently not applied.
        let err = SendArgs::parse(&args(&["phone", "report.pdf", "--cheksum"])).unwrap_err();
        assert_eq!(err, ArgError::Unknown(vec!["cheksum".to_string()]));

        // In front of the peer it took the peer's place instead, and the
        // answer named a peer nobody had typed.
        assert_eq!(
            SendArgs::parse(&args(&["--pn", "1234", "phone", "a.txt"])).unwrap_err(),
            ArgError::Unknown(vec!["pn".to_string()])
        );

        // The joined form of a name that does not exist is the same mistake,
        // and the name alone is what is named back.
        assert_eq!(
            SendArgs::parse(&args(&["phone", "a.txt", "--cheksum=yes"])).unwrap_err(),
            ArgError::Unknown(vec!["cheksum".to_string()])
        );
    }

    #[test]
    fn a_flag_is_never_taken_as_the_pin() {
        // This one SUCCEEDED before: the pin became the string "--checksum",
        // checksum stayed false, and the file went out with neither option
        // honoured and nothing said.
        assert_eq!(
            SendArgs::parse(&args(&["phone", "f", "--pin", "--checksum"])).unwrap_err(),
            ArgError::Usage("--pin expects a number, as `--pin 1234` or `--pin=1234`".into())
        );
        // And a trailing --pin, which used to leave the pin unset and let the
        // peer refuse the transfer for reasons nobody could see.
        assert!(matches!(
            SendArgs::parse(&args(&["phone", "f", "--pin"])).unwrap_err(),
            ArgError::Usage(_)
        ));
    }

    #[test]
    fn a_pin_file_is_named_by_its_path_and_never_beside_a_pin() {
        // Both spellings, for both verbs, and the PIN itself nowhere in argv.
        let sent =
            SendArgs::parse(&args(&["phone", "a.txt", "--pin-file", "~/pin"])).expect("parses");
        assert_eq!((sent.pin, sent.pin_file.as_deref()), (None, Some("~/pin")));
        let joined =
            SendArgs::parse(&args(&["--pin-file=/run/pin", "phone", "a.txt"])).expect("parses");
        assert_eq!((joined.peer.as_str(), joined.pin_file.as_deref()), ("phone", Some("/run/pin")));
        let shared = ShareArgs::parse(&args(&["a.txt", "--pin-file", "p"])).expect("parses");
        assert_eq!((shared.pin, shared.pin_file.as_deref()), (None, Some("p")));
        assert_eq!(
            ShareArgs::parse(&args(&["--pin-file=p", "a.txt"]))
                .expect("parses")
                .pin_file
                .as_deref(),
            Some("p")
        );

        // A path is what it takes: not a flag, not nothing.
        let expected = ArgError::Usage(PIN_FILE_EXPECTED.into());
        for argv in [
            &["phone", "f", "--pin-file"][..],
            &["phone", "f", "--pin-file", "--checksum"],
            &["phone", "f", "--pin-file="],
            &["phone", "f", "--pin-file", ""],
        ] {
            assert_eq!(SendArgs::parse(&args(argv)).unwrap_err(), expected, "send {argv:?}");
        }
        for argv in
            [&["f", "--pin-file"][..], &["f", "--pin-file", "--checksum"], &["f", "--pin-file="]]
        {
            assert_eq!(ShareArgs::parse(&args(argv)).unwrap_err(), expected, "share {argv:?}");
        }

        // Two PINs are refused, in either order, an empty --pin among them.
        let one = ArgError::Usage(ONE_PIN.into());
        for argv in [
            &["phone", "f", "--pin", "1", "--pin-file", "p"][..],
            &["--pin-file=p", "phone", "f", "--pin=1"],
            &["phone", "f", "--pin=", "--pin-file", "p"],
        ] {
            assert_eq!(SendArgs::parse(&args(argv)).unwrap_err(), one, "send {argv:?}");
        }
        for argv in [&["f", "--pin", "1", "--pin-file", "p"][..], &["f", "--pin-file=p", "--pin="]]
        {
            assert_eq!(ShareArgs::parse(&args(argv)).unwrap_err(), one, "share {argv:?}");
        }
    }

    #[test]
    fn a_pin_is_read_from_a_file_of_this_accounts_own_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("pin-file");
        let file = |name: &str, bytes: &[u8], mode: u32| {
            let path = dir.join(name);
            fs::write(&path, bytes).expect("a PIN file");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("its mode");
            path
        };

        // Its one line, as `echo` and an editor end it, and as `printf` leaves it.
        assert_eq!(read_pin_file(&file("lf", b"2468\n", 0o600)), Ok("2468".to_string()));
        assert_eq!(read_pin_file(&file("crlf", b"2468\r\n", 0o600)), Ok("2468".to_string()));
        assert_eq!(read_pin_file(&file("bare", b"24 68", 0o400)), Ok("24 68".to_string()));

        // Open to anybody else, it is argv again, or another account's choice.
        for mode in [0o644, 0o640, 0o604, 0o620, 0o602] {
            let refused = read_pin_file(&file("open", b"2468\n", mode)).unwrap_err();
            assert!(refused.contains("open to other accounts"), "{mode:o}: {refused}");
        }
        // Not a PIN: nothing, several lines, a control character, too much, not text.
        let long = [b'7'; PIN_FILE_MAX as usize + 1];
        for (bytes, why) in [
            (&b""[..], "holds no PIN"),
            (&b"\n"[..], "holds no PIN"),
            (&b"2468\n1357\n"[..], "more than one line"),
            (&b"24\x1b68"[..], "control character"),
            (&long[..], "more than 256 bytes"),
            (&b"\xff\xfe"[..], "not text"),
        ] {
            let refused = read_pin_file(&file("odd", bytes, 0o600)).unwrap_err();
            assert!(refused.contains(why), "{bytes:?}: {refused}");
        }

        // A link at its name is refused, though it leads to a good file.
        let good = file("good", b"2468\n", 0o600);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&good, &link).expect("a link");
        assert!(read_pin_file(&link).unwrap_err().contains("is a link"));
        assert!(read_pin_file(&dir).unwrap_err().contains("is not a file"), "a directory");
        assert!(read_pin_file(&dir.join("absent")).unwrap_err().contains("could not read"));

        // A FIFO answers at once, rather than waiting for somebody to write.
        let fifo = dir.join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).expect("a C path");
        // SAFETY: `name` is a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0, "a FIFO");
        let (tell, heard) = std::sync::mpsc::channel();
        thread::spawn(move || tell.send(read_pin_file(&fifo)));
        let answer = heard.recv_timeout(Duration::from_secs(5)).expect("an answer, not a wait");
        assert!(answer.unwrap_err().contains("is not a file"));

        // Another account's file: made only where this test may give one away.
        let theirs = file("theirs", b"2468\n", 0o600);
        // SAFETY: geteuid has no preconditions and cannot fail.
        let other = unsafe { libc::geteuid() }.wrapping_add(1);
        if std::os::unix::fs::chown(&theirs, Some(other), None).is_ok() {
            assert!(read_pin_file(&theirs).unwrap_err().contains("not to this account"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bare_double_dash_separates_rather_than_becoming_the_peer() {
        // cli.rs has a test asserting this line keeps working. This is the
        // parser that actually reads it, and it was taking "--" as the peer
        // and shifting every real argument one place along.
        let parsed = SendArgs::parse(&args(&["--", "phone", "./file"])).expect("parses");
        assert_eq!(parsed.peer, "phone");
        assert_eq!(parsed.files, vec!["./file".to_string()]);

        // A file whose name begins with a dash is still a file: only `--name`
        // is an option, exactly as cli::Args draws the line.
        let dashed = SendArgs::parse(&args(&["phone", "-3.txt"])).expect("parses");
        assert_eq!(dashed.files, vec!["-3.txt".to_string()]);
    }

    #[test]
    fn the_daemon_refuses_a_poll_rate_it_cannot_read() {
        // Dropped on the floor before, so `--intervall 30` left the daemon
        // broadcasting every 5 seconds for as long as it ran.
        assert_eq!(
            DaemonArgs::parse(&args(&["--intervall", "30"])).unwrap_err(),
            ArgError::Unknown(vec!["intervall".to_string()])
        );
        assert_eq!(
            DiscoverArgs::parse(&args(&["--timeoutt", "1"])).unwrap_err(),
            ArgError::Unknown(vec!["timeoutt".to_string()])
        );
        // JayOS's call sites pass no options at all, which is what makes
        // refusing safe here.
        assert!(DaemonArgs::parse(&args(&[])).is_ok());
        assert!(DiscoverArgs::parse(&args(&[])).is_ok());
    }

    #[test]
    fn a_value_on_a_switch_is_refused_rather_than_reclassified() {
        // `--checksum=yes` is a KNOWN name, so a check on the name alone let
        // it through -- and send's catch-all then made it a file, while the
        // daemon's `== "--no-scan"` never matched and the scan stayed on.
        assert_eq!(
            SendArgs::parse(&args(&["phone", "a.txt", "--checksum=yes"])).unwrap_err(),
            ArgError::Usage("--checksum takes no value".into())
        );
        assert_eq!(
            DaemonArgs::parse(&args(&["--no-scan=1"])).unwrap_err(),
            ArgError::Usage("--no-scan takes no value".into())
        );
        // The flags that DO take one are untouched, in both spellings.
        assert!(DaemonArgs::parse(&args(&["--interval=2", "--stale", "9"])).is_ok());
        assert_eq!(
            SendArgs::parse(&args(&["--pin=99", "phone", "a.txt"])).expect("parses").pin.as_deref(),
            Some("99")
        );
    }

    #[test]
    fn every_offender_is_named_and_a_verb_with_no_options_finds_all_of_them() {
        // Two typos in one line is one somebody is about to retype, so both
        // are named -- the rule cli::Args::unknown_flags already follows.
        assert_eq!(
            check_options(&args(&["--pn", "--cheksum"]), SEND_FLAGS, SEND_VALUED).unwrap_err(),
            ArgError::Unknown(vec!["pn".to_string(), "cheksum".to_string()])
        );
        // `port-free`, `cancel` and `status` accept nothing.
        assert_eq!(
            check_options(&args(&["53317", "--quiet"]), &[], &[]).unwrap_err(),
            ArgError::Unknown(vec!["quiet".to_string()])
        );
        assert!(check_options(&args(&["53317"]), &[], &[]).is_ok());
        // A bare `--` is a separator and a short option is not a `--name`;
        // neither can be reported as unrecognised.
        assert!(check_options(&args(&["--", "-t", "3"]), &["timeout"], &["timeout"]).is_ok());
    }

    // ── odds and ends ────────────────────────────────────────────────────────

    #[test]
    fn the_sockets_made_through_libc_are_closed_across_an_exec() {
        let closed_on_exec = |fd: &OwnedFd| {
            // SAFETY: F_GETFD over a descriptor this test owns, with no pointer.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            flags >= 0 && flags & libc::FD_CLOEXEC != 0
        };
        let udp = inet_socket(libc::SOCK_DGRAM, libc::IPPROTO_UDP).expect("a UDP socket");
        assert!(closed_on_exec(&udp), "the multicast group's kind");
        let bound = reuseaddr_bind(0).expect("a port of the kernel's choosing");
        assert!(closed_on_exec(&bound), "and port-free's, bound");
    }

    #[test]
    fn the_fingerprint_is_stable_across_calls() {
        let one = device_info(DEFAULT_PORT);
        let two = device_info(1234);
        assert_eq!(one.fingerprint, two.fingerprint, "the port must not change identity");
        assert_eq!(one.fingerprint.len(), 64);
        assert_eq!(two.port, 1234);
        assert!(!one.download, "device info alone claims no download API: a share does");
        assert_eq!(one.version, "2.1");
    }

    #[test]
    fn mime_types_fall_back_rather_than_guessing() {
        assert_eq!(guess_mime("holiday.JPG"), "image/jpeg");
        assert_eq!(guess_mime("notes.md"), "text/markdown");
        assert_eq!(guess_mime("archive.tar.gz"), "application/gzip");
        assert_eq!(guess_mime("no-extension"), "application/octet-stream");
        assert_eq!(guess_mime("thing.qqq"), "application/octet-stream");
    }

    #[test]
    fn truthiness_follows_python() {
        assert!(truthy(Some(&json!(true))));
        assert!(truthy(Some(&json!(1))));
        assert!(truthy(Some(&json!("x"))));
        assert!(!truthy(Some(&json!(false))));
        assert!(!truthy(Some(&json!(0))));
        assert!(!truthy(Some(&json!(""))));
        assert!(!truthy(Some(&Value::Null)));
        assert!(!truthy(None));
    }

    /// Both ways a received file is given its name, the second being the
    /// first's where the filesystem has no RENAME_NOREPLACE.
    const RENAMES: [fn(&Path, &Path) -> io::Result<()>; 2] = [rename_to_new, rename_over_reserved];

    #[test]
    fn a_received_file_takes_a_free_name_and_never_anothers() {
        for (n, rename) in RENAMES.into_iter().enumerate() {
            let dir = scratch(&format!("names-{n}"));
            let settle = |bytes: &str, wanted: &str| {
                let from = dir.join("arriving");
                fs::write(&from, bytes).expect("writes");
                let path =
                    take_free_name(&dir.join(wanted), |to| rename(&from, to)).expect("a name");
                assert!(!from.exists(), "renamed, not copied");
                (path.file_name().unwrap_or_default().to_string_lossy().into_owned(), path)
            };
            assert_eq!(settle("one", "file.txt").0, "file.txt");
            assert_eq!(settle("two", "file.txt").0, "file (1).txt");
            assert_eq!(settle("three", "file.txt").0, "file (2).txt");
            assert_eq!(fs::read_to_string(dir.join("file.txt")).expect("the first"), "one");
            assert_eq!(fs::read_to_string(dir.join("file (1).txt")).expect("the second"), "two");

            // A dotfile has no suffix to preserve, as Path.suffix said.
            assert_eq!(settle("dot", ".bashrc").0, ".bashrc");
            assert_eq!(settle("dot", ".bashrc").0, ".bashrc (1)");

            // A link is a name taken, wherever it leads.
            std::os::unix::fs::symlink(dir.join("nowhere"), dir.join("link.txt")).expect("a link");
            assert_eq!(settle("four", "link.txt").0, "link (1).txt");

            let gone = rename(&dir.join("not-there"), &dir.join("new.txt"));
            assert!(gone.is_err() && !dir.join("new.txt").exists(), "nothing left of a failure");
        }
    }

    #[test]
    fn eight_files_of_one_name_settling_at_once_are_eight_files() {
        // The race the old check-then-create lost. Every thread asks for the
        // same name at the same time; each must come away with its own, and
        // the bytes each wrote must still be there at the end.
        for (n, rename) in RENAMES.into_iter().enumerate() {
            let dir = scratch(&format!("race-{n}"));
            let root = dir.path().to_path_buf();
            let start = Arc::new(std::sync::Barrier::new(8));
            let handles: Vec<_> = (0..8u8)
                .map(|id| {
                    let (root, start) = (root.clone(), Arc::clone(&start));
                    thread::spawn(move || {
                        let from = root.join(format!("arriving-{id}"));
                        fs::write(&from, [id]).expect("writes");
                        start.wait();
                        take_free_name(&root.join("photo.jpg"), |to| rename(&from, to))
                            .expect("a name of its own")
                    })
                })
                .collect();
            let mut taken: Vec<PathBuf> =
                handles.into_iter().map(|h| h.join().expect("no panic")).collect();
            taken.sort();
            taken.dedup();
            assert_eq!(taken.len(), 8, "eight threads, eight distinct names");

            let mut markers: Vec<u8> =
                taken.iter().map(|p| fs::read(p).expect("still there")[0]).collect();
            markers.sort();
            assert_eq!(markers, (0..8u8).collect::<Vec<_>>(), "nobody overwrote anybody");
        }
    }

    /// What is in `dir`, sorted.
    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("the directory")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_file_arriving_is_hidden_until_it_is_whole_and_gone_where_it_fails() {
        let dir = scratch("partial");
        let inside = dir.join("Trip");
        fs::create_dir_all(&inside).expect("a folder");

        let mut partial = Partial::new(&dir, &inside).expect("a partial");
        partial.file.write_all(b"half").expect("writes");
        let names = names_in(&dir);
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(is_part_name(&names[0]), "said not to be whole: {names:?}");
        assert!(names_in(&inside).is_empty(), "and nothing under its own name");
        drop(partial);
        assert_eq!(names_in(&dir), ["Trip"], "a failure leaves nothing");

        let mut partial = Partial::new(&dir, &inside).expect("a partial");
        partial.file.write_all(b"whole").expect("writes");
        let path = partial.settle(&inside.join("a.txt")).expect("its name");
        assert_eq!(path, inside.join("a.txt"));
        assert_eq!(fs::read(&path).expect("the file"), b"whole");
        assert_eq!(names_in(&dir), ["Trip"]);
    }

    #[test]
    fn a_daemon_starting_removes_what_an_earlier_one_left_and_nothing_else() {
        let dir = scratch("leftovers");
        let id = "0123abcd-0123-4abc-8abc-0123456789ab";
        let left = format!("{PART_PREFIX}{id}{PART_SUFFIX}");
        let others = [
            format!("{PART_PREFIX}notes{PART_SUFFIX}"),
            format!("{PART_PREFIX}{id}.txt"),
            format!("{id}{PART_SUFFIX}"),
            "film.mkv.part".to_string(),
        ];
        for name in others.iter().chain([&left]) {
            fs::write(dir.join(name), b"x").expect("writes");
        }
        // A link by that name, whose target is somebody's file.
        let link = format!("{PART_PREFIX}{}{PART_SUFFIX}", id.replace('0', "1"));
        std::os::unix::fs::symlink(dir.join("film.mkv.part"), dir.join(&link)).expect("a link");
        // And one still arriving, in another daemon.
        let arriving = Partial::new(&dir, &dir).expect("a partial");

        remove_leftovers(&dir);

        let mut expected = others.to_vec();
        expected.push(link);
        expected.push(arriving.path.file_name().unwrap_or_default().to_string_lossy().into_owned());
        expected.sort();
        assert_eq!(names_in(&dir), expected);
    }

    #[test]
    fn resolve_soft_answers_for_a_path_that_does_not_exist_yet() {
        let dir = std::env::temp_dir().join(format!("qs-localsend-r-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let root = resolve_soft(&dir).expect("an existing directory resolves");
        let inside = resolve_soft(&dir.join("nested/deep/file.txt")).expect("a missing path too");
        assert!(inside.starts_with(&root));
        assert!(inside.ends_with("nested/deep/file.txt"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_runtime_directory_is_this_accounts_own_and_closed_to_others() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("run-dir");
        let made = |name: &str, mode: u32| {
            let path = dir.join(name);
            fs::create_dir(&path).expect("a directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("its mode");
            path
        };
        let mode_of = |path: &Path| {
            fs::symlink_metadata(path).map(|meta| meta.permissions().mode() & 0o7777).ok()
        };

        // Its owner's alone already: used as it is, and nothing said.
        let private = made("private", 0o700);
        assert_eq!(own_run_dir(&private), Ok(None));
        assert_eq!(mode_of(&private), Some(0o700));

        // Open to others in any way -- writes, reads or a way through, the
        // sticky bit /tmp has or not -- and its own: made 0700, the mode it
        // had handed back to be said, and used.
        for mode in [0o777, 0o770, 0o720, 0o707, 0o702, 0o755, 0o711, 0o1777, 0o3770] {
            let open = made(&format!("open-{mode:o}"), mode);
            assert_eq!(own_run_dir(&open), Ok(Some(mode)), "{mode:o}");
            assert_eq!(mode_of(&open), Some(0o700), "{mode:o} made 0700");
            assert_eq!(own_run_dir(&open), Ok(None), "and nothing to say the next time");
        }

        // A link to a directory of its own that is open: refused, and what it
        // leads to left as it was, not closed through the link.
        let target = made("target", 0o777);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).expect("a link");
        assert!(own_run_dir(&link).unwrap_err().contains("is a link, not a directory"));
        assert_eq!(mode_of(&target), Some(0o777), "not followed");
        // And where the name was a directory when it was asked of and is a
        // link by the time it is opened, which is the descriptor's half alone.
        assert!(close_to_others(&link).unwrap_err().contains("is a link, or not a directory"));
        assert_eq!(mode_of(&target), Some(0o777), "nor followed there");
        fs::write(dir.join("file"), b"").expect("a file");
        assert!(own_run_dir(&dir.join("file")).unwrap_err().contains("is not a directory"));
        assert!(own_run_dir(&dir.join("absent")).unwrap_err().contains("is missing"));

        // Another account's, however open: refused, and left as it was. Made
        // only where this test may give one away.
        let theirs = made("theirs", 0o777);
        // SAFETY: geteuid has no preconditions and cannot fail.
        let other = unsafe { libc::geteuid() }.wrapping_add(1);
        if std::os::unix::fs::chown(&theirs, Some(other), None).is_ok() {
            let refused = own_run_dir(&theirs).unwrap_err();
            assert!(refused.contains(&format!("belongs to uid {other}")), "{refused}");
            assert_eq!(mode_of(&theirs), Some(0o777), "another account's mode is not this one's");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_runtime_file_is_read_only_where_it_is_this_accounts_own() {
        let dir = scratch("read-own");
        let file = |name: &str, text: &str| {
            let path = dir.join(name);
            fs::write(&path, text).expect("a file");
            path
        };

        // Its own, as this program and the island write them, and nothing
        // for nothing there.
        let state = file("state.json", r#"{"state":"sent"}"#);
        assert_eq!(read_own(&state).as_deref(), Some(r#"{"state":"sent"}"#));
        assert_eq!(read_own_json::<Value>(&state), Some(json!({"state": "sent"})));
        assert_eq!(read_own(dir.join("absent")), None);

        // A link at the name is not followed, though what it leads to is this
        // account's own: a decision of "accept", and a share that names files.
        let accept = file("accept", "accept");
        std::os::unix::fs::symlink(&accept, dir.join("decision")).expect("a link");
        assert_eq!(read_own(dir.join("decision")), None, "a decision through a link");
        let shared = scratch("read-own-share");
        share_of(&shared, &[("a.txt", b"a")], "", now_secs() + 60);
        assert!(Share::load(&shared.join("share.json"), now_secs()).is_some(), "the share itself");
        std::os::unix::fs::symlink(shared.join("share.json"), dir.join("share.json"))
            .expect("a link");
        assert!(Share::load(&dir.join("share.json"), now_secs()).is_none(), "and through a link");

        // A directory, and a FIFO, answered at once rather than waited on.
        fs::create_dir(dir.join("peers.json")).expect("a directory");
        assert_eq!(read_own(dir.join("peers.json")), None, "a directory");
        let fifo = dir.join("port.json");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).expect("a C path");
        // SAFETY: `name` is a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0, "a FIFO");
        let (tell, heard) = std::sync::mpsc::channel();
        thread::spawn(move || tell.send(read_own(&fifo)));
        assert_eq!(
            heard.recv_timeout(Duration::from_secs(5)).expect("an answer, not a wait"),
            None
        );

        // Another account's, though it holds a share: made only where this
        // test may give one away.
        let theirs = dir.join("session");
        fs::copy(shared.join("share.json"), &theirs).expect("a copy");
        // SAFETY: geteuid has no preconditions and cannot fail.
        let other = unsafe { libc::geteuid() }.wrapping_add(1);
        if std::os::unix::fs::chown(&theirs, Some(other), None).is_ok() {
            assert_eq!(read_own(&theirs), None, "another account's");
            assert!(Share::load(&theirs, now_secs()).is_none(), "and no share from it");
        }
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&shared);
    }

    #[test]
    fn the_status_shape_is_the_one_the_shell_reads() {
        let status = Status {
            state: json!({"state": "pending"}),
            peers: json!([]),
            port: json!(53317),
            share: Value::Null,
        };
        let text = serde_json::to_string(&status).expect("serialises");
        assert_eq!(text, r#"{"state":{"state":"pending"},"peers":[],"port":53317,"share":null}"#);
    }

    // ── the download API (spec 5) ────────────────────────────────────────────

    /// A directory of the test's own, gone before it starts and after it
    /// ends.
    fn scratch(name: &str) -> jayos_localsend::support::testdir::TestDir {
        jayos_localsend::support::testdir::TestDir::named("qs-localsend", name)
    }

    fn server_with(share_file: PathBuf, pin: &str) -> Arc<Server> {
        Arc::new(Server {
            peers: Arc::new(Peers::new(60.0)),
            advertised_port: 0,
            session: Mutex::new(None),
            pins: PinLimiter::default(),
            required_pin: pin.to_string(),
            prompting: AtomicBool::new(false),
            share_file,
            downloads: Mutex::new(HashMap::new()),
        })
    }

    /// A share of `files` (name, bytes) written under `dir`, recorded at
    /// `dir/share.json`.
    fn share_of(dir: &Path, files: &[(&str, &[u8])], pin: &str, expires: i64) -> Share {
        let mut ordered = Ordered::default();
        let mut paths = HashMap::new();
        for (index, (name, bytes)) in files.iter().enumerate() {
            let path = dir.join(format!("f{index}"));
            fs::write(&path, bytes).expect("a shared file");
            let id = format!("id-{index}");
            ordered.push(
                id.clone(),
                json!({"id": id, "fileName": name, "size": bytes.len(), "fileType": guess_mime(name)}),
            );
            paths.insert(id, path);
        }
        let share = Share {
            id: uuid4().expect("an id"),
            files: ordered,
            paths,
            pin: pin.to_string(),
            expires,
        };
        store::write_json(dir.join("share.json"), &share).expect("the share recorded");
        share
    }

    /// The daemon's server on a loopback port of its own.
    fn serving(server: Arc<Server>) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        thread::spawn(move || serve_forever(listener, server));
        port
    }

    /// One request, its status, its head and its body.
    fn http(port: u16, method: &str, target: &str, body: &str) -> (u16, String, Vec<u8>) {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connects");
        stream.set_read_timeout(Some(Duration::from_secs(10))).expect("a timeout");
        let head = format!(
            "{method} {target} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(head.as_bytes()).expect("sends");
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).expect("an answer");
        let split = answer.windows(4).position(|w| w == b"\r\n\r\n").expect("a head");
        let head = String::from_utf8_lossy(&answer[..split]).into_owned();
        let code = head.split(' ').nth(1).and_then(|c| c.parse().ok()).expect("a status");
        (code, head, answer[split + 4..].to_vec())
    }

    fn json_of(body: &[u8]) -> Value {
        serde_json::from_slice(body).expect("JSON")
    }

    #[test]
    fn a_share_lasts_until_it_expires_and_names_at_least_one_file() {
        let dir = scratch("load");
        let now = now_secs();
        share_of(&dir, &[("a.txt", b"a")], "", now + 60);
        assert!(Share::load(&dir.join("share.json"), now).is_some(), "while it lasts");
        assert!(Share::load(&dir.join("share.json"), now + 61).is_none(), "and not after");
        share_of(&dir, &[], "", now + 60);
        assert!(Share::load(&dir.join("share.json"), now).is_none(), "nor with nothing in it");
        assert!(Share::load(&dir.join("absent.json"), now).is_none(), "nor where there is none");
    }

    #[test]
    fn a_share_asks_its_own_pin_or_else_the_one_receiving_asks() {
        let dir = scratch("pin");
        let own = share_of(&dir, &[("a", b"a")], "4321", now_secs() + 60);
        assert_eq!(own.pin("1234"), "4321");
        let none = share_of(&dir, &[("a", b"a")], "", now_secs() + 60);
        assert_eq!(none.pin("1234"), "1234", "a configured PIN guards downloads too");
        assert_eq!(none.pin(""), "");
    }

    #[test]
    fn a_session_is_this_shares_and_this_addresss_and_the_table_is_bounded() {
        let dir = scratch("sessions");
        let server = server_with(dir.join("share.json"), "");
        let share = share_of(&dir, &[("a", b"a")], "", now_secs() + 60);

        let one = server.download_session(&share, "10.0.0.2", None).expect("a session");
        assert_eq!(
            server.download_session(&share, "10.0.0.2", Some(&one)).expect("a session"),
            one,
            "a refresh keeps it"
        );
        assert_eq!(
            server.download_session(&share, "10.0.0.2", None).expect("a session"),
            one,
            "and so does the page again"
        );
        let other = server.download_session(&share, "10.0.0.3", Some(&one)).expect("a session");
        assert_ne!(other, one, "another address cannot take this one's session by naming it");
        assert!(server.may_download(&share, "10.0.0.2", &one));
        assert!(!server.may_download(&share, "10.0.0.3", &one), "nor download with it");
        assert!(!server.may_download(&share, "10.0.0.2", "made-up"));

        let next = share_of(&dir, &[("b", b"b")], "", now_secs() + 60);
        let _ = server.download_session(&next, "10.0.0.9", None).expect("a session");
        assert!(
            !server.may_download(&share, "10.0.0.2", &one),
            "an earlier share's links reach nothing"
        );
        assert_eq!(lock(&server.downloads).len(), 1, "and its sessions are gone");

        for n in 0..MAX_DOWNLOAD_SESSIONS + 10 {
            let _ = server
                .download_session(&next, &format!("10.1.{}.{}", n / 250, n % 250), None)
                .expect("a session");
        }
        assert_eq!(lock(&server.downloads).len(), MAX_DOWNLOAD_SESSIONS, "bounded");
    }

    #[test]
    fn a_missing_pin_is_not_a_guess_and_a_wrong_one_is() {
        let server = server_with(PathBuf::from("/nonexistent"), "");
        assert_eq!(check_pin(&server, "", None, "10.0.0.2"), PinAnswer::Fine, "none asked");
        for _ in 0..PIN_MAX_FAILS + 2 {
            assert_eq!(check_pin(&server, "1234", None, "10.0.0.2"), PinAnswer::Missing);
        }
        assert_eq!(
            check_pin(&server, "1234", Some("1234"), "10.0.0.2"),
            PinAnswer::Fine,
            "never locked by asking"
        );
        for _ in 0..PIN_MAX_FAILS {
            assert_eq!(check_pin(&server, "1234", Some("0000"), "10.0.0.2"), PinAnswer::Wrong);
        }
        assert_eq!(
            check_pin(&server, "1234", Some("1234"), "10.0.0.2"),
            PinAnswer::Locked,
            "five wrong lock it out"
        );
    }

    #[test]
    fn a_files_name_cannot_break_its_header_and_survives_in_the_encoded_copy() {
        assert_eq!(
            disposition("plain.txt"),
            r#"attachment; filename="plain.txt"; filename*=UTF-8''plain.txt"#
        );
        let tricky = disposition("a\"b\r\nSet-Cookie: x.txt");
        assert!(!tricky.contains('\r') && !tricky.contains('\n'), "no line break: {tricky}");
        assert!(
            tricky.starts_with(r#"attachment; filename="a_b__Set-Cookie: x.txt";"#),
            "{tricky}"
        );
        assert!(disposition("café.png").ends_with("filename*=UTF-8''caf%C3%A9.png"));
        assert!(
            disposition("my file.txt").ends_with("''my%20file.txt"),
            "a space encoded where it must be"
        );
    }

    #[test]
    fn the_page_escapes_what_it_draws_and_reads_its_form() {
        assert_eq!(
            html_escape(r#"<img src=x onerror="a">&'"#),
            "&lt;img src=x onerror=&quot;a&quot;&gt;&amp;&#39;"
        );
        assert_eq!(form_value(b"pin=12+34&x=1", "pin").as_deref(), Some("12 34"));
        assert_eq!(form_value(b"x=1&pin=%31%32", "pin").as_deref(), Some("12"));
        assert_eq!(form_value(b"x=1", "pin"), None);
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0 MB");
    }

    #[test]
    fn share_takes_files_a_pin_and_a_bounded_time_and_refuses_the_rest() {
        let parsed = ShareArgs::parse(&args(&["a.txt", "--pin", "1234", "b.txt", "--minutes=5"]))
            .expect("parses");
        assert_eq!(
            parsed,
            ShareArgs {
                files: vec!["a.txt".into(), "b.txt".into()],
                pin: Some("1234".into()),
                pin_file: None,
                minutes: 5,
                checksum: false
            }
        );
        assert_eq!(ShareArgs::parse(&args(&["a"])).expect("parses").minutes, SHARE_MINUTES_DEFAULT);
        assert!(
            ShareArgs::parse(&args(&["a", "--pin", "--checksum"])).is_err(),
            "a flag is not the PIN"
        );
        assert!(ShareArgs::parse(&args(&["a", "--minutes", "0"])).is_err(), "no zero-minute share");
        assert!(
            ShareArgs::parse(&args(&["a", "--minutes", "100000"])).is_err(),
            "nor one past a day"
        );
        assert!(ShareArgs::parse(&args(&["a", "--minutes", "ten"])).is_err());
        assert!(ShareArgs::parse(&args(&["--pin", "1"])).is_err(), "no file, no share");
        assert!(
            ShareArgs::parse(&args(&["a", "--chekcsum"])).is_err(),
            "a mistyped option is named"
        );
        assert_eq!(
            ShareArgs::parse(&args(&["--", "--odd"])).map(|a| a.files).ok(),
            None,
            "check_options refuses an option-looking name before it could be a file"
        );
    }

    #[test]
    fn a_browser_and_a_client_download_exactly_what_was_shared() {
        let dir = scratch("serve");
        let server = server_with(dir.join("share.json"), "");
        let port = serving(Arc::clone(&server));

        // Nothing shared: refused, and the page says so.
        let (code, _, body) = http(port, "POST", &format!("{API}/prepare-download"), "");
        assert_eq!((code, json_of(&body)["message"].clone()), (403, json!("Rejected")));
        let (code, _, body) = http(port, "GET", "/", "");
        assert_eq!(code, 404);
        assert!(String::from_utf8_lossy(&body).contains("Nothing is shared"));
        assert_eq!(
            json_of(&http(port, "GET", &format!("{API}/info"), "").2)["download"],
            json!(false)
        );

        let big: Vec<u8> = (0..3 * CHUNK + 17).map(|i| (i % 251) as u8).collect();
        share_of(&dir, &[("<b>notes</b>.txt", b"hello"), ("big.bin", &big)], "", now_secs() + 60);
        assert_eq!(
            json_of(&http(port, "GET", &format!("{API}/info"), "").2)["download"],
            json!(true),
            "claimed while the share lasts"
        );

        // The protocol's way: the files in the share's order, and a session.
        let (code, _, body) = http(port, "POST", &format!("{API}/prepare-download"), "");
        assert_eq!(code, 200);
        let reply = json_of(&body);
        assert_eq!(reply["info"]["download"], json!(true));
        let session = reply["sessionId"].as_str().expect("a session").to_string();
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            text.find("id-0").expect("first") < text.find("id-1").expect("second"),
            "in order: {text}"
        );
        assert_eq!(reply["files"]["id-1"]["size"], json!(big.len()));

        let (code, head, bytes) =
            http(port, "GET", &format!("{API}/download?sessionId={session}&fileId=id-1"), "");
        assert_eq!(code, 200);
        assert_eq!(bytes, big, "every byte, across chunks");
        assert!(head.contains(&format!("Content-Length: {}", big.len())));
        assert!(head.contains("Content-Disposition: attachment; filename=\"big.bin\""), "{head}");

        let (code, _, bytes) =
            http(port, "GET", &format!("{API}/download?sessionId={session}&fileId=id-0"), "");
        assert_eq!((code, bytes), (200, b"hello".to_vec()));
        let (code, _, _) = http(
            port,
            "GET",
            &format!("{API}/download?sessionId={session}&fileId=../share.json"),
            "",
        );
        assert_eq!(code, 404, "a file id is a key, never a path");
        let (code, _, _) =
            http(port, "GET", &format!("{API}/download?sessionId=made-up&fileId=id-0"), "");
        assert_eq!(code, 403, "no session, no file");

        // The browser's way: a page whose links carry its session.
        let (code, head, body) = http(port, "GET", "/", "");
        assert_eq!(code, 200);
        let page = String::from_utf8_lossy(&body).into_owned();
        assert!(
            page.contains("&lt;b&gt;notes&lt;/b&gt;.txt") && !page.contains("<b>notes"),
            "escaped: {page}"
        );
        assert!(
            page.contains(&format!("{API}/download?sessionId={session}&amp;fileId=id-0")),
            "{page}"
        );
        assert!(head.contains("Content-Security-Policy: default-src 'none'"), "{head}");
        assert!(head.contains("text/html; charset=utf-8"));

        // Stopped: the session reaches nothing.
        fs::remove_file(dir.join("share.json")).expect("unshared");
        let (code, _, _) =
            http(port, "GET", &format!("{API}/download?sessionId={session}&fileId=id-0"), "");
        assert_eq!(code, 403, "a stopped share serves nothing");
    }

    #[test]
    fn a_share_with_a_pin_asks_for_it_and_locks_out_guessing() {
        let dir = scratch("serve-pin");
        let server = server_with(dir.join("share.json"), "");
        let port = serving(server);
        share_of(&dir, &[("a.txt", b"a")], "2468", now_secs() + 60);

        let prepare =
            |pin: &str| http(port, "POST", &format!("{API}/prepare-download?pin={pin}"), "");
        let (code, _, body) = http(port, "POST", &format!("{API}/prepare-download"), "");
        assert_eq!((code, json_of(&body)["message"].clone()), (401, json!("PIN required")));
        let (code, _, body) = http(port, "GET", "/", "");
        assert_eq!(code, 401);
        assert!(
            String::from_utf8_lossy(&body).contains("<form method=\"post\""),
            "a form, not the list"
        );
        let (code, _, body) = http(port, "POST", "/", "pin=2468");
        assert_eq!(code, 200);
        assert!(
            String::from_utf8_lossy(&body).contains("fileId=id-0"),
            "the right PIN opens the list"
        );
        assert_eq!(prepare("2468").0, 200);

        let (code, _, body) = prepare("0000");
        assert_eq!((code, json_of(&body)["message"].clone()), (401, json!("Invalid PIN")));
        for _ in 1..PIN_MAX_FAILS {
            let _ = prepare("0000");
        }
        assert_eq!(prepare("2468").0, 429, "locked out after five wrong");
        assert_eq!(http(port, "POST", "/", "pin=2468").0, 429, "and the page shares the lockout");
    }

    // ── peers over https ─────────────────────────────────────────────────────

    #[test]
    fn a_fingerprint_is_sixty_four_hex_digits_in_either_case() {
        let upper = Sha256::hex_of(b"a certificate").to_ascii_uppercase();
        let pin = Pin::parse(&upper).expect("a fingerprint");
        assert_eq!(pin.to_string(), upper, "written back as LocalSend writes one");
        assert_eq!(
            Pin::parse(&upper.to_ascii_lowercase()),
            Some(pin),
            "one certificate in either case"
        );
        assert_eq!(Pin::of(b"a certificate"), pin, "the SHA-256 of what it fingerprints");
        for text in ["", "abc", &upper[1..], &format!("{upper}0"), &format!(" {}", &upper[1..])] {
            assert_eq!(Pin::parse(text), None, "{text:?} names no certificate");
        }
        assert_eq!(Pin::parse(&"g".repeat(64)), None);
        assert_eq!(Pin::parse(&"é".repeat(32)), None, "64 bytes that are not 64 digits");
    }

    /// What a stand-in https peer saw.
    #[derive(Debug, Default)]
    struct Seen {
        /// Connections taken, and connections over.
        accepted: usize,
        finished: usize,
        /// The SHA-256 of each client certificate its verifier accepted.
        client_certs: Vec<String>,
        /// Bytes of request read from every connection, decrypted: none
        /// until a handshake holds.
        read: usize,
        requests: Vec<Asked>,
    }

    /// A request a stand-in https peer read.
    #[derive(Debug)]
    struct Asked {
        target: String,
        body: Vec<u8>,
        /// The SHA-256 of the client's certificate on its connection. A
        /// connection that resumes an earlier session is not shown the
        /// certificate again, and is not verified again, but carries it.
        certificate: Option<String>,
        /// The key exchange its handshake settled on.
        group: Option<rustls::NamedGroup>,
    }

    /// A LocalSend device with its encryption on, as far as the requests this
    /// program makes go: rustls, on a loopback port of its own, presenting a
    /// certificate rcgen made, asking every client for one, and answering each
    /// request on a connection of its own.
    struct TlsPeer {
        port: u16,
        /// The SHA-256 of the certificate it presents, as it would announce it.
        fingerprint: String,
        seen: Arc<Mutex<Seen>>,
    }

    impl TlsPeer {
        /// The peer as peers.json lists it, announcing `fingerprint`.
        fn listed(&self, fingerprint: &str) -> Value {
            json!({
                "alias": "stand-in", "fingerprint": fingerprint, "address": "127.0.0.1",
                "port": self.port, "protocol": "https",
            })
        }

        /// What it saw, once `count` connections are over.
        fn after(&self, count: usize) -> MutexGuard<'_, Seen> {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let seen = lock(&self.seen);
                if seen.finished >= count || Instant::now() > deadline {
                    return seen;
                }
                drop(seen);
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// LocalSend's rule for a client's certificate (client_cert_verifier.rs):
    /// one is required, and one that parses, is in date and is correctly
    /// self-signed is taken -- checked here by holding it to itself as its
    /// own authority, which webpki does all three of.
    #[derive(Debug)]
    struct AnySelfSigned {
        provider: Arc<rustls::crypto::CryptoProvider>,
        seen: Arc<Mutex<Seen>>,
    }

    impl rustls::server::danger::ClientCertVerifier for AnySelfSigned {
        fn client_auth_mandatory(&self) -> bool {
            true
        }

        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            now: UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            let mut itself = rustls::RootCertStore::empty();
            itself.add(end_entity.clone().into_owned())?;
            let verified = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(itself),
                Arc::clone(&self.provider),
            )
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?
            .verify_client_cert(end_entity, &[], now)?;
            lock(&self.seen).client_certs.push(Pin::of(end_entity).to_string());
            Ok(verified)
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let algorithms = &self.provider.signature_verification_algorithms;
            rustls::crypto::verify_tls12_signature(message, cert, dss, algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let algorithms = &self.provider.signature_verification_algorithms;
            rustls::crypto::verify_tls13_signature(message, cert, dss, algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider.signature_verification_algorithms.supported_schemes()
        }
    }

    fn key_der(key: &rcgen::KeyPair) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
    }

    /// The session whose upload the stand-in stops reading at the head.
    const STALLS: &str = "stalls";

    fn tls_peer() -> TlsPeer {
        let key = rcgen::KeyPair::generate().expect("a key");
        let cert = rcgen::CertificateParams::default().self_signed(&key).expect("a certificate");
        tls_peer_presenting(cert.der().clone(), key_der(&key))
    }

    /// A stand-in presenting `cert`, and signing its handshakes with `key`,
    /// which need not be the certificate's: through a resolver, since
    /// `with_single_cert` refuses a key that is not.
    fn tls_peer_presenting(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> TlsPeer {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let signing = provider.key_provider.load_private_key(key).expect("a signing key");
        let fingerprint = Pin::of(&cert).to_string();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let verifier = AnySelfSigned { provider: Arc::clone(&provider), seen: Arc::clone(&seen) };
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_client_cert_verifier(Arc::new(verifier))
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                rustls::sign::CertifiedKey::new(vec![cert], signing),
            )));
        let config = Arc::new(config);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let (shared, own) = (Arc::clone(&seen), fingerprint.clone());
        thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                lock(&shared).accepted += 1;
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
                if let Ok(server) = rustls::ServerConnection::new(Arc::clone(&config)) {
                    answer_over_tls(&mut StreamOwned::new(server, tcp), &shared, &own);
                }
                lock(&shared).finished += 1;
            }
        });
        TlsPeer { port, fingerprint, seen }
    }

    /// One request, read through the TLS -- so nothing of it is read unless
    /// the handshake holds -- and answered as LocalSend answers, with its
    /// rule for a claimed fingerprint: a prepare-upload whose sender claims
    /// one its certificate does not bear out is refused, 403 (v2.rs).
    fn answer_over_tls(
        tls: &mut StreamOwned<rustls::ServerConnection, TcpStream>,
        seen: &Mutex<Seen>,
        own: &str,
    ) {
        // More of the request, counted as it is read; false at its end, or
        // where the TLS failed, the handshake among it.
        fn more(
            tls: &mut StreamOwned<rustls::ServerConnection, TcpStream>,
            bytes: &mut Vec<u8>,
            seen: &Mutex<Seen>,
        ) -> bool {
            let mut chunk = [0u8; 16 * 1024];
            match tls.read(&mut chunk) {
                Ok(0) | Err(_) => false,
                Ok(n) => {
                    lock(seen).read += n;
                    bytes.extend_from_slice(&chunk[..n]);
                    true
                }
            }
        }

        let mut bytes = Vec::new();
        let head = loop {
            if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
            if !more(tls, &mut bytes, seen) {
                return;
            }
        };
        let text = String::from_utf8_lossy(&bytes[..head]).into_owned();
        let target = text.split(' ').nth(1).unwrap_or("").to_string();
        let length = text
            .split("\r\n")
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if target.contains(&format!("sessionId={STALLS}")) {
            thread::sleep(Duration::from_secs(20));
            return;
        }
        while bytes.len() < head + 4 + length {
            if !more(tls, &mut bytes, seen) {
                return;
            }
        }
        let body = bytes[head + 4..].to_vec();
        let presented = tls.conn.peer_certificates().and_then(|c| c.first()).map(|c| Pin::of(c));
        let certificate = presented.map(|pin| pin.to_string());
        let group = tls.conn.negotiated_key_exchange_group().map(|group| group.name());
        lock(seen).requests.push(Asked {
            target: target.clone(),
            body: body.clone(),
            certificate,
            group,
        });

        let path = target.split('?').next().unwrap_or("");
        let (code, reply) = if path == format!("{API}/register") {
            (200, json!({"alias": "stand-in", "version": "2.1", "fingerprint": own}).to_string())
        } else if path == format!("{API}/prepare-upload") {
            let offer: PrepareBody = serde_json::from_slice(&body).unwrap_or_default();
            let claim = offer.info.get("fingerprint").and_then(Value::as_str).unwrap_or("");
            let files = offer.files.unwrap_or_default();
            if presented.map(|cert| cert.to_string().eq_ignore_ascii_case(claim)) == Some(false) {
                (
                    403,
                    json!({"message": "Fingerprint does not match the client certificate"})
                        .to_string(),
                )
            } else {
                let mut tokens = Ordered::default();
                for (id, _) in files.iter() {
                    tokens.push(id.clone(), json!(format!("token-{id}")));
                }
                let reply = SessionReply { session_id: "session-1", files: &tokens };
                (200, serde_json::to_string(&reply).unwrap_or_default())
            }
        } else if path == format!("{API}/upload") || path == format!("{API}/cancel") {
            (200, String::new())
        } else {
            (404, String::new())
        };
        let answer = format!(
            "HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{reply}",
            reason(code),
            reply.len()
        );
        let _ = tls.write_all(answer.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
    }

    /// This device's info, as register_with posts it.
    fn this_device() -> Vec<u8> {
        serde_json::to_vec(&device_info(DEFAULT_PORT)).expect("this device's info")
    }

    /// The peer as `send` and `cancel` reach it, listed with `fingerprint`.
    fn reaching(peer: &TlsPeer, fingerprint: &str) -> (Target, ureq::Agent) {
        let target = Target::of(&peer.listed(fingerprint)).expect("a peer that can be reached");
        let agent = target.agent(Limits::Whole(Duration::from_secs(10))).expect("an agent for it");
        (target, agent)
    }

    #[test]
    fn an_https_peer_with_the_certificate_it_announced_is_reached_with_this_machines() {
        let peer = tls_peer();
        let (target, agent) = reaching(&peer, &peer.fingerprint);
        assert!(target.base.starts_with("https://127.0.0.1:"), "{}", target.base);
        let reply = register_with(&agent, &target.base, &this_device()).expect("registered");
        assert_eq!(reply["fingerprint"], json!(peer.fingerprint), "the answer is the peer's");

        let seen = peer.after(1);
        let ours = &identity().expect("this machine's certificate").fingerprint;
        assert_eq!(
            seen.client_certs.as_slice(),
            std::slice::from_ref(ours),
            "the peer was shown this machine's certificate, and verified it"
        );
        assert_eq!(seen.requests.len(), 1);
        assert_eq!(seen.requests[0].target, format!("{API}/register"));
        assert_eq!(seen.requests[0].certificate.as_ref(), Some(ours));
        // aws-lc-rs's first offer, which a peer whose TLS has it takes: a
        // hybrid of X25519 and ML-KEM-768, so a recording of the transfer is
        // not opened by a key exchange broken later.
        assert_eq!(seen.requests[0].group, Some(rustls::NamedGroup::X25519MLKEM768));
    }

    #[test]
    fn an_https_peer_is_offered_the_hybrid_post_quantum_key_exchange_first() {
        let config = pinned_tls(Pin::of(b"a peer")).expect("a configuration for it");
        let offered: Vec<_> = config.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(offered.first(), Some(&rustls::NamedGroup::X25519MLKEM768), "{offered:?}");
    }

    #[test]
    fn a_peer_with_another_certificate_is_refused_before_a_byte_of_the_request() {
        let peer = tls_peer();
        let announced = Pin::of(b"the certificate the peer announced").to_string();
        let (target, agent) = reaching(&peer, &announced);
        let error = register_with(&agent, &target.base, &this_device())
            .expect_err("a certificate that is not the one announced")
            .to_string();
        assert!(error.starts_with("certificate mismatch:"), "said as what it is: {error}");
        assert!(error.contains(&announced) && error.contains(&peer.fingerprint), "{error}");

        let seen = peer.after(1);
        assert_eq!(seen.accepted, 1, "the peer was dialled");
        assert_eq!((seen.read, seen.requests.len()), (0, 0), "and read nothing of the request");
        assert!(seen.client_certs.is_empty(), "nor was shown this machine's certificate");
    }

    #[test]
    fn a_fingerprint_announced_in_lower_case_holds_the_peer_to_the_same_certificate() {
        let peer = tls_peer();
        let (target, agent) = reaching(&peer, &peer.fingerprint.to_ascii_lowercase());
        assert_eq!(target.pin, Pin::parse(&peer.fingerprint));
        register_with(&agent, &target.base, &this_device()).expect("reached");
        assert_eq!(peer.after(1).requests.len(), 1);
    }

    #[test]
    fn an_https_peer_with_no_fingerprint_to_hold_it_to_is_refused_before_it_is_dialled() {
        let peer = tls_peer();
        let short = "a".repeat(63);
        let unheard = Pin::of(b"x").to_string().replace('A', "G");
        for fingerprint in ["", "not a fingerprint", short.as_str(), unheard.as_str()] {
            let refused = Target::of(&peer.listed(fingerprint));
            assert_eq!(refused, Err(Unreachable::Fingerprint), "{fingerprint:?}");
        }
        let mut unannounced = peer.listed("");
        unannounced.as_object_mut().expect("an object").remove("fingerprint");
        assert_eq!(Target::of(&unannounced), Err(Unreachable::Fingerprint));
        assert_eq!(lock(&peer.seen).accepted, 0, "nothing was dialled");

        // Plain http has nothing to check, and is reached as it always was.
        let mut plain = peer.listed("");
        plain["protocol"] = json!("http");
        assert_eq!(Target::of(&plain).map(|t| t.pin), Ok(None));
    }

    #[test]
    fn an_https_announcement_is_answered_by_its_scheme_held_to_its_fingerprint() {
        let peer = tls_peer();
        // Naming an address of its own, which the answer never goes to.
        let message = json!({
            "alias": "stand-in", "fingerprint": peer.fingerprint, "port": peer.port,
            "protocol": "https", "address": "203.0.113.9", "announce": true,
        });
        let answering = announcer("127.0.0.1", &message);
        assert_eq!(
            Target::of(&answering),
            Ok(Target {
                base: format!("https://127.0.0.1:{}{API}", peer.port),
                pin: Pin::parse(&peer.fingerprint),
            })
        );

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        reply(&socket, &answering, &device_info(DEFAULT_PORT));
        let seen = peer.after(1);
        let ours = identity().expect("this machine's certificate").fingerprint.clone();
        assert_eq!(seen.requests.len(), 1, "registered over https");
        assert_eq!(seen.requests[0].target, format!("{API}/register"));
        assert_eq!(seen.requests[0].certificate, Some(ours));
    }

    #[test]
    fn an_agent_made_for_plain_http_never_reaches_an_https_address() {
        let peer = tls_peer();
        let error = peer_agent(Limits::Whole(Duration::from_secs(10)), None)
            .post(format!("https://127.0.0.1:{}{API}/register", peer.port))
            .send(&b"{}"[..])
            .expect_err("refused");
        assert!(matches!(error, ureq::Error::Tls(_)), "{error}");
        let seen = peer.after(1);
        assert_eq!((seen.read, seen.requests.len()), (0, 0), "nothing of a request was written");
    }

    #[test]
    fn a_peer_presenting_the_announced_certificate_without_its_key_is_refused() {
        // A certificate is public: anyone who dialled the peer holds a copy.
        // What tells the peer from a device that copied it is the
        // handshake's signature, which only the certificate's key can make.
        let key = rcgen::KeyPair::generate().expect("a key");
        let genuine = rcgen::CertificateParams::default().self_signed(&key).expect("a certificate");
        let other = rcgen::KeyPair::generate().expect("another key");
        let impostor = tls_peer_presenting(genuine.der().clone(), key_der(&other));
        let (target, agent) = reaching(&impostor, &Pin::of(genuine.der()).to_string());
        let error = register_with(&agent, &target.base, &this_device())
            .expect_err("a handshake signed with another key");
        let seen = impostor.after(1);
        assert_eq!((seen.read, seen.requests.len()), (0, 0), "nothing was sent: {error}");
    }

    #[test]
    fn a_send_reaches_an_https_peer_claiming_the_certificate_it_presents() {
        let peer = tls_peer();
        let (target, agent) = reaching(&peer, &peer.fingerprint);
        let mut files = Ordered::default();
        files.push(
            "file-1".into(),
            json!({"id": "file-1", "fileName": "note.txt", "size": 5, "fileType": "text/plain"}),
        );
        let offer = |info: &DeviceInfo| {
            serde_json::to_vec(&PrepareRequest { info, files: &files }).expect("a body")
        };

        // This device as it announces itself, claimed over a certificate
        // with another fingerprint: refused, as LocalSend refuses it.
        let error = prepare_upload(&agent, &target.base, &offer(&device_info(DEFAULT_PORT)), None)
            .expect_err("a claim the certificate does not bear out");
        assert!(matches!(error, PeerError::Request(ureq::Error::StatusCode(403))), "{error}");

        // As `send` names it to an https peer: by the certificate.
        let info = sender_info(&target).expect("this device, as an https peer reads it");
        let ours = identity().expect("this machine's certificate").fingerprint.clone();
        assert_eq!(info.fingerprint, ours);
        let session = prepare_upload(&agent, &target.base, &offer(&info), Some("1234"))
            .expect("accepted")
            .expect("a session");
        let id = session.session_id.as_str().expect("a session id").to_string();
        let files = session.files.expect("files accepted");
        let token = files.get("file-1").and_then(Value::as_str).expect("a token");
        upload_file(&agent, &target.base, &id, "file-1", token, 5, &mut &b"hello"[..])
            .expect("uploaded");
        cancel_session(&agent, &target.base, &id).expect("cancelled");

        let seen = peer.after(4);
        let asked: Vec<&str> = seen.requests.iter().map(|asked| asked.target.as_str()).collect();
        assert_eq!(asked.len(), 4, "{asked:?}");
        assert_eq!(asked[1], format!("{API}/prepare-upload?pin=1234"));
        assert_eq!(asked[2], format!("{API}/upload?sessionId={id}&fileId=file-1&token={token}"));
        assert_eq!(asked[3], format!("{API}/cancel?sessionId={id}"));
        assert_eq!(seen.requests[2].body, b"hello", "the file, through the TLS");
        assert!(
            seen.requests.iter().all(|asked| asked.certificate.as_ref() == Some(&ours)),
            "every request on a connection with this machine's certificate: {:?}",
            seen.requests
        );
        assert!(!seen.client_certs.is_empty(), "which the peer verified");
        assert!(seen.client_certs.iter().all(|cert| *cert == ours), "{:?}", seen.client_certs);
    }
}
