//! Paths, output, the command line, the files it keeps, the kernel files it
//! reads, the clock and SHA-256, for jayos-localsend.
//!
//! WHY A COPY AND NOT A DEPENDENCY
//!
//! `cli`, `emit`, `paths`, `store` and `sysfs` are JayOS's
//! `rust/crates/jayos-core/src/{cli,emit,paths,store,sysfs}.rs`, `sha256` is
//! its `rust/crates/jayos-net/src/sha256.rs`, and `now_unix` below is
//! jayos-core's `lib.rs`'s, all at JayOS commit abfe1c6b, copied whole with
//! their tests when the LocalSend command moved out of that tree into this
//! repository. `testdir`, the tests' directory that goes when the test is done,
//! is jayos-core's `testdir.rs` from JayOS commit 006360d8, its header
//! this repository's own. A git dependency on JayOS's workspace would make this
//! repository's build depend on the one it moved out of -- the coupling the
//! move exists to remove -- and jayos-todoist, the package Todoist's command
//! moved into from the same crate, made the same choice for the same reason,
//! as the packages before it did. A crate of JayOS's published for the others
//! to share would be the same coupling, made permanent: a release here would
//! wait on a release there.
//!
//! Whole files, though the program calls a few functions of `store` and one of
//! `sysfs`: a copy that is the file it came from is one a diff against that
//! file checks, where a copy cut down to what is called today is one nobody
//! can hold to anything.
//!
//! `paths` matters most: the files under `$XDG_RUNTIME_DIR/quickshell/
//! localsend` that JayOS's island watches and writes, and the shell's
//! `settings.json`, whose `localsendDir` and `localsendPin` keys the command
//! reads, have to be where JayOS's Paths.qml and paths.sh put them, so the
//! copy keeps JayOS's resolution order exactly rather than a simplified one
//! that would agree on most machines. A runtime directory a session's
//! `QS_RUN_LOCALSEND` names, or a settings file the shell wrote under
//! `QS_SHELL_DIR`, or under the root a running shell published, is the one
//! used here too.
//!
//! `sha256` stays the hand-written page it was in JayOS rather than becoming
//! a crate: the program's dependencies are then the ones it was built with
//! there, and the published vectors its tests check are what makes it
//! trustworthy, not who wrote it. Its own header says why it was written
//! rather than taken from `sha2` in the first place.
//!
//! The edits are two module paths -- `crate::emit` in `cli`, and a doc link
//! in `emit` -- since the modules sit under `support` here. They are the same
//! two jayos-todoist's copies carry, and `cli` and `emit` are byte for byte
//! that repository's `src/support/{cli,emit}.rs`, as `paths` was until the
//! fix below. `sysfs` and `sha256` needed none, and are byte for byte
//! JayOS's.
//!
//! `store` carries two fixes of its own. `write_atomic` makes its temporary
//! with O_EXCL, after taking away whatever stood at its name, and with mode
//! 0600, where JayOS's opened that name with `File::create`, following a
//! link planted there and leaving the file as the umask said; and it makes a
//! directory it has to -- the runtime directory, taken away under a running
//! daemon -- 0700, where JayOS's made it as the umask said. Its tests,
//! `writes_through_no_link_and_keeps_the_file_to_its_owner` and
//! `a_directory_it_has_to_make_is_its_owners_alone`, are this copy's.
//!
//! `paths` carries one: `widget_dir` makes a missing directory, and each
//! parent made with it, 0700, where JayOS's makes them as the umask says,
//! since the program refuses a runtime directory other accounts may write
//! and so has to make one they may not. `layout_follows_the_environment`
//! holds it here.
//!
//! A fix to one copy is a fix to one copy: a change to any of these files in
//! JayOS is carried here by hand, diffed from the commit above.

pub mod cli;
pub mod emit;
pub mod paths;
pub mod sha256;
pub mod store;
pub mod sysfs;
pub mod testdir;

/// Seconds since the Unix epoch.
///
/// Here rather than in each binary because three of the Python scripts used
/// `time.time()` and one used `datetime.now().timestamp()`, and the second is
/// affected by the local timezone in a way the first is not.
pub fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        // Before 1970 means the clock is badly wrong. Zero is a defensible
        // answer -- every "how long ago" calculation then reports a very long
        // time, which is the safe direction for a cache.
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // jayos-core had no test of `now_unix`, and nothing in JayOS named it in
    // one. The two things the state files depend on are held here, where it
    // now lives: it is the wall clock in whole seconds, not zero, and it does
    // not run backwards between two reads -- JayOS's island compares
    // state.json's `updated` against its own clock with a five minute window,
    // so a clock read as zero would make every transfer look stale and be
    // cleared unseen.
    #[test]
    fn the_clock_is_the_wall_clock_in_seconds() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let before = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
        let read = now_unix();
        let after = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
        assert!(read > 0, "a clock this program reads as zero says every state is stale");
        assert!((before as i64..=after as i64).contains(&read), "{before} <= {read} <= {after}");
        assert!(now_unix() >= read, "a second read is not earlier than the first");
    }
}
