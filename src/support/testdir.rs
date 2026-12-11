//! A directory for a test, under the system's temporary directory, that goes
//! when the test is done with it.
//!
//! JayOS's `rust/crates/jayos-core/src/testdir.rs`, the header aside, where
//! the tests made theirs with `std::env::temp_dir().join(...)`, named by the
//! process's id, and removed one only where the same path came round again,
//! which a new process's id never does: a `cargo test` here left ten
//! directories behind at every run. `TestDir` removes its directory when it
//! is dropped, at the end of the test that holds it or as that test unwinds
//! from a failed assertion, and stands in for the path it holds wherever a
//! `&Path` is taken.

use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A directory under the temporary directory, removed with everything in it
/// when this is dropped.
#[derive(Debug)]
pub struct TestDir {
    path: PathBuf,
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

impl TestDir {
    /// `<temp>/<prefix>-<pid>-<n>`, made empty: `n` counts up in this
    /// process, since cargo runs a binary's tests on many threads of one
    /// process, where the id alone names one directory for all of them.
    pub fn new(prefix: &str) -> TestDir {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        TestDir::at(std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id())))
    }

    /// `<temp>/<prefix>-<pid>-<name>`, made empty: for a test that names its
    /// own, where a name tells a reader which test a directory left by a
    /// killed run was.
    pub fn named(prefix: &str, name: &str) -> TestDir {
        TestDir::at(std::env::temp_dir().join(format!("{prefix}-{}-{name}", std::process::id())))
    }

    fn at(path: PathBuf) -> TestDir {
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("a test directory under the temporary directory");
        TestDir { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Deref for TestDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn made_empty_and_gone_when_dropped() {
        let path = {
            let dir = TestDir::new("qs-core-testdir");
            fs::write(dir.join("a"), "a").unwrap();
            fs::create_dir_all(dir.join("b/c")).unwrap();
            fs::write(dir.join("b/c/d"), "d").unwrap();
            assert!(dir.path().is_dir());
            dir.path().to_path_buf()
        };
        assert!(!path.exists(), "{} outlived its TestDir", path.display());
    }

    #[test]
    fn two_in_one_process_are_two_directories() {
        let a = TestDir::new("qs-core-testdir");
        let b = TestDir::new("qs-core-testdir");
        assert_ne!(a.path(), b.path());
        assert!(a.is_dir() && b.is_dir());
    }

    #[test]
    fn a_named_one_starts_empty_over_a_left_one() {
        let stale =
            std::env::temp_dir().join(format!("qs-core-testdir-{}-stale", std::process::id()));
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("left"), "x").unwrap();
        let dir = TestDir::named("qs-core-testdir", "stale");
        assert_eq!(dir.path(), stale);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn gone_after_a_test_that_panics() {
        let path = std::sync::Mutex::new(PathBuf::new());
        let caught = std::panic::catch_unwind(|| {
            let dir = TestDir::new("qs-core-testdir");
            *path.lock().unwrap() = dir.path().to_path_buf();
            panic!("an assertion failing");
        });
        assert!(caught.is_err());
        assert!(!path.lock().unwrap().exists());
    }
}
