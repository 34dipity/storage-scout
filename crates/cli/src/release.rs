use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};

use serde::Serialize;
use sha2::{Digest, Sha256};
use storage_scout_core::candidate::Identity;
use storage_scout_core::gate::Shape;
use storage_scout_core::location::Location;
use storage_scout_core::ownership::{
    OwnerLock, RELEASE_RECORD_BYTES, ReleaseEvidence, ReleaseRecord,
};

use crate::{SCHEMA_VERSION, busy, host, ingress, platform, store};

const READ_BLOCK: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseReceipt {
    pub schema_version: u32,
    pub command: &'static str,
    pub location: Location,
    pub monitor_pid: u32,
}

struct Snapshot {
    record: ReleaseRecord,
    directories: Vec<PathBuf>,
}

fn hash_file(path: &Path, hash: &mut Sha256) -> io::Result<()> {
    let mut file = platform::open_regular(path)?;
    let mut bytes = vec![0; READ_BLOCK];
    loop {
        let read = file.read(&mut bytes)?;
        if read == 0 {
            return Ok(());
        }
        hash.update(
            bytes
                .get(..read)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?,
        );
    }
}

fn hash_write_count(path: &Path, hash: &mut Sha256) -> io::Result<()> {
    if let Some(count) = platform::write_count(path)? {
        hash.update(count.to_le_bytes());
    }
    Ok(())
}

fn snapshot(root: &Path) -> io::Result<Snapshot> {
    let identity = platform::identity(root)?;
    let mut hash = Sha256::new();
    let mut directories = Vec::new();
    let mut links: BTreeMap<Identity, (u32, u32)> = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let id = platform::identity(&directory)?;
        if id.volume != identity.volume {
            return Err(io::Error::other("a checkout crosses a filesystem boundary"));
        }
        hash.update(id.file.to_le_bytes());
        directories.push(directory.clone());
        let mut entries = fs::read_dir(&directory)?.collect::<Result<Vec<_>, _>>()?;
        hash_write_count(&directory, &mut hash)?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let relative = path.strip_prefix(root).map_err(io::Error::other)?;
            hash.update(relative.as_os_str().as_encoded_bytes());
            hash.update([0]);
            let metadata = fs::symlink_metadata(&path)?;
            match platform::shape(&metadata) {
                Shape::Directory => {
                    hash.update(b"directory\0");
                    pending.push(path);
                },
                Shape::Link => {
                    hash.update(b"link\0");
                    hash.update(fs::read_link(&path)?.as_os_str().as_encoded_bytes());
                },
                Shape::File => {
                    let measured = platform::file_measure(&path)?;
                    hash.update(b"file\0");
                    hash.update(measured.identity.file.to_le_bytes());
                    hash.update(metadata.len().to_le_bytes());
                    hash.update(platform::mode(&metadata).to_le_bytes());
                    hash_file(&path, &mut hash)?;
                    hash_write_count(&path, &mut hash)?;
                    links
                        .entry(measured.identity)
                        .and_modify(|stock| {
                            stock.0 = stock.0.max(measured.links);
                            stock.1 = stock.1.saturating_add(1);
                        })
                        .or_insert((measured.links, 1));
                },
                Shape::Other => {
                    return Err(io::Error::other(
                        "a checkout contains an unsupported filesystem entry",
                    ));
                },
            }
        }
    }
    if links.values().any(|(expected, seen)| seen < expected) {
        return Err(io::Error::other(
            "a checkout has hard links outside its monitored tree",
        ));
    }
    Ok(Snapshot {
        record: ReleaseRecord {
            identity,
            digest: hash.finalize().into(),
        },
        directories,
    })
}

fn writers(root: &Path) -> OwnerLock {
    match busy::survey(root) {
        Ok(survey) => match busy::probe(&survey.locks) {
            Ok(()) => OwnerLock::Free,
            Err(_) => OwnerLock::Held,
        },
        Err(_) => OwnerLock::Unreadable,
    }
}

fn bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    match File::open(path).and_then(|file| file.take(limit).read_to_end(&mut bytes)) {
        Ok(_) => Some(bytes),
        Err(_) => None,
    }
}

pub(crate) fn evidence(root: &Path, state: &Path) -> Option<ReleaseEvidence> {
    const ENDPOINT_LIMIT: u64 = 8193;
    let record_limit = match u64::try_from(RELEASE_RECORD_BYTES) {
        Ok(length) => length.saturating_add(1),
        Err(_) => return None,
    };
    let (record_path, lock_path, endpoint) = store::release_paths(state, root);
    if busy::owner_lock(&lock_path) != busy::LockProbe::Held {
        return None;
    }
    let record = ingress::release(&bounded(&record_path, record_limit)?)?;
    let endpoint = ingress::release_endpoint(&bounded(&endpoint, ENDPOINT_LIMIT)?)?;
    let reply = match platform::release_socket::query(&endpoint) {
        Ok(reply) => reply,
        Err(_) => return None,
    };
    let observed = ingress::release(&reply)?;
    if busy::owner_lock(&lock_path) != busy::LockProbe::Held {
        return None;
    }
    Some(witness(record, observed, writers(root)))
}

const fn witness(
    record: ReleaseRecord,
    observed: ReleaseRecord,
    writers: OwnerLock,
) -> ReleaseEvidence {
    ReleaseEvidence {
        recorded_identity: record.identity,
        identity: observed.identity,
        recorded_digest: record.digest,
        digest: observed.digest,
        monitor: OwnerLock::Held,
        writers,
    }
}

#[derive(Debug)]
enum Phase {
    Preparing,
    Released,
    Revoked,
}

#[derive(Debug)]
struct LeaseState {
    phase: Phase,
    record: store::ReleaseFile,
}

impl LeaseState {
    fn revoke(&mut self) -> io::Result<()> {
        self.phase = Phase::Revoked;
        self.record.invalidate()
    }

    fn notice(&mut self) -> bool {
        match self.phase {
            Phase::Revoked => false,
            Phase::Preparing => true,
            Phase::Released => {
                if !platform::COUNTS_WRITES {
                    let _revoked = self.revoke();
                }
                true
            },
        }
    }
}

#[derive(Debug)]
#[must_use]
pub struct CheckoutRelease {
    worker: Option<std::thread::JoinHandle<io::Result<()>>>,
    wake: platform::release_socket::Wake,
    state: Arc<Mutex<LeaseState>>,
    receipt: ReleaseReceipt,
}

fn joined(worker: std::thread::JoinHandle<io::Result<()>>) -> io::Result<()> {
    match worker.join() {
        Ok(result) => result,
        Err(_) => Err(io::Error::other("the checkout release monitor failed")),
    }
}

impl CheckoutRelease {
    #[must_use]
    pub const fn receipt(&self) -> &ReleaseReceipt {
        &self.receipt
    }

    pub fn wait(mut self) -> io::Result<()> {
        match self.worker.take() {
            Some(worker) => joined(worker),
            None => Ok(()),
        }
    }
}

impl Drop for CheckoutRelease {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            if let Ok(mut state) = self.state.lock() {
                let _revoked = state.revoke();
            }
            let _stopped = self.wake.send();
            let _joined = joined(worker);
        }
    }
}

const fn source_change(change: &platform::Change) -> bool {
    match change {
        platform::Change::Entry { .. } | platform::Change::Lost => true,
        platform::Change::Wake => false,
        #[cfg(target_os = "macos")]
        platform::Change::Checkpoint(_) => false,
    }
}

fn observer(
    lease: &Arc<Mutex<LeaseState>>,
    wake: platform::release_socket::Wake,
) -> Box<dyn Fn(platform::Change) + Send + Sync> {
    let lease = Arc::downgrade(lease);
    Box::new(move |change| {
        if source_change(&change)
            && let Some(lease) = lease.upgrade()
        {
            if let Ok(mut locked) = lease.lock()
                && !locked.notice()
            {
                return;
            }
            let _stopped = wake.send();
        }
    })
}

fn barrier(watcher: &platform::Watcher) -> io::Result<()> {
    if platform::COUNTS_WRITES {
        return Ok(());
    }
    watcher.barrier()
}

fn prepare(
    root: &Path,
    state_dir: &Path,
    endpoint: &Path,
    wake: platform::release_socket::Wake,
) -> io::Result<(platform::Watcher, Arc<Mutex<LeaseState>>, ReleaseRecord)> {
    if writers(root) != OwnerLock::Free {
        return Err(io::Error::from(io::ErrorKind::WouldBlock));
    }
    let lease = Arc::new(Mutex::new(LeaseState {
        phase: Phase::Preparing,
        record: store::ReleaseFile::begin(state_dir, root)?,
    }));
    let watcher = platform::Watcher::release(&[root.to_path_buf()], observer(&lease, wake))?;
    let before = snapshot(root)?;
    let paths = before
        .directories
        .iter()
        .map(PathBuf::as_path)
        .collect::<Vec<_>>();
    if watcher.watch(&paths)? != platform::Coverage::Complete {
        return Err(io::Error::other(
            "release requires complete filesystem event coverage",
        ));
    }
    barrier(&watcher)?;
    let after = snapshot(root)?;
    {
        let mut locked = lease
            .lock()
            .map_err(|_poisoned| io::Error::other("the release monitor lost its state"))?;
        if before.record != after.record {
            return Err(io::Error::other(
                "the checkout changed while recording its release",
            ));
        }
        if writers(root) != OwnerLock::Free {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        locked.record.record(after.record, endpoint)?;
        locked.phase = Phase::Released;
    }
    Ok((watcher, lease, after.record))
}

fn locked(state: &Mutex<LeaseState>) -> io::Result<MutexGuard<'_, LeaseState>> {
    state
        .lock()
        .map_err(|_poisoned| io::Error::other("the release monitor lost its state"))
}

fn review(
    root: &Path,
    state: &Mutex<LeaseState>,
    recorded: ReleaseRecord,
) -> io::Result<Option<ReleaseRecord>> {
    if !matches!(locked(state)?.phase, Phase::Released) {
        return Ok(None);
    }
    let current = match snapshot(root) {
        Ok(found) => Some(found.record),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let mut lease = locked(state)?;
    if !matches!(lease.phase, Phase::Released) {
        return Ok(None);
    }
    if current != Some(recorded) {
        lease.revoke()?;
        return Ok(None);
    }
    drop(lease);
    Ok(current)
}

fn serve(
    listener: &platform::release_socket::Listener,
    root: &Path,
    watcher: &platform::Watcher,
    state: &Mutex<LeaseState>,
    recorded: ReleaseRecord,
) -> io::Result<()> {
    loop {
        let Some(peer) = listener.accept()? else {
            match review(root, state, recorded)? {
                Some(_) => continue,
                None => return Ok(()),
            }
        };
        let request = loop {
            match peer.request() {
                Ok(Some(byte)) => break ingress::release_request(byte),
                Ok(None) if review(root, state, recorded)?.is_some() => {},
                Ok(None) => return Ok(()),
                Err(_) => break None,
            }
        };
        match request {
            None => continue,
            Some(ingress::ReleaseRequest::Stop) => return Ok(()),
            Some(ingress::ReleaseRequest::Check) => {},
        }
        barrier(watcher)?;
        let Some(current) = review(root, state, recorded)? else {
            return Ok(());
        };
        let evidence = witness(recorded, current, writers(root));
        let lease = locked(state)?;
        if !matches!(lease.phase, Phase::Released) {
            return Ok(());
        }
        if evidence.settlement() == storage_scout_core::ownership::Settlement::Released {
            let _replied = peer.reply(&recorded.encode());
        }
        drop(lease);
    }
}

pub(crate) fn release(root: &Path, state: &Path) -> io::Result<CheckoutRelease> {
    if platform::shape(&fs::symlink_metadata(root)?) != Shape::Directory {
        return Err(io::Error::other(
            "release requires a real checkout directory",
        ));
    }
    let root = fs::canonicalize(root)?;
    if !matches!(
        platform::shape(&fs::symlink_metadata(root.join(".git"))?),
        Shape::File | Shape::Directory
    ) {
        return Err(io::Error::other("release requires a Git checkout"));
    }
    if std::path::absolute(state)?.starts_with(&root) {
        return Err(io::Error::other(
            "release records must live outside the checkout",
        ));
    }
    let location = host::locate(&root).map_err(io::Error::other)?;
    let state = state.to_path_buf();
    let (ready, receive) = mpsc::sync_channel(1);
    let worker = std::thread::Builder::new()
        .name("storage-scout-release".into())
        .spawn(move || {
            let listener = platform::release_socket::Listener::bind(&state)?;
            let wake = listener.waker();
            let (watcher, lease, record) =
                prepare(&root, &state, &listener.endpoint(), wake.clone())?;
            ready
                .send((
                    wake,
                    Arc::clone(&lease),
                    ReleaseReceipt {
                        schema_version: SCHEMA_VERSION,
                        command: "release",
                        location,
                        monitor_pid: std::process::id(),
                    },
                ))
                .map_err(io::Error::other)?;
            serve(&listener, &root, &watcher, &lease, record)
        })?;
    let (wake, lease, receipt) = match receive.recv() {
        Ok(receipt) => receipt,
        Err(_) => {
            joined(worker)?;
            return Err(io::Error::other(
                "the monitor stopped before recording the release",
            ));
        },
    };
    Ok(CheckoutRelease {
        worker: Some(worker),
        wake,
        state: lease,
        receipt,
    })
}

pub(crate) fn detached(checkout: &Path) -> io::Result<ReleaseReceipt> {
    let root = fs::canonicalize(checkout)?;
    let pid = platform::spawn::release_monitor(
        &std::env::current_exe()?,
        &root,
        &std::env::current_dir()?,
    )?;
    Ok(ReleaseReceipt {
        schema_version: SCHEMA_VERSION,
        command: "release",
        location: host::locate(&root).map_err(io::Error::other)?,
        monitor_pid: pid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restored_write_changes_the_record_where_the_platform_counts_writes() {
        let temp = testkit::tempdir("release-restored");
        let file = temp.path().join("lib.rs");
        testkit::write_bytes(&file, b"pub fn one() {}\n");
        let before = snapshot(temp.path()).unwrap().record;
        assert_eq!(snapshot(temp.path()).unwrap().record, before);
        testkit::write_bytes(&file, b"pub fn changed() {}\n");
        testkit::write_bytes(&file, b"pub fn one() {}\n");
        let noticed = snapshot(temp.path()).unwrap().record != before;
        let counted = platform::write_count(&file).unwrap().is_some();
        assert_eq!(noticed, counted);
    }

    #[test]
    fn a_removed_file_changes_the_record_where_the_platform_counts_writes() {
        let temp = testkit::tempdir("release-removed");
        testkit::write_bytes(&temp.path().join("lib.rs"), b"pub fn one() {}\n");
        let before = snapshot(temp.path()).unwrap().record;
        let passing = temp.path().join("passing.rs");
        testkit::write_bytes(&passing, b"pub fn two() {}\n");
        testkit::remove_file(&passing);
        let noticed = snapshot(temp.path()).unwrap().record != before;
        let counted = platform::write_count(temp.path()).unwrap().is_some();
        assert_eq!(noticed, counted);
    }

    #[test]
    fn a_new_file_mode_changes_the_record() {
        let temp = testkit::tempdir("release-mode");
        let file = temp.path().join("run.sh");
        testkit::write_bytes(&file, b"#!/bin/sh\n");
        let before = snapshot(temp.path()).unwrap().record;
        if testkit::executable(&file)
            .or_decline("an executable file")
            .is_none()
        {
            return;
        }
        assert_ne!(snapshot(temp.path()).unwrap().record, before);
    }

    #[test]
    fn a_checkout_is_free_for_its_next_release_before_the_observer_of_the_last_one_drops() {
        if !testkit::native_checkout_events() {
            testkit::decline("native checkout release events");
            return;
        }
        let temp = testkit::tempdir("release-observer");
        let root = temp.path().join("work");
        let state = temp.path().join("state");
        let listener = platform::release_socket::Listener::bind(&state).unwrap();
        let ended = Arc::new(Mutex::new(LeaseState {
            phase: Phase::Released,
            record: store::ReleaseFile::begin(&state, &root).unwrap(),
        }));
        let observer = observer(&ended, listener.waker());
        drop(ended);
        let next = store::ReleaseFile::begin(&state, &root);
        assert_eq!(next.map(drop).map_err(|error| error.kind()), Ok(()));
        observer(platform::Change::Lost);
    }

    #[test]
    fn an_event_alone_revokes_a_release_only_where_no_count_notices_a_write() {
        if !testkit::native_checkout_events() {
            testkit::decline("native checkout release events");
            return;
        }
        let temp = testkit::tempdir("release-event");
        let root = temp.path().join("work");
        let state = temp.path().join("state");
        testkit::make_dir(&root);
        let listener = platform::release_socket::Listener::bind(&state).unwrap();
        let lease = Arc::new(Mutex::new(LeaseState {
            phase: Phase::Released,
            record: store::ReleaseFile::begin(&state, &root).unwrap(),
        }));
        observer(&lease, listener.waker())(platform::Change::Lost);
        let revoked = matches!(lease.lock().unwrap().phase, Phase::Revoked);
        let counted = platform::write_count(&root).unwrap().is_some();
        assert_eq!(revoked, !counted);
        assert!(listener.accept().unwrap().is_none());
    }

    #[test]
    fn an_event_calls_for_a_reading_until_the_release_is_over() {
        let temp = testkit::tempdir("release-notice");
        let mut lease = LeaseState {
            phase: Phase::Preparing,
            record: store::ReleaseFile::begin(temp.path(), temp.path()).unwrap(),
        };
        let called = [Phase::Preparing, Phase::Released, Phase::Revoked].map(|phase| {
            lease.phase = phase;
            lease.notice()
        });
        assert_eq!(called, [true, true, false]);
    }

    #[test]
    fn a_waiting_client_comes_before_a_wake() {
        if !testkit::native_checkout_events() {
            testkit::decline("native checkout release events");
            return;
        }
        let temp = testkit::tempdir("turn");
        let listener = platform::release_socket::Listener::bind(temp.path()).unwrap();
        let _client = testkit::idle_local_client(&listener.endpoint()).unwrap();
        listener.waker().send().unwrap();
        let served = [(); 2].map(|()| listener.accept().unwrap().is_some());
        assert_eq!(served, [true, false]);
    }

    #[test]
    fn a_burst_of_wakes_neither_blocks_its_sender_nor_hides_a_client() {
        const BURST: usize = 20_000;
        if !testkit::native_checkout_events() {
            testkit::decline("native checkout release events");
            return;
        }
        let temp = testkit::tempdir("burst");
        let listener = platform::release_socket::Listener::bind(temp.path()).unwrap();
        let wake = listener.waker();
        for _ in 0..BURST {
            wake.send().unwrap();
        }
        assert!(listener.accept().unwrap().is_none());
        let _client = testkit::idle_local_client(&listener.endpoint()).unwrap();
        assert!(listener.accept().unwrap().is_some());
    }

    #[test]
    fn a_wake_without_a_change_keeps_the_release() {
        let temp = testkit::tempdir("release-wake");
        let root = temp.path().join("work");
        let state = temp.path().join("state");
        testkit::make_dir(&root.join(".git"));
        let root = fs::canonicalize(root).unwrap();
        let lease = match release(&root, &state) {
            Ok(lease) => lease,
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                testkit::decline("native checkout release events");
                return;
            },
            Err(error) => panic!("{error}"),
        };
        for _ in 0..2 {
            let _sent = lease.wake.send();
            assert!(evidence(&root, &state).is_some());
        }
    }

    #[test]
    fn a_platform_either_counts_writes_or_has_a_barrier_for_its_events() {
        let temp = testkit::tempdir("release-barrier");
        let watcher = match platform::Watcher::release(&[temp.path().to_path_buf()], drop) {
            Ok(watcher) => watcher,
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                testkit::decline("native checkout release events");
                return;
            },
            Err(error) => panic!("{error}"),
        };
        assert_eq!(watcher.barrier().is_ok(), !platform::COUNTS_WRITES);
    }
}
