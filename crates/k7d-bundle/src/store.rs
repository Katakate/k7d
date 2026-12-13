//! Blob store used by the mover. The daemon does not use this.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::SystemTime;

/// One stored object.
#[derive(Clone)]
pub struct BlobInfo {
    /// When the object was written.
    pub modified: SystemTime,
    /// Byte length.
    pub len: u64,
}

/// What the mover did to an object. Tests read this log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Existence check.
    Head(String),
    /// Upload.
    Put(String),
    /// Download.
    Get(String),
    /// Delete.
    Delete(String),
    /// Prefix list.
    List(String),
}

/// Content-addressed object store. Keys are full object names.
pub trait BlobStore {
    /// `Ok(None)` when the key is absent. Any other failure is an error,
    /// including a response that hides absence.
    fn head(&self, key: &str) -> Result<Option<BlobInfo>, String>;
    /// Create or replace `key`.
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), String>;
    /// Download `key`. Missing is an error.
    fn get(&self, key: &str) -> Result<Vec<u8>, String>;
    /// Keys that start with `prefix`.
    fn list(&self, prefix: &str) -> Result<Vec<String>, String>;
    /// Delete `key`. Missing is an error.
    fn delete(&self, key: &str) -> Result<(), String>;
}

struct MemBlob {
    bytes: Vec<u8>,
    modified: SystemTime,
}

struct MemInner {
    blobs: BTreeMap<String, MemBlob>,
    ops: Vec<Op>,
    clock: SystemTime,
}

/// In-memory store for tests and for the mover's own logic tests.
pub struct MemoryStore {
    inner: Mutex<MemInner>,
}

impl MemoryStore {
    /// Empty store. Object timestamps start at the Unix epoch so a test
    /// can move [`Self::set_clock`] without sleeping.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MemInner {
                blobs: BTreeMap::new(),
                ops: Vec::new(),
                clock: SystemTime::UNIX_EPOCH,
            }),
        }
    }

    /// Timestamp applied to the next `put`.
    pub fn set_clock(&self, clock: SystemTime) {
        self.inner.lock().expect("memory store lock").clock = clock;
    }

    /// Operations so far, in order.
    pub fn ops(&self) -> Vec<Op> {
        self.inner.lock().expect("memory store lock").ops.clone()
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BlobStore for MemoryStore {
    fn head(&self, key: &str) -> Result<Option<BlobInfo>, String> {
        let mut inner = self.inner.lock().expect("memory store lock");
        inner.ops.push(Op::Head(key.to_string()));
        Ok(inner.blobs.get(key).map(|blob| BlobInfo {
            modified: blob.modified,
            len: blob.bytes.len() as u64,
        }))
    }

    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), String> {
        let mut inner = self.inner.lock().expect("memory store lock");
        let modified = inner.clock;
        inner.ops.push(Op::Put(key.to_string()));
        inner.blobs.insert(
            key.to_string(),
            MemBlob {
                bytes: bytes.to_vec(),
                modified,
            },
        );
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, String> {
        let mut inner = self.inner.lock().expect("memory store lock");
        inner.ops.push(Op::Get(key.to_string()));
        inner
            .blobs
            .get(key)
            .map(|blob| blob.bytes.clone())
            .ok_or_else(|| format!("no object {key}"))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let mut inner = self.inner.lock().expect("memory store lock");
        inner.ops.push(Op::List(prefix.to_string()));
        Ok(inner
            .blobs
            .keys()
            .filter(|key| key.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        let mut inner = self.inner.lock().expect("memory store lock");
        inner.ops.push(Op::Delete(key.to_string()));
        if inner.blobs.remove(key).is_none() {
            return Err(format!("no object {key}"));
        }
        Ok(())
    }
}
