//! File-sets and the source→destination inode hash used by the cp
//! engine: `dest_info`/`src_info` F_triple sets (gnulib file-set.c /
//! hash-triple.c) and `src_to_dest` (cp-hash.c).
#![allow(missing_docs)]

use crate::util;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Mutex, OnceLock};

/// F_triple: (name, st_ino, st_dev).
#[derive(Clone)]
pub struct FTriple {
    pub name: Vec<u8>,
    pub st_ino: u64,
    pub st_dev: u64,
}

fn psame_inode(a_ino: u64, a_dev: u64, b_ino: u64, b_dev: u64) -> bool {
    a_ino == b_ino && a_dev == b_dev
}

/// triple_compare(): PSAME_INODE && same_name(name).
fn triple_compare(a: &FTriple, b: &FTriple) -> bool {
    psame_inode(a.st_ino, a.st_dev, b.st_ino, b.st_dev) && util::same_name(&a.name, &b.name)
}

/// hashcode-file F_triple set: maps by inode; collisions resolved by
/// triple_compare semantics (inode + same_name). Rc<RefCell> so a
/// shallow struct copy (copy.c's `struct cp_options tmp = *x`) shares
/// the same table, like the C pointer copy.
#[derive(Clone, Default)]
pub struct FileSet {
    map: Rc<RefCell<HashMap<u64, Vec<FTriple>>>>,
}

impl FileSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// record_file(): insert (name, ino, dev); no-op if an equal
    /// triple already present (gnulib hash_insert returns the existing
    /// entry and frees the new one).
    pub fn record_file(&self, file: &[u8], ino: u64, dev: u64) {
        let ent = FTriple {
            name: file.to_vec(),
            st_ino: ino,
            st_dev: dev,
        };
        let mut map = self.map.borrow_mut();
        let bucket = map.entry(ino).or_default();
        if !bucket.iter().any(|e| triple_compare(e, &ent)) {
            bucket.push(ent);
        }
    }

    /// seen_file(): true iff an equal triple is present.
    pub fn seen_file(&self, file: &[u8], ino: u64, dev: u64) -> bool {
        let probe = FTriple {
            name: file.to_vec(),
            st_ino: ino,
            st_dev: dev,
        };
        self.map
            .borrow()
            .get(&ino)
            .map(|b| b.iter().any(|e| triple_compare(e, &probe)))
            .unwrap_or(false)
    }
}

// ------------------------------------------------------------------
// src_to_dest hash (cp-hash.c): ino+dev -> destination name.
// ------------------------------------------------------------------

type SrcToDestMap = HashMap<(u64, u64), Vec<u8>>;
static SRC_TO_DEST: OnceLock<Mutex<SrcToDestMap>> = OnceLock::new();

fn table() -> &'static Mutex<HashMap<(u64, u64), Vec<u8>>> {
    SRC_TO_DEST.get_or_init(|| Mutex::new(HashMap::new()))
}

/// hash_init(): ensure the table exists (called from main).
pub fn hash_init() {
    let _ = table();
}

/// remember_copied(): insert (name, ino, dev); returns the previously
/// stored dest name when the key already existed (hard-link reuse).
pub fn remember_copied(name: &[u8], ino: u64, dev: u64) -> Option<Vec<u8>> {
    let mut t = table().lock().unwrap();
    match t.entry((ino, dev)) {
        std::collections::hash_map::Entry::Vacant(e) => {
            e.insert(name.to_vec());
            None
        }
        std::collections::hash_map::Entry::Occupied(e) => Some(e.get().clone()),
    }
}

/// src_to_dest_lookup(): dest name for (ino, dev), if recorded.
pub fn src_to_dest_lookup(ino: u64, dev: u64) -> Option<Vec<u8>> {
    table().lock().unwrap().get(&(ino, dev)).cloned()
}

/// forget_created(): drop the (ino, dev) entry.
pub fn forget_created(ino: u64, dev: u64) {
    table().lock().unwrap().remove(&(ino, dev));
}

/// dest_info_init / src_info_init equivalents are just FileSet::new;
/// CpOptions holds Option<FileSet>.
pub fn dest_info_init() -> FileSet {
    FileSet::new()
}
pub fn src_info_init() -> FileSet {
    FileSet::new()
}
