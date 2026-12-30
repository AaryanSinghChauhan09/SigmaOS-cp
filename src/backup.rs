//! Backup file naming — faithful port of gnulib backupfile.c +
//! backup-find.c (find_backup_file_name / backup_file_rename /
//! set_simple_backup_suffix) plus the renameatu/opendirat helpers.
#![allow(missing_docs)]

use crate::options::BackupType;
use crate::util;
use std::sync::Mutex;

// ------------------------------------------------------------------
// simple_backup_suffix (backupfile.c global)
// ------------------------------------------------------------------

static SIMPLE_BACKUP_SUFFIX: Mutex<Option<Vec<u8>>> = Mutex::new(None);

fn suffix() -> Vec<u8> {
    SIMPLE_BACKUP_SUFFIX
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| b"~".to_vec())
}

/// set_simple_backup_suffix(s): NULL → $SIMPLE_BACKUP_SUFFIX;
/// valid only if nonempty and its last component is itself (no '/').
pub fn set_simple_backup_suffix(s: Option<&[u8]>) {
    let env;
    let chosen = match s {
        Some(v) => Some(v.to_vec()),
        None => {
            env = std::env::var_os("SIMPLE_BACKUP_SUFFIX");
            env.as_ref().map(|e| {
                use std::os::unix::ffi::OsStrExt;
                e.as_bytes().to_vec()
            })
        }
    };
    let valid = chosen
        .as_ref()
        .map(|c| !c.is_empty() && util::last_component_off(c) == 0)
        .unwrap_or(false);
    *SIMPLE_BACKUP_SUFFIX.lock().unwrap() = Some(if valid {
        chosen.unwrap()
    } else {
        b"~".to_vec()
    });
}

/// The current simple_backup_suffix (for source_is_dst_backup).
pub fn simple_backup_suffix() -> Vec<u8> {
    suffix()
}

// ------------------------------------------------------------------
// renameatu — Linux renameat2(2) wrapper
// ------------------------------------------------------------------

pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;
pub const RENAME_WHITEOUT: u32 = 4;

/// renameatu(fd1, src, fd2, dst, flags): renameat2 on Linux.
pub fn renameatu(
    fd1: std::os::fd::RawFd,
    src: &[u8],
    fd2: std::os::fd::RawFd,
    dst: &[u8],
    flags: u32,
) -> Result<(), i32> {
    util::renameat2(fd1, src, fd2, dst, flags)
}

// ------------------------------------------------------------------
// check_extension / numbered_backup / backupfile_internal
// ------------------------------------------------------------------

/// last_component index: offset just past the last '/'.
fn last_component(p: &[u8]) -> usize {
    match p.iter().rposition(|&c| c == b'/') {
        Some(i) => i + 1,
        None => 0,
    }
}

/// base_len: length of the last component, excluding trailing slashes.
fn base_len(p: &[u8]) -> usize {
    let mut end = p.len();
    while end > 0 && p[end - 1] == b'/' {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && p[start - 1] != b'/' {
        start -= 1;
    }
    end - start
}

/// fpathconf(dir_fd, _PC_NAME_MAX) with gnulib's `name_max -= !errno`.
fn name_max_of(dir_fd: i32) -> i64 {
    util::set_errno(0);
    // SAFETY: dir_fd valid.
    let r = unsafe { libc::fpathconf(dir_fd, libc::_PC_NAME_MAX) };
    let mut v: i64 = if r < 0 { -1 } else { r as i64 };
    v -= if util::errno() == 0 { 1 } else { 0 };
    v
}

/// pathconf on the parent dir of `s` (basename replaced by "."), used
/// when dir_fd < 0 in check_extension.
fn parent_name_max(s: &[u8], base: usize) -> i64 {
    let mut p = s[..base].to_vec();
    p.push(b'.');
    let c = util::cstr_pub(&p);
    util::set_errno(0);
    // SAFETY: path valid.
    let r = unsafe { libc::pathconf(c.as_ptr(), libc::_PC_NAME_MAX) };
    let mut v: i64 = if r < 0 { -1 } else { r as i64 };
    v -= if util::errno() == 0 { 1 } else { 0 };
    v
}

/// check_extension: if basename+extension exceeds NAME_MAX, replace the
/// extension with `e` and possibly truncate one char. Returns true if
/// the extension was already OK.
fn check_extension(
    s: &mut Vec<u8>,
    filelen: usize,
    base_offset: usize,
    e: u8,
    dir_fd: i32,
    base_max: &mut usize,
) -> bool {
    let base = last_component(s);
    let baselen = base_len(&s[base..]);
    let baselen_max: usize = 255; // HAVE_LONG_FILE_NAMES on Linux.

    let mut bmax = baselen_max;
    if baselen > baselen_max {
        if *base_max == 0 {
            let name_max = if dir_fd < 0 {
                parent_name_max(s, base)
            } else {
                name_max_of(dir_fd)
            };
            *base_max = if name_max >= 0 && name_max <= usize::MAX as i64 {
                name_max as usize
            } else if name_max < -1 {
                255 // NAME_MAX_MINIMUM fallback (_POSIX_NAME_MAX=14? no:
                    // gnulib uses NAME_MAX_MINIMUM; on Linux _XOPEN_NAME_MAX
                    // is 255 anyway, and this branch is ~unreachable)
            } else {
                usize::MAX
            };
        }
        bmax = *base_max;
    }

    if baselen <= bmax {
        return true;
    }
    // baselen = file + filelen - base  → bytes of basename incl. ext
    let mut blen = filelen + base_offset - base;
    if bmax <= blen {
        blen = bmax - 1;
    }
    let idx = base + blen;
    // base[baselen] = e; base[baselen+1] = '\0'
    if idx >= s.len() {
        s.resize(idx + 2, 0);
    }
    s[idx] = e;
    s[idx + 1] = 0;
    s.truncate(idx + 1);
    false
}

const BACKUP_IS_SAME_LENGTH: i32 = 0;
const BACKUP_IS_LONGER: i32 = 1;
const BACKUP_IS_NEW: i32 = 2;
const BACKUP_NOMEM: i32 = 3;

/// numbered_backup: scan the parent dir for "basename.~N~" entries and
/// leave the highest-numbered successor appended to `s` at filelen.
/// `dir` caches the open (DIR*, fd) across calls (backupfile.c's
/// dirpp/pnew_fd). `s` holds file[..filelen] plus a ".~N~" tail that
/// persists across calls exactly like the C buffer.
fn numbered_backup(
    dir_fd: i32,
    s: &mut Vec<u8>,
    filelen: usize,
    base_offset: usize,
    dir: &mut Option<(*mut libc::DIR, i32)>,
) -> i32 {
    let mut result = BACKUP_IS_NEW;
    let baselen = filelen - base_offset;

    if dir.is_none() {
        // Temporarily use "." as the basename to open the parent dir.
        let mut dirpath = s[..base_offset].to_vec();
        dirpath.push(b'.');
        let c = util::cstr_pub(&dirpath);
        // SAFETY: path valid; opendirat = openat(O_DIRECTORY)+fdopendir.
        let opened = unsafe {
            let fd = libc::openat(
                dir_fd,
                c.as_ptr(),
                libc::O_RDONLY
                    | libc::O_CLOEXEC
                    | libc::O_DIRECTORY
                    | libc::O_NOCTTY
                    | libc::O_NONBLOCK,
            );
            if fd < 0 {
                None
            } else {
                let dp = libc::fdopendir(fd);
                if dp.is_null() {
                    libc::close(fd);
                    None
                } else {
                    Some((dp, fd))
                }
            }
        };
        match opened {
            Some(pair) => *dir = Some(pair),
            None => {
                let e = util::errno();
                append_tilde1(s, filelen);
                return if e == libc::ENOMEM {
                    BACKUP_NOMEM
                } else {
                    BACKUP_IS_NEW
                };
            }
        }
        append_tilde1(s, filelen);
    } else {
        // SAFETY: dirp valid.
        unsafe { libc::rewinddir(dir.as_ref().unwrap().0) };
    }

    let dirp = dir.as_ref().unwrap().0;
    loop {
        // SAFETY: dirp valid.
        let dp = unsafe { libc::readdir(dirp) };
        if dp.is_null() {
            break;
        }
        // SAFETY: d_name is NUL-terminated.
        let name = unsafe { std::ffi::CStr::from_ptr((*dp).d_name.as_ptr()) }
            .to_bytes()
            .to_vec();
        if name.len() < baselen + 4 {
            continue;
        }
        // memcmp(buf + base_offset, d_name, baselen + 2) — the stored
        // bytes are basename + ".~" (from the ".~N~" tail). name.len()
        // >= baselen+4 guarantees the name side is long enough; guard
        // the buffer side (tail may have been truncated by
        // check_extension on a previous retry).
        let cmp_len = baselen + 2;
        let stored_end = base_offset + cmp_len;
        if s.len() < stored_end {
            continue;
        }
        if name[..cmp_len] != s[base_offset..stored_end] {
            continue;
        }
        let p = &name[baselen + 2..];
        if p.is_empty() || !(b'1'..=b'9').contains(&p[0]) {
            continue;
        }
        let mut all_9s = p[0] == b'9';
        let mut versionlen = 1usize;
        while versionlen < p.len() && p[versionlen].is_ascii_digit() {
            all_9s &= p[versionlen] == b'9';
            versionlen += 1;
        }
        // p[versionlen] == '~' && !p[versionlen+1]  (name ends after '~')
        if !(versionlen + 1 == p.len() && p[versionlen] == b'~') {
            continue;
        }
        // versionlenmax < versionlen ||
        // (versionlenmax == versionlen && memcmp(stored, p) <= 0)
        let cur = current_versionlen(s, filelen);
        let better = if cur < versionlen {
            true
        } else if cur > versionlen {
            false
        } else {
            let stored = &s[filelen + 2..filelen + 2 + versionlen];
            stored <= &p[..versionlen]
        };
        if !better {
            continue;
        }
        result = if all_9s {
            BACKUP_IS_LONGER
        } else {
            BACKUP_IS_SAME_LENGTH
        };
        // Write ".~" + ['0'] + digits + "~" at s[filelen..], then add 1.
        s.truncate(filelen);
        s.push(b'.');
        s.push(b'~');
        if all_9s {
            s.push(b'0');
        }
        s.extend_from_slice(&p[..versionlen]);
        s.push(b'~');
        // Add 1: walk back over '9's (digits never run into '.'/'~'
        // because the leading digit is '1'-'9' or the '0' prefix).
        let dend = s.len() - 1; // trailing '~'
        let mut k = dend;
        loop {
            k -= 1;
            if s[k] == b'9' {
                s[k] = b'0';
            } else {
                s[k] += 1;
                break;
            }
        }
    }
    result
}

/// Append ".~1~" at s[filelen].
fn append_tilde1(s: &mut Vec<u8>, filelen: usize) {
    s.truncate(filelen);
    s.extend_from_slice(b".~1~");
}

/// Digits in the ".~D~" tail stored at s[filelen..] (the C
/// versionlenmax, including a prepended '0' on all-9s rollover).
fn current_versionlen(s: &[u8], filelen: usize) -> usize {
    let mut i = filelen + 2;
    let mut n = 0;
    while i < s.len() && s[i] != b'~' {
        n += 1;
        i += 1;
    }
    n
}

/// backupfile_internal(dir_fd, file, backup_type, rename).
/// Returns the backup name, or Err(errno).
pub fn backupfile_internal(
    dir_fd: i32,
    file: &[u8],
    backup_type: BackupType,
    rename: bool,
) -> Result<Vec<u8>, i32> {
    let base_offset = last_component(file);
    let filelen = base_offset + base_len(&file[base_offset..]);

    if suffix().is_empty() {
        set_simple_backup_suffix(None);
    }

    let suf = suffix();
    let simple_backup_suffix_size = suf.len() + 1;
    let mut backup_suffix_size_guess = simple_backup_suffix_size;
    const GUESS: usize = b".~12345~".len();
    if backup_suffix_size_guess < GUESS {
        backup_suffix_size_guess = GUESS;
    }
    let _ssize = filelen + backup_suffix_size_guess + 1;
    // `s` mirrors the C buffer: file[..filelen] plus a tail that
    // persists across retry iterations (memcpy only rewrites filelen).
    let mut s: Vec<u8> = file[..filelen].to_vec();

    let mut bt = backup_type;
    let mut base_max = 0usize;
    let mut dir: Option<(*mut libc::DIR, i32)> = None;
    loop {
        let mut extended = true;
        // memcpy(s, file, filelen): restore the name prefix, keep tail.
        if s.len() < filelen {
            s.resize(filelen, 0);
        }
        s[..filelen].copy_from_slice(&file[..filelen]);

        if bt == BackupType::SimpleBackups {
            s.truncate(filelen);
            s.extend_from_slice(&suf);
        } else {
            match numbered_backup(dir_fd, &mut s, filelen, base_offset, &mut dir) {
                BACKUP_IS_SAME_LENGTH => {}
                BACKUP_IS_NEW => {
                    if bt == BackupType::NumberedExistingBackups {
                        bt = BackupType::SimpleBackups;
                        s.truncate(filelen);
                        s.extend_from_slice(&suf);
                    } else {
                        extended = check_extension(
                            &mut s,
                            filelen,
                            base_offset,
                            b'~',
                            dir.as_ref().map(|d| d.1).unwrap_or(-1),
                            &mut base_max,
                        );
                    }
                }
                BACKUP_IS_LONGER => {
                    extended = check_extension(
                        &mut s,
                        filelen,
                        base_offset,
                        b'~',
                        dir.as_ref().map(|d| d.1).unwrap_or(-1),
                        &mut base_max,
                    );
                }
                BACKUP_NOMEM => {
                    close_dir(&mut dir);
                    return Err(libc::ENOMEM);
                }
                _ => unreachable!(),
            }
        }

        if !rename {
            break;
        }

        let (rfd, roff, soff) = match &dir {
            Some((_, fd)) => (*fd, base_offset, base_offset),
            None => (dir_fd, 0usize, 0usize),
        };
        let flags = if bt == BackupType::SimpleBackups {
            0u32
        } else {
            RENAME_NOREPLACE
        };
        match renameatu(rfd, &file[roff..], rfd, &s[soff..], flags) {
            Ok(()) => break,
            Err(e) => {
                if !(e == libc::EEXIST && extended) {
                    close_dir(&mut dir);
                    return Err(e);
                }
                // EEXIST && extended → loop and pick a new name
            }
        }
    }

    close_dir(&mut dir);
    while s.last() == Some(&0) {
        s.pop();
    }
    Ok(s)
}

fn close_dir(dir: &mut Option<(*mut libc::DIR, i32)>) {
    if let Some((d, _)) = dir.take() {
        // SAFETY: dirp valid.
        unsafe { libc::closedir(d) };
    }
}

/// find_backup_file_name: backup name without renaming.
pub fn find_backup_file_name(
    dir_fd: i32,
    file: &[u8],
    backup_type: BackupType,
) -> Result<Vec<u8>, i32> {
    backupfile_internal(dir_fd, file, backup_type, false)
}

/// backup_file_rename: compute backup name and rename file to it.
pub fn backup_file_rename(
    dir_fd: i32,
    file: &[u8],
    backup_type: BackupType,
) -> Result<Vec<u8>, i32> {
    backupfile_internal(dir_fd, file, backup_type, true)
}
