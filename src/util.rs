//! Low-level helpers: errno diagnostics, path manipulation, stat
//! wrappers, and small gnulib-equivalent utilities used by the cp
//! engine.  All filename handling is byte-oriented (non-UTF-8 safe).
#![allow(missing_docs)]
#![allow(clippy::missing_safety_doc)]

use crate::quotearg::errno_str;
use std::ffi::CString;
use std::os::unix::io::RawFd;

pub const AT_FDCWD: i32 = -100;
pub const UTIME_NOW: i64 = (1 << 30) - 1;
pub const UTIME_OMIT: i64 = (1 << 30) - 2;

pub const S_IRWXU: u32 = 0o700;
pub const S_IRWXG: u32 = 0o070;
pub const S_IRWXO: u32 = 0o007;
pub const S_IRUSR: u32 = 0o400;
pub const S_IWUSR: u32 = 0o200;
pub const S_IXUSR: u32 = 0o100;
pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;
pub const S_IFMT: u32 = 0o170000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFSOCK: u32 = 0o140000;
pub const S_IRWXUGO: u32 = 0o777;
pub const S_IWGRP: u32 = 0o020;
pub const S_IWOTH: u32 = 0o002;
pub const CHMOD_MODE_BITS: u32 = 0o7777;
pub const MODE_RW_UGO: u32 = 0o666;
/// CAN_HARDLINK_SYMLINKS: Linux linkat(2) can hard-link symlinks.
pub const CAN_HARDLINK_SYMLINKS: bool = true;

pub const _ENOTSUP_VAL: i32 = libc::EOPNOTSUPP;

#[inline]
pub fn is_enotsup(e: i32) -> bool {
    e == libc::ENOTSUP || e == libc::EOPNOTSUPP
}
#[inline]
pub fn is_enodata(e: i32) -> bool {
    e == libc::ENODATA
}
#[inline]
pub fn errno_unsupported(e: i32) -> bool {
    e == libc::ENOTSUP || e == libc::ENODATA
}
#[inline]
pub fn is_eacces(e: i32) -> bool {
    e == libc::EACCES
}
#[inline]
pub fn is_exdev(e: i32) -> bool {
    e == libc::EXDEV
}
#[inline]
pub fn is_eexist(e: i32) -> bool {
    e == libc::EEXIST
}
#[inline]
pub fn is_enoent(e: i32) -> bool {
    e == libc::ENOENT
}

// ------------------------------------------------------------------
// errno / diagnostics
// ------------------------------------------------------------------

#[inline]
pub fn errno() -> i32 {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe { *libc::__errno_location() }
}

pub fn set_errno(e: i32) {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe {
        *libc::__errno_location() = e;
    }
}

/// gnulib error(): print "prog: msg[: strerror]" to stderr; exit if
/// status != 0.
pub fn error(status: i32, errnum: i32, msg: &[u8]) {
    let mut out = Vec::with_capacity(msg.len() + 32);
    out.extend_from_slice(crate::program_name());
    out.extend_from_slice(b": ");
    out.extend_from_slice(msg);
    if errnum != 0 {
        out.extend_from_slice(b": ");
        out.extend_from_slice(&errno_str(errnum));
    }
    out.push(b'\n');
    use std::io::Write;
    let _ = std::io::stderr().write_all(&out);
    let _ = std::io::stderr().flush();
    if status != 0 {
        std::process::exit(status);
    }
}

pub fn error0(msg: &[u8]) {
    error(0, 0, msg);
}

/// error(0, errno, fmt..quoteaf(name)) — the most common cp diagnostic.
pub fn error_quoteaf(errnum: i32, fmt: &[u8], name: &[u8]) {
    let mut m = Vec::with_capacity(fmt.len() + name.len() + 4);
    m.extend_from_slice(fmt);
    m.extend_from_slice(&crate::quotearg::quoteaf(name));
    error(0, errnum, &m);
}

/// emit_try_help(): "Try 'ARGV0 --help' for more information." using
/// the full program_invocation_name (argv[0] verbatim).
pub fn try_help() {
    let mut m = b"Try '".to_vec();
    m.extend_from_slice(crate::program_invocation_name());
    m.extend_from_slice(b" --help' for more information.\n");
    use std::io::Write;
    let _ = std::io::stderr().write_all(&m);
    let _ = std::io::stderr().flush();
}

pub fn usage_fail() -> ! {
    error0(b"missing operand"); // never reached; caller emits first
    unreachable!()
}

// ------------------------------------------------------------------
// Path helpers (gnulib filename.h / basename-lgpl / dirname-lgpl)
// ------------------------------------------------------------------

#[inline]
pub fn is_slash(c: u8) -> bool {
    c == b'/'
}

/// last_component(): byte offset where the basename starts within
/// `name` (I_last_component semantics; leading slashes skipped).
pub fn last_component_off(name: &[u8]) -> usize {
    let n = name.len();
    let mut base = 0usize;
    while base < n && is_slash(name[base]) {
        base += 1;
    }
    let mut last_was_slash = false;
    let mut p = base;
    while p < n {
        if is_slash(name[p]) {
            last_was_slash = true;
        } else if last_was_slash {
            base = p;
            last_was_slash = false;
        }
        p += 1;
    }
    base
}

/// last_component(): returns the basename slice.
pub fn last_component(name: &[u8]) -> &[u8] {
    &name[last_component_off(name)..]
}

/// base_len(): basename length with trailing slashes stripped
/// (keeps at least one byte).
pub fn base_len(name: &[u8]) -> usize {
    let mut len = name.len();
    while 1 < len && is_slash(name[len - 1]) {
        len -= 1;
    }
    len
}

/// dir_len(): gnulib dirname-lgpl dir_len — length of the dirname
/// prefix; leading-slash prefix counts as length 1 minimum.
pub fn dir_len(name: &[u8]) -> usize {
    // FILE_SYSTEM_PREFIX_LEN == 0 on Linux; DOUBLE_SLASH_IS_DISTINCT_ROOT
    // is false, so a leading '/' contributes prefix_length 1.
    let prefix_length = usize::from(!name.is_empty() && is_slash(name[0]));
    let mut length = last_component_off(name);
    while prefix_length < length && is_slash(name[length - 1]) {
        length -= 1;
    }
    length
}

/// dir_name(): owned equivalent ("." for no-dir).
pub fn dir_name(name: &[u8]) -> Vec<u8> {
    let length = dir_len(name);
    let mut v = Vec::with_capacity(length + 2);
    v.extend_from_slice(&name[..length]);
    if length == 0 {
        v.push(b'.');
    }
    v
}

/// strip_trailing_slashes(): mutating equivalent.
pub fn strip_trailing_slashes(v: &mut Vec<u8>) {
    while 1 < v.len() && is_slash(v[v.len() - 1]) {
        v.pop();
    }
}

/// file_name_concat(): gnulib mfile_name_concat — DIR truncated to its
/// own dir_len, optional '/' or '.' separator, BASE appended verbatim.
/// Returns (result, offset_of_base_in_result) like base_in_result.
pub fn file_name_concat_off(dir: &[u8], base: &[u8]) -> (Vec<u8>, usize) {
    let dirbase_off = last_component_off(dir);
    let dirbaselen = base_len(&dir[dirbase_off..]);
    let dirlen = dirbase_off + dirbaselen;
    let mut sep: u8 = 0;
    if dirbaselen != 0 {
        // DIR is not a file system root; separate with '/' when needed.
        if !is_slash(dir[dirlen - 1]) && !base.first().is_some_and(|&c| is_slash(c)) {
            sep = b'/';
        }
    } else if base.first().is_some_and(|&c| is_slash(c)) {
        // DIR is a root and BASE begins with '/': "/" + "/x" → "/./x".
        sep = b'.';
    }
    let mut v = Vec::with_capacity(dirlen + 1 + base.len());
    v.extend_from_slice(&dir[..dirlen]);
    if sep != 0 {
        v.push(sep);
    }
    let base_off = v.len();
    v.extend_from_slice(base);
    (v, base_off)
}

/// file_name_concat() without the offset.
pub fn file_name_concat(dir: &[u8], base: &[u8]) -> Vec<u8> {
    file_name_concat_off(dir, base).0
}

pub fn dot_or_dotdot(base: &[u8]) -> bool {
    base == b"." || base == b".."
}

/// subst_suffix(): prefix + newsuffix (replaces trailing suffix_len
/// bytes of `str_`).
pub fn subst_suffix(str_: &[u8], suffix_len: usize, newsuffix: &[u8]) -> Vec<u8> {
    let prefixlen = str_.len() - suffix_len;
    let mut r = Vec::with_capacity(prefixlen + newsuffix.len());
    r.extend_from_slice(&str_[..prefixlen]);
    r.extend_from_slice(newsuffix);
    r
}

// ------------------------------------------------------------------
// stat wrappers
// ------------------------------------------------------------------

fn cstr(path: &[u8]) -> CString {
    CString::new(path).expect("path cannot contain NUL")
}

/// Public CString conversion for modules that need the pointer.
pub fn cstr_pub(path: &[u8]) -> CString {
    cstr(path)
}

/// fstatat(AT_FDCWD, name) == stat(name, follow).
pub fn stat(path: &[u8]) -> Result<libc::stat, i32> {
    stat_at(AT_FDCWD, path, true)
}

/// lstat(path).
pub fn lstat(path: &[u8]) -> Result<libc::stat, i32> {
    stat_at(AT_FDCWD, path, false)
}

pub fn stat_at(dirfd: RawFd, name: &[u8], follow: bool) -> Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let flags = if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
    let c = cstr(name);
    let r = unsafe { libc::fstatat(dirfd, c.as_ptr(), &mut st, flags) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(st)
    }
}

/// stat-following dirfd-relative stat used by target_directory_operand.
pub fn fstatat_follow(dirfd: RawFd, name: &[u8]) -> Result<libc::stat, i32> {
    stat_at(dirfd, name, true)
}

pub fn openat(dirfd: RawFd, name: &[u8], flags: i32, mode: u32) -> Result<RawFd, i32> {
    let c = cstr(name);
    // SAFETY: path is NUL-terminated, no interior NULs.
    let fd = unsafe { libc::openat(dirfd, c.as_ptr(), flags, mode) };
    if fd < 0 {
        Err(errno())
    } else {
        Ok(fd)
    }
}

pub fn close(fd: RawFd) -> Result<(), i32> {
    // SAFETY: caller guarantees fd validity.
    let r = unsafe { libc::close(fd) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn read(fd: RawFd, buf: &mut [u8]) -> Result<isize, i32> {
    // SAFETY: buf valid for reads; fd checked by caller.
    let r = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r)
    }
}

pub fn write(fd: RawFd, buf: &[u8]) -> Result<isize, i32> {
    // SAFETY: buf valid; fd checked by caller.
    let r = unsafe { libc::write(fd, buf.as_ptr() as *const _, buf.len()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r)
    }
}

pub fn write_full(fd: RawFd, mut buf: &[u8]) -> Result<(), i32> {
    while !buf.is_empty() {
        match write(fd, buf) {
            Ok(0) => return Err(libc::EIO),
            Ok(n) => buf = &buf[n as usize..],
            Err(e) if e == libc::EINTR => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn fdatasync(fd: RawFd) -> Result<(), i32> {
    // SAFETY: fd is an open descriptor owned by caller.
    let r = unsafe { libc::fdatasync(fd) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn fsync(fd: RawFd) -> Result<(), i32> {
    // SAFETY: fd is an open descriptor owned by caller.
    let r = unsafe { libc::fsync(fd) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn ftruncate(fd: RawFd, len: u64) -> Result<(), i32> {
    // SAFETY: fd valid.
    let r = unsafe { libc::ftruncate(fd, len as libc::off_t) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn lseek(fd: RawFd, off: i64, whence: i32) -> Result<i64, i32> {
    // SAFETY: fd valid.
    let r = unsafe { libc::lseek(fd, off as libc::off_t, whence) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r as i64)
    }
}

pub fn fstat(fd: RawFd) -> Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: st is a valid out-param.
    let r = unsafe { libc::fstat(fd, &mut st) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(st)
    }
}

pub fn fchmod(fd: RawFd, mode: u32) -> Result<(), i32> {
    // SAFETY: fd valid.
    let r = unsafe { libc::fchmod(fd, mode as libc::mode_t) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn fchown(fd: RawFd, owner: u32, group: u32) -> Result<(), i32> {
    // SAFETY: fd valid; u32::MAX == (uid_t)-1 sentinel.
    let r = unsafe { libc::fchown(fd, owner, group) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// lchmod: fchmodat(AT_FDCWD, path, mode, AT_SYMLINK_NOFOLLOW).
pub fn lchmod(path: &[u8], mode: u32) -> Result<(), i32> {
    let c = cstr(path);
    // SAFETY: path is NUL-terminated.
    let r = unsafe {
        libc::fchmodat(
            AT_FDCWD,
            c.as_ptr(),
            mode as libc::mode_t,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// chmod_or_fchmod (set-permissions.c): fchmod(fd) when desc valid,
/// else chmod(path). No fallback — fchmod errors propagate.
pub fn chmod_or_fchmod(fd: RawFd, name: &[u8], mode: u32) -> Result<(), i32> {
    if fd != -1 {
        return fchmod(fd, mode);
    }
    let c = cstr(name);
    // SAFETY: path valid.
    let r = unsafe { libc::chmod(c.as_ptr(), mode as libc::mode_t) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// lchown: fchownat(AT_FDCWD, name, uid, gid, AT_SYMLINK_NOFOLLOW).
pub fn lchown(path: &[u8], uid: u32, gid: u32) -> Result<(), i32> {
    let c = cstr(path);
    // SAFETY: path valid; u32::MAX sentinel.
    let r = unsafe { libc::fchownat(AT_FDCWD, c.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// lchown_or_fchown: fd path first (fchown follows links), fallback lchown.
pub fn lchown_or_fchown(fd: RawFd, name: &[u8], uid: u32, gid: u32) -> Result<(), i32> {
    if fd != -1 {
        match fchown(fd, uid, gid) {
            Ok(()) => return Ok(()),
            Err(e) if is_enotsup(e) => {}
            Err(e) => return Err(e),
        }
    }
    lchown(name, uid, gid)
}

/// lchownat for make_dir_parents_private: fd-relative nofollow chown.
pub fn lchownat(dirfd: RawFd, name: &[u8], uid: u32, gid: u32) -> Result<(), i32> {
    let c = cstr(name);
    // SAFETY: path valid; u32::MAX sentinel.
    let r = unsafe { libc::fchownat(dirfd, c.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// lchmodat for make_dir_parents_private.
pub fn lchmodat(dirfd: RawFd, name: &[u8], mode: u32) -> Result<(), i32> {
    let c = cstr(name);
    // SAFETY: path valid.
    let r = unsafe {
        libc::fchmodat(
            dirfd,
            c.as_ptr(),
            mode as libc::mode_t,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn mkdir(path: &[u8], mode: u32) -> Result<(), i32> {
    let c = cstr(path);
    // SAFETY: path valid.
    let r = unsafe { libc::mkdir(c.as_ptr(), mode as libc::mode_t) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn unlink(path: &[u8]) -> Result<(), i32> {
    let c = cstr(path);
    // SAFETY: path valid.
    let r = unsafe { libc::unlink(c.as_ptr()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn rmdir(path: &[u8]) -> Result<(), i32> {
    let c = cstr(path);
    // SAFETY: path valid.
    let r = unsafe { libc::rmdir(c.as_ptr()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// unlinkat(AT_FDCWD, name, 0)
pub fn unlinkat_name(name: &[u8]) -> Result<(), i32> {
    let c = cstr(name);
    // SAFETY: path valid.
    let r = unsafe { libc::unlinkat(AT_FDCWD, c.as_ptr(), 0) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// unlinkat(dirfd, name, 0)
pub fn unlinkat(dirfd: RawFd, name: &[u8]) -> Result<(), i32> {
    let c = cstr(name);
    // SAFETY: path valid.
    let r = unsafe { libc::unlinkat(dirfd, c.as_ptr(), 0) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// unlinkat(dirfd, name, AT_REMOVEDIR)
pub fn unlinkat_dir(dirfd: RawFd, name: &[u8]) -> Result<(), i32> {
    let c = cstr(name);
    // SAFETY: path valid.
    let r = unsafe { libc::unlinkat(dirfd, c.as_ptr(), libc::AT_REMOVEDIR) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// renameatx_np-free rename: renameat(olddirfd, old, newdirfd, new).
pub fn rename_at(olddirfd: RawFd, old: &[u8], newdirfd: RawFd, new: &[u8]) -> Result<(), i32> {
    let co = cstr(old);
    let cn = cstr(new);
    // SAFETY: paths valid.
    let r = unsafe { libc::renameat(olddirfd, co.as_ptr(), newdirfd, cn.as_ptr()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// renameat2 with flags (RENAME_NOREPLACE=1, EXCHANGE=2, WHITEOUT=4).
pub fn renameat2(
    olddirfd: RawFd,
    old: &[u8],
    newdirfd: RawFd,
    new: &[u8],
    flags: u32,
) -> Result<(), i32> {
    let co = cstr(old);
    let cn = cstr(new);
    // SAFETY: paths valid; raw syscall for renameat2.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            olddirfd,
            co.as_ptr(),
            newdirfd,
            cn.as_ptr(),
            flags,
        )
    };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// utimensat with times array (libc::timespec).
pub fn utimensat_times(
    dirfd: RawFd,
    name: &[u8],
    times: &[libc::timespec; 2],
    flags: i32,
) -> Result<(), i32> {
    let c = cstr(name);
    // SAFETY: times points to 2 valid timespecs; name NUL-terminated.
    let r = unsafe { libc::utimensat(dirfd, c.as_ptr(), times.as_ptr(), flags) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn futimens(fd: RawFd, times: &[libc::timespec; 2]) -> Result<(), i32> {
    // SAFETY: times valid.
    let r = unsafe { libc::futimens(fd, times.as_ptr()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// fdutimens: futimens first, fallback utimensat(AT_FDCWD,name).
/// Returns errno or 0.
pub fn fdutimens(fd: RawFd, name: &[u8], times: &[libc::timespec; 2]) -> i32 {
    match futimens(fd, times) {
        Ok(()) => 0,
        Err(e) => {
            // ENOSYS/EINVAL on old kernels → path fallback.
            if e == libc::ENOSYS || e == libc::EINVAL {
                match utimensat_times(AT_FDCWD, name, times, 0) {
                    Ok(()) => 0,
                    Err(e2) => e2,
                }
            } else {
                e
            }
        }
    }
}

/// utimens(path, times): path-level utimensat (follow symlinks).
pub fn utimens(path: &[u8], times: &[libc::timespec; 2]) -> Result<(), i32> {
    utimensat_times(AT_FDCWD, path, times, 0)
}

/// lutimes: utimensat AT_SYMLINK_NOFOLLOW.
pub fn lutimes(path: &[u8], times: &[libc::timespec; 2]) -> Result<(), i32> {
    utimensat_times(AT_FDCWD, path, times, libc::AT_SYMLINK_NOFOLLOW)
}

/// readlink into Vec<u8>.
pub fn areadlink(path: &[u8]) -> Result<Vec<u8>, i32> {
    let c = cstr(path);
    let mut buf = vec![0u8; 256];
    loop {
        // SAFETY: buf valid; path valid.
        let n = unsafe { libc::readlink(c.as_ptr(), buf.as_mut_ptr() as *mut _, buf.len()) };
        if n < 0 {
            return Err(errno());
        }
        if (n as usize) < buf.len() {
            buf.truncate(n as usize);
            return Ok(buf);
        }
        buf.resize(buf.len() * 2, 0);
    }
}

/// readlinkat.
pub fn areadlinkat(dirfd: RawFd, name: &[u8]) -> Result<Vec<u8>, i32> {
    let c = cstr(name);
    let mut buf = vec![0u8; 256];
    loop {
        // SAFETY: buf valid.
        let n =
            unsafe { libc::readlinkat(dirfd, c.as_ptr(), buf.as_mut_ptr() as *mut _, buf.len()) };
        if n < 0 {
            return Err(errno());
        }
        if (n as usize) < buf.len() {
            buf.truncate(n as usize);
            return Ok(buf);
        }
        buf.resize(buf.len() * 2, 0);
    }
}

pub fn getcwd() -> Result<Vec<u8>, i32> {
    let mut buf = vec![0u8; 256];
    loop {
        // SAFETY: buf valid.
        let n = unsafe { libc::getcwd(buf.as_mut_ptr() as *mut _, buf.len()) };
        if n.is_null() {
            let e = errno();
            if e == libc::ERANGE {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            return Err(e);
        }
        let n = n as usize;
        buf.truncate(n);
        return Ok(buf);
    }
}

/// getcwd for a dirfd (for hash_init dest name resolution).
pub fn getcwd_at(dirfd: RawFd) -> Result<Vec<u8>, i32> {
    // /proc/self/fd/N readlink approximates getcwd for fd; gnulib
    // uses openat+getcwd trick.  We only need it for display names.
    let link = format!("/proc/self/fd/{}", dirfd);
    let mut buf = vec![0u8; 4096];
    loop {
        let c = CString::new(link.as_bytes()).unwrap();
        // SAFETY: buf valid.
        let n = unsafe { libc::readlink(c.as_ptr(), buf.as_mut_ptr() as *mut _, buf.len()) };
        if n < 0 {
            return Err(errno());
        }
        if (n as usize) < buf.len() {
            buf.truncate(n as usize);
            return Ok(buf);
        }
        buf.resize(buf.len() * 2, 0);
    }
}

pub fn isatty(fd: RawFd) -> bool {
    // SAFETY: pure query.
    unsafe { libc::isatty(fd) == 1 }
}

pub fn fd_is_nonblocking(fd: RawFd) -> bool {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        flags >= 0 && (flags & libc::O_NONBLOCK) != 0
    }
}

pub fn fcntl_setfl(fd: RawFd, flags: i32) -> Result<i32, i32> {
    // SAFETY: fd valid.
    let r = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r)
    }
}

pub fn fcntl_getfl(fd: RawFd) -> Result<i32, i32> {
    // SAFETY: fd valid.
    let r = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r)
    }
}

pub fn dup2(oldfd: RawFd, newfd: RawFd) -> Result<RawFd, i32> {
    // SAFETY: fds valid or errors reported.
    let r = unsafe { libc::dup2(oldfd, newfd) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r)
    }
}

pub fn getpid() -> i32 {
    // SAFETY: always succeeds.
    unsafe { libc::getpid() }
}

pub fn geteuid() -> u32 {
    // SAFETY: always succeeds.
    unsafe { libc::geteuid() }
}

pub fn getuid() -> u32 {
    // SAFETY: always succeeds.
    unsafe { libc::getuid() }
}

pub fn getegid() -> u32 {
    // SAFETY: always succeeds.
    unsafe { libc::getegid() }
}

pub fn getgid() -> u32 {
    // SAFETY: always succeeds.
    unsafe { libc::getgid() }
}

/// same.c same_name(): true when basenames are equal and parent
/// directories have the same dev/ino.  Delegates to same_nameat.
pub fn same_name(source: &[u8], dest: &[u8]) -> bool {
    same_nameat(AT_FDCWD, source, AT_FDCWD, dest)
}

pub fn same_file(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

/// utimecmpat-equivalent timestamp compare at nanosecond resolution
/// (returns ordering of src vs dst: negative if src older).
pub fn utimecmp(src: &libc::stat, dst: &libc::stat) -> std::cmp::Ordering {
    let sc = src_timespec(src);
    let dc = dst_timespec(dst);
    sc.cmp(&dc)
}

fn tspec_to_ns(ts: &libc::timespec) -> i128 {
    ts.tv_sec as i128 * 1_000_000_000 + ts.tv_nsec as i128
}

/// libc::stat uses kernel-style st_atime/st_atime_nsec fields.
pub fn st_atime_ts(st: &libc::stat) -> libc::timespec {
    libc::timespec {
        tv_sec: st.st_atime,
        tv_nsec: st.st_atime_nsec,
    }
}
pub fn st_mtime_ts(st: &libc::stat) -> libc::timespec {
    libc::timespec {
        tv_sec: st.st_mtime,
        tv_nsec: st.st_mtime_nsec,
    }
}

fn src_timespec(st: &libc::stat) -> i128 {
    tspec_to_ns(&st_mtime_ts(st))
}
fn dst_timespec(st: &libc::stat) -> i128 {
    tspec_to_ns(&st_mtime_ts(st))
}

// ------------------------------------------------------------------
// cached_umask / write-any-file
// ------------------------------------------------------------------

static CACHED_UMASK: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

pub fn cached_umask() -> u32 {
    *CACHED_UMASK.get_or_init(|| {
        // SAFETY: umask syscall.
        let m = unsafe { libc::umask(0) };
        unsafe { libc::umask(m) };
        m as u32
    })
}

/// can_write_any_file(): gnulib write-any-file.c — on Linux this is
/// simply euid == 0 (no PRIV_FILE_DAC_WRITE).
pub fn can_write_any_file() -> bool {
    geteuid() == 0
}

/// is_nul(): true iff every byte is NUL (gnulib is-nul.h — used by
/// sparse_copy's hole detection).
pub fn is_nul(s: &[u8]) -> bool {
    s.iter().all(|&b| b == 0)
}

/// convert a path to CString; errors out with ENAMETOOLONG-ish if NUL.
pub fn path_to_cstring(path: &[u8]) -> Result<CString, i32> {
    CString::new(path).map_err(|_| libc::EINVAL)
}

/// strmode: permission string like ls -l ("-rwxr-xr-x" style, 10 chars
/// for file type + 9 perm chars; type char only, no ACL/xattr marks).
pub fn strmode(mode: u32, buf: &mut [u8; 11]) {
    let kind = mode & S_IFMT;
    buf[0] = match kind {
        S_IFREG => b'-',
        S_IFDIR => b'd',
        S_IFLNK => b'l',
        S_IFIFO => b'p',
        S_IFSOCK => b's',
        S_IFBLK => b'b',
        S_IFCHR => b'c',
        _ => b'?',
    };
    const R: u8 = b'r';
    const W: u8 = b'w';
    const X: u8 = b'x';
    const S: u8 = b's';
    const SUID: u8 = b'S';
    const SGID: u8 = b'S';
    const SVTX: u8 = b't';
    const SVTX_CAP: u8 = b'T';
    // owner
    buf[1] = if mode & S_IRUSR != 0 { R } else { b'-' };
    buf[2] = if mode & S_IWUSR != 0 { W } else { b'-' };
    buf[3] = if mode & S_IXUSR != 0 {
        if mode & S_ISUID != 0 {
            S
        } else {
            X
        }
    } else if mode & S_ISUID != 0 {
        SUID
    } else {
        b'-'
    };
    // group
    buf[4] = if mode & 0o040 != 0 { R } else { b'-' };
    buf[5] = if mode & 0o020 != 0 { W } else { b'-' };
    buf[6] = if mode & 0o010 != 0 {
        if mode & S_ISGID != 0 {
            SGID
        } else {
            X
        }
    } else if mode & S_ISGID != 0 {
        SGID
    } else {
        b'-'
    };
    // other
    buf[7] = if mode & 0o004 != 0 { R } else { b'-' };
    buf[8] = if mode & 0o002 != 0 { W } else { b'-' };
    buf[9] = if mode & 0o001 != 0 {
        if mode & S_ISVTX != 0 {
            SVTX
        } else {
            X
        }
    } else if mode & S_ISVTX != 0 {
        SVTX_CAP
    } else {
        b'-'
    };
    buf[10] = b' ';
}

/// filemodestring for debug output.
pub fn filemode_string(mode: u32) -> [u8; 11] {
    let mut b = [0u8; 11];
    strmode(mode, &mut b);
    b
}

// ------------------------------------------------------------------
// sparse helpers — SEEK_DATA/SEEK_HOLE
// ------------------------------------------------------------------

pub const SEEK_DATA: i32 = 3;
pub const SEEK_HOLE: i32 = 4;

pub fn lseek64(fd: RawFd, off: i64, whence: i32) -> Result<i64, i32> {
    // SAFETY: fd valid.
    let r = unsafe { libc::lseek(fd, off as libc::off_t, whence) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r as i64)
    }
}

// ------------------------------------------------------------------
// ioctl / FICLONE
// ------------------------------------------------------------------

pub const FICLONE: u64 = 0x4004_9409;

pub fn ioctl_ficlone(dest_fd: RawFd, src_fd: RawFd) -> Result<(), i32> {
    // SAFETY: fds valid; ioctl arg is int.
    let r = unsafe { libc::ioctl(dest_fd, FICLONE as _, src_fd) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

// ------------------------------------------------------------------
// getxattr / setxattr / listxattr / removexattr
// ------------------------------------------------------------------

pub fn flistxattr(fd: RawFd, list: Option<&mut [u8]>, size: usize) -> Result<isize, i32> {
    // SAFETY: list buffer provided.
    let ptr = list.map_or(std::ptr::null_mut(), |b| b.as_mut_ptr());
    let r = unsafe { libc::flistxattr(fd, ptr as *mut libc::c_char, size) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r)
    }
}

pub fn fgetxattr(fd: RawFd, name: &[u8], value: &mut [u8]) -> Result<isize, i32> {
    let c = cstr(name);
    let r = unsafe { libc::fgetxattr(fd, c.as_ptr(), value.as_mut_ptr() as *mut _, value.len()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r)
    }
}

pub fn fgetxattr_size(fd: RawFd, name: &[u8]) -> Result<isize, i32> {
    fgetxattr(fd, name, &mut [])
}

pub fn fsetxattr(fd: RawFd, name: &[u8], value: &[u8], flags: i32) -> Result<(), i32> {
    let c = cstr(name);
    // SAFETY: value valid.
    let r = unsafe {
        libc::fsetxattr(
            fd,
            c.as_ptr(),
            value.as_ptr() as *const _,
            value.len(),
            flags,
        )
    };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn fremovexattr(fd: RawFd, name: &[u8]) -> Result<(), i32> {
    let c = cstr(name);
    // SAFETY: name valid.
    let r = unsafe { libc::fremovexattr(fd, c.as_ptr()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// llistxattr for symlink (returns Err(ENOTSUP) — symlinks have no
/// xattrs on Linux; libattr's llistxattr uses /proc/self/fd trick).
pub fn listxattr_path(path: &[u8], list: Option<&mut [u8]>, size: usize) -> Result<isize, i32> {
    let c = cstr(path);
    let ptr = list.map_or(std::ptr::null_mut(), |b| b.as_mut_ptr());
    // SAFETY: path valid.
    let r = unsafe { libc::llistxattr(c.as_ptr(), ptr as *mut libc::c_char, size) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r)
    }
}

pub fn getxattr_path(path: &[u8], name: &[u8], value: &mut [u8]) -> Result<isize, i32> {
    let c = cstr(path);
    let n = cstr(name);
    // SAFETY: buffers valid.
    let r = unsafe {
        libc::lgetxattr(
            c.as_ptr(),
            n.as_ptr(),
            value.as_mut_ptr() as *mut _,
            value.len(),
        )
    };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r)
    }
}

pub fn getxattr_path_size(path: &[u8], name: &[u8]) -> Result<isize, i32> {
    getxattr_path(path, name, &mut [])
}

pub fn setxattr_path(path: &[u8], name: &[u8], value: &[u8], flags: i32) -> Result<(), i32> {
    let c = cstr(path);
    let n = cstr(name);
    // SAFETY: value valid.
    let r = unsafe {
        libc::lsetxattr(
            c.as_ptr(),
            n.as_ptr(),
            value.as_ptr() as *const _,
            value.len(),
            flags,
        )
    };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// fsetxattr for fd path (used by attr_copy_fd).
pub fn fsetxattr_fd(fd: RawFd, name: &[u8], value: &[u8], flags: i32) -> Result<(), i32> {
    fsetxattr(fd, name, value, flags)
}

/// ACL xattr helpers — set_permissions uses fsetxattr on
/// system.posix_acl_access.
pub const ACL_ACCESS_XATTR: &[u8] = b"system.posix_acl_access";
pub const ACL_DEFAULT_XATTR: &[u8] = b"system.posix_acl_default";

pub fn fgetxattr_acl(fd: RawFd, which_default: bool, buf: &mut [u8]) -> Result<isize, i32> {
    let name: &[u8] = if which_default {
        ACL_DEFAULT_XATTR
    } else {
        ACL_ACCESS_XATTR
    };
    fgetxattr(fd, name, buf)
}

pub fn fgetxattr_acl_size(fd: RawFd, which_default: bool) -> Result<isize, i32> {
    let name: &[u8] = if which_default {
        ACL_DEFAULT_XATTR
    } else {
        ACL_ACCESS_XATTR
    };
    fgetxattr_size(fd, name)
}

pub fn fsetxattr_acl(fd: RawFd, which_default: bool, value: &[u8]) -> Result<(), i32> {
    let name: &[u8] = if which_default {
        ACL_DEFAULT_XATTR
    } else {
        ACL_ACCESS_XATTR
    };
    fsetxattr(fd, name, value, 0)
}

pub fn fremovexattr_acl(fd: RawFd, which_default: bool) -> Result<(), i32> {
    let name: &[u8] = if which_default {
        ACL_DEFAULT_XATTR
    } else {
        ACL_ACCESS_XATTR
    };
    fremovexattr(fd, name)
}

pub fn getxattr_acl_path(path: &[u8], which_default: bool, buf: &mut [u8]) -> Result<isize, i32> {
    let name: &[u8] = if which_default {
        ACL_DEFAULT_XATTR
    } else {
        ACL_ACCESS_XATTR
    };
    getxattr_path(path, name, buf)
}

pub fn getxattr_acl_size(path: &[u8], which_default: bool) -> Result<isize, i32> {
    let name: &[u8] = if which_default {
        ACL_DEFAULT_XATTR
    } else {
        ACL_ACCESS_XATTR
    };
    getxattr_path_size(path, name)
}

pub fn setxattr_acl_path(path: &[u8], which_default: bool, value: &[u8]) -> Result<(), i32> {
    let name: &[u8] = if which_default {
        ACL_DEFAULT_XATTR
    } else {
        ACL_ACCESS_XATTR
    };
    setxattr_path(path, name, value, 0)
}

// ------------------------------------------------------------------
// random / tempname
// ------------------------------------------------------------------

/// try_tempname_len equivalent: generate a random name using
/// letters+digits from /dev/urandom (gnulib uses getrandom).
pub fn try_tempname_len(len: usize, x_suffix_len: usize) -> Option<Vec<u8>> {
    // Base62 alphabet a-zA-Z0-9 — gnulib's letters[] order.
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if len <= x_suffix_len {
        return None;
    }
    let mut buf = vec![0u8; len - x_suffix_len];
    let mut rnd = [0u8; 8];
    // Read random bytes; fallback to getpid+time if urandom fails.
    let ok = {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut rnd))
            .is_ok()
    };
    let seed: u64 = if ok {
        u64::from_le_bytes(rnd)
    } else {
        (getpid() as u64) << 32 | (unsafe { libc::time(std::ptr::null_mut()) } as u32 as u64)
    };
    let mut state = seed;
    for b in buf.iter_mut() {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let v = state.wrapping_mul(0x2545F4914F6CDD1D);
        *b = LETTERS[(v % 62) as usize];
    }
    Some(buf)
}

/// mkstemp-style temp name in DIR with suffix: returns (name, fd=-1)
/// since force_link_at renames; we just generate candidate names.
pub fn tempname(dirfd: RawFd, dest_dir: &[u8], prefix: &[u8]) -> Option<Vec<u8>> {
    // force_link_at uses "CuXXXXXX" style names via gen_tempname_len.
    // We generate prefix + random suffix.
    for _ in 0..1024 {
        if let Some(rand) = try_tempname_len(8, 0) {
            let mut name = Vec::with_capacity(prefix.len() + rand.len());
            name.extend_from_slice(prefix);
            name.extend_from_slice(&rand);
            let full = if dest_dir.is_empty() {
                name.clone()
            } else {
                file_name_concat(dest_dir, &name)
            };
            // Try to create exclusively.
            match openat(
                dirfd,
                &name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            ) {
                Ok(fd) => {
                    let _ = close(fd);
                    let _ = unlinkat(dirfd, &name);
                    return Some(full);
                }
                Err(_) => continue,
            }
        }
    }
    None
}

// ------------------------------------------------------------------
// fdopendir/readdir for file-set (savedir) — minimal port
// ------------------------------------------------------------------

pub struct ReadDir {
    pub d_name: Vec<u8>,
    pub d_type: u8,
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
}

pub fn fdopendir(fd: RawFd) -> Result<Box<dyn Iterator<Item = ReadDir>>, i32> {
    // Minimal: read via getdents64 into buffer, parse entries.
    struct Dirs {
        fd: RawFd,
        buf: Vec<u8>,
        pos: usize,
        len: usize,
        eof: bool,
    }
    impl Iterator for Dirs {
        type Item = ReadDir;
        fn next(&mut self) -> Option<ReadDir> {
            loop {
                if self.pos >= self.len && !self.eof {
                    // refill
                    let n = unsafe {
                        libc::syscall(
                            libc::SYS_getdents64,
                            self.fd,
                            self.buf.as_mut_ptr(),
                            self.buf.len(),
                        )
                    };
                    if n <= 0 {
                        self.eof = true;
                        return None;
                    }
                    self.len = n as usize;
                    self.pos = 0;
                }
                if self.pos >= self.len {
                    return None;
                }
                // parse linux_dirent64: ino64(8) off64(8) reclen(2)
                // type(1) name[]
                let b = &self.buf[self.pos..self.len];
                if b.len() < 19 {
                    return None;
                }
                let ino = u64::from_le_bytes(b[0..8].try_into().unwrap());
                let off = i64::from_le_bytes(b[8..16].try_into().unwrap());
                let reclen = u16::from_le_bytes([b[16], b[17]]) as usize;
                let dtype = b[18];
                if reclen < 19 || self.pos + reclen > self.len {
                    return None;
                }
                let name_bytes = &b[19..reclen];
                let nul = name_bytes
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(name_bytes.len());
                let name = name_bytes[..nul].to_vec();
                self.pos += reclen;
                if name == b"." || name == b".." {
                    continue;
                }
                return Some(ReadDir {
                    d_name: name,
                    d_type: dtype,
                    d_ino: ino,
                    d_off: off,
                    d_reclen: reclen as u16,
                });
            }
        }
    }
    let it = Dirs {
        fd,
        buf: vec![0u8; 32768],
        pos: 0,
        len: 0,
        eof: false,
    };
    Ok(Box::new(it))
}

pub fn fdclosedir(_it: Box<dyn Iterator<Item = ReadDir>>) -> Result<(), i32> {
    Ok(())
}

// ------------------------------------------------------------------
// getenv / locale helpers
// ------------------------------------------------------------------

/// getenv wrapper.
pub fn getenv_bytes(name: &[u8]) -> Option<Vec<u8>> {
    let c = cstr(name);
    // SAFETY: environ access.
    let p = unsafe { libc::getenv(c.as_ptr()) };
    if p.is_null() {
        None
    } else {
        // SAFETY: getenv returns valid NUL-terminated string.
        let s = unsafe { std::ffi::CStr::from_ptr(p) };
        Some(s.to_bytes().to_vec())
    }
}

pub fn getenv(name: &str) -> Option<Vec<u8>> {
    getenv_bytes(name.as_bytes())
}

/// POSIXLY_CORRECT check.
pub fn posixly_correct() -> bool {
    getenv_bytes(b"POSIXLY_CORRECT").is_some()
}

/// LC_ALL/LANG UTF-8 detection for proper_name_lite.
pub fn is_utf8_locale() -> bool {
    // localcharset() == "UTF-8" equivalent.
    if let Some(v) = getenv_bytes(b"LC_ALL") {
        if v.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf-8"))
            || v.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf8"))
        {
            return true;
        }
        if !v.is_empty() {
            return false;
        }
    }
    if let Some(v) = getenv_bytes(b"LC_CTYPE") {
        if v.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf-8"))
            || v.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf8"))
        {
            return true;
        }
        if !v.is_empty() {
            return false;
        }
    }
    if let Some(v) = getenv_bytes(b"LANG") {
        if v.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf-8"))
            || v.windows(5).any(|w| w.eq_ignore_ascii_case(b"utf8"))
        {
            return true;
        }
    }
    // nl_langinfo(CODESET) fallback via setlocale is already done;
    // assume UTF-8 on modern Linux when nothing set.
    true
}

/// proper_name_lite(ascii, utf8): utf8 iff UTF-8 locale.
pub fn proper_name_lite(ascii: &'static str, utf8: &'static str) -> &'static str {
    if is_utf8_locale() {
        utf8
    } else {
        ascii
    }
}

/// isatty on stdin for stdin_tty flag.
pub fn stdin_is_tty() -> bool {
    isatty(0)
}

// silence unused import warnings
#[allow(unused_imports)]
use crate::quotearg::{quote_locale, quoteaf, quotef};

// ------------------------------------------------------------------
// Additional syscall wrappers used by the engine
// ------------------------------------------------------------------

pub fn linkat(srcdir: RawFd, src: &[u8], dstdir: RawFd, dst: &[u8], flags: i32) -> Result<(), i32> {
    let cs = cstr(src);
    let cd = cstr(dst);
    // SAFETY: paths valid.
    let r = unsafe { libc::linkat(srcdir, cs.as_ptr(), dstdir, cd.as_ptr(), flags) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn symlinkat(target: &[u8], newdirfd: RawFd, linkpath: &[u8]) -> Result<(), i32> {
    let ct = cstr(target);
    let cl = cstr(linkpath);
    // SAFETY: paths valid.
    let r = unsafe { libc::symlinkat(ct.as_ptr(), newdirfd, cl.as_ptr()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn mkfifoat(dirfd: RawFd, path: &[u8], mode: u32) -> Result<(), i32> {
    let c = cstr(path);
    // SAFETY: path valid.
    let r = unsafe { libc::mkfifoat(dirfd, c.as_ptr(), mode as libc::mode_t) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn mknodat(dirfd: RawFd, path: &[u8], mode: u32, dev: u64) -> Result<(), i32> {
    let c = cstr(path);
    // SAFETY: path valid; dev is dev_t.
    let r = unsafe { libc::mknodat(dirfd, c.as_ptr(), mode as libc::mode_t, dev as libc::dev_t) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn faccessat(dirfd: RawFd, path: &[u8], mode: i32, flags: i32) -> Result<(), i32> {
    let c = cstr(path);
    // SAFETY: path valid.
    let r = unsafe { libc::faccessat(dirfd, c.as_ptr(), mode, flags) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// copy_file_range(2); off_in/out None = NULL (use and advance fd offset).
pub fn copy_file_range(
    fd_in: RawFd,
    off_in: Option<&mut i64>,
    fd_out: RawFd,
    off_out: Option<&mut i64>,
    len: usize,
    flags: u32,
) -> Result<isize, i32> {
    let pin = off_in.map_or(std::ptr::null_mut(), |o| o as *mut i64);
    let pout = off_out.map_or(std::ptr::null_mut(), |o| o as *mut i64);
    // SAFETY: fds valid; pointers null or valid off_t*.
    let r = unsafe {
        libc::syscall(
            libc::SYS_copy_file_range,
            fd_in,
            pin,
            fd_out,
            pout,
            len,
            flags,
        )
    };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r as isize)
    }
}

/// fallocate(2) with mode flags (FALLOC_FL_PUNCH_HOLE=0x02,
/// FALLOC_FL_KEEP_SIZE=0x01, FALLOC_FL_ZERO_RANGE=0x10, COLLAPSE_RANGE=0x08).
pub fn fallocate(fd: RawFd, mode: i32, offset: i64, len: i64) -> Result<(), i32> {
    // SAFETY: fd valid.
    let r = unsafe { libc::fallocate(fd, mode, offset as libc::off_t, len as libc::off_t) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn posix_fadvise(fd: RawFd, offset: i64, len: i64, advise: i32) -> Result<(), i32> {
    // SAFETY: fd valid.
    let r = unsafe { libc::posix_fadvise(fd, offset as libc::off_t, len as libc::off_t, advise) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub const FADVISE_SEQUENTIAL: i32 = 2;
pub const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;

/// realpath(3) → canonicalize_file_name: absolute resolved path or None.
pub fn canonicalize_file_name(path: &[u8]) -> Option<Vec<u8>> {
    let c = cstr(path);
    // SAFETY: path valid; returned buffer must be freed.
    let p = unsafe { libc::realpath(c.as_ptr(), std::ptr::null_mut()) };
    if p.is_null() {
        None
    } else {
        // SAFETY: realpath allocated buffer.
        let s = unsafe { std::ffi::CStr::from_ptr(p) };
        let v = s.to_bytes().to_vec();
        unsafe { libc::free(p as *mut _) };
        Some(v)
    }
}

/// savedir(SAVEDIR_SORT_FASTREAD): on Linux D_INO_IN_DIRENT is true,
/// so FASTREAD == SORT_INODE — entries sorted by dirent d_ino.
/// Returns names in that order; Err(errno) on opendir/readdir/closedir
/// failure ("." and ".." excluded).
pub fn savedir_names(path: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    let c = cstr(path);
    // SAFETY: path valid.
    let d = unsafe { libc::opendir(c.as_ptr()) };
    if d.is_null() {
        return Err(errno());
    }
    let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
    loop {
        set_errno(0);
        // SAFETY: dirp valid.
        let de = unsafe { libc::readdir(d) };
        if de.is_null() {
            let e = errno();
            if e != 0 {
                unsafe { libc::closedir(d) };
                return Err(e);
            }
            break;
        }
        // SAFETY: d_name is a NUL-terminated array; d_ino is the inode.
        let name = unsafe { std::ffi::CStr::from_ptr((*de).d_name.as_ptr()) };
        let n = name.to_bytes();
        if n == b"." || n == b".." {
            continue;
        }
        entries.push((unsafe { (*de).d_ino } as u64, n.to_vec()));
    }
    // SAFETY: dirp valid.
    if unsafe { libc::closedir(d) } != 0 {
        return Err(errno());
    }
    // direntry_cmp_inode: sort by d_ino. Stable sort approximates
    // qsort_r for the (rare) equal-inode case.
    entries.sort_by_key(|e| e.0);
    Ok(entries.into_iter().map(|e| e.1).collect())
}

/// yesno(): read a line from stdin, rpmatch it.
/// ENABLE_NLS path: getline + rpmatch("^[yY]"/"^[nN]" or nl_langinfo).
pub fn yesno() -> bool {
    use std::io::Read;
    let mut buf = Vec::new();
    // getline equivalent: read until \n or EOF.
    let mut byte = [0u8; 1];
    loop {
        match std::io::stdin().read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
            }
        }
    }
    rpmatch(&buf) > 0
}

/// rpmatch(): POSIX yes/no regex match. Returns 1 yes, -1 no, 0 neither.
/// Patterns come from nl_langinfo when POSIXLY_CORRECT, else the
/// gnulib catalog defaults "^[yY]" / "^[nN]" (no SigmaOS translations).
pub fn rpmatch(response: &[u8]) -> i32 {
    let posix = posixly_correct();
    let yespat = if posix {
        nl_langinfo_str(libc::YESEXPR).unwrap_or_else(|| b"^[yY]".to_vec())
    } else {
        b"^[yY]".to_vec()
    };
    if regex_match(&yespat, response) {
        return 1;
    }
    let nopat = if posix {
        nl_langinfo_str(libc::NOEXPR).unwrap_or_else(|| b"^[nN]".to_vec())
    } else {
        b"^[nN]".to_vec()
    };
    if regex_match(&nopat, response) {
        return -1;
    }
    0
}

fn nl_langinfo_str(item: libc::nl_item) -> Option<Vec<u8>> {
    // SAFETY: nl_langinfo returns a static C string.
    unsafe {
        let p = libc::nl_langinfo(item);
        if p.is_null() {
            return None;
        }
        let s = std::ffi::CStr::from_ptr(p);
        if s.to_bytes().is_empty() {
            return None;
        }
        Some(s.to_bytes().to_vec())
    }
}

/// Minimal regex matcher for locale yesexpr/noexpr patterns:
/// supports ^ $ anchors, [set] / [^set] / [a-z] classes, '.' wildcard,
/// and literal bytes. Anything else falls back to prefix compare.
fn regex_match(pat: &[u8], text: &[u8]) -> bool {
    let mut p = 0usize;
    let mut t = 0usize;
    let anchored_start = pat.first() == Some(&b'^');
    if anchored_start {
        p += 1;
    }
    let mut first = true;
    loop {
        if p >= pat.len() {
            // trailing '$' handled below; end of pattern
            if pat.get(p.wrapping_sub(1)) == Some(&b'$') {
                // unreachable in practice
            }
            return if anchored_start {
                t <= text.len()
            } else {
                t > 0 || first
            };
        }
        let pc = pat[p];
        if pc == b'$' && p + 1 == pat.len() {
            return t == text.len();
        }
        if pc == b'[' {
            // char class
            p += 1;
            let mut negate = false;
            if p < pat.len() && (pat[p] == b'^' || pat[p] == b'!') {
                negate = true;
                p += 1;
            }
            let mut matched = false;
            let mut prev: Option<u8> = None;
            while p < pat.len() && pat[p] != b']' {
                if pat[p] == b'-' && prev.is_some() && p + 1 < pat.len() && pat[p + 1] != b']' {
                    let lo = prev.unwrap();
                    let hi = pat[p + 1];
                    if t < text.len() && text[t] >= lo && text[t] <= hi {
                        matched = true;
                    }
                    prev = None;
                    p += 2;
                    continue;
                }
                let ch = pat[p];
                if t < text.len() && text[t] == ch {
                    matched = true;
                }
                prev = Some(ch);
                p += 1;
            }
            if p >= pat.len() {
                return false; // unterminated class
            }
            p += 1; // skip ']'
            if matched == negate {
                return false;
            }
            if t >= text.len() {
                return false;
            }
            t += 1;
        } else if pc == b'.' {
            if t >= text.len() {
                return false;
            }
            t += 1;
            p += 1;
        } else if pc == b'\\' && p + 1 < pat.len() {
            p += 1;
            if t >= text.len() || text[t] != pat[p] {
                return false;
            }
            t += 1;
            p += 1;
        } else {
            if t >= text.len() || text[t] != pc {
                return false;
            }
            t += 1;
            p += 1;
        }
        first = false;
        if !anchored_start && t > 0 {
            // unanchored: once first char consumed we're committed;
            // regexec semantics would retry at later offsets, but
            // locale patterns are always ^-anchored in practice.
        }
    }
}

// utimecmp.c port — gnulib utimecmpat with UTIMECMP_TRUNCATE_SOURCE.
//
// SYSCALL_RESOLUTION: HAVE_UTIMENSAT on Linux → 1 (best settable/statable
// resolution is 1ns).  _PC_TIMESTAMP_RESOLUTION is not defined by glibc on
// Linux, so the pathconf shortcut is compiled out, matching gnulib.
const UTIME_BILLION: i64 = 1_000_000_000;
const SYSCALL_RESOLUTION: i64 = 1;

/// struct fs_res — per-device timestamp-resolution cache entry.
#[derive(Clone, Copy)]
struct FsRes {
    resolution: i64, // 2*BILLION upper bound, or exact power-of-10/2e9
    exact: bool,
}

static FS_RES_CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u64, FsRes>>> =
    std::sync::OnceLock::new();

fn stat_mtime_ns(st: &libc::stat) -> i64 {
    st.st_mtime_nsec
}
fn stat_atime_ns(st: &libc::stat) -> i64 {
    st.st_atime_nsec
}
fn stat_ctime_ns(st: &libc::stat) -> i64 {
    st.st_ctime_nsec
}

fn gl_cmp(a: i64, b: i64) -> i32 {
    (a > b) as i32 - (a < b) as i32
}

/// utimecmpat(dfd, dst_name, dst_stat, src_stat, options &
/// UTIMECMP_TRUNCATE_SOURCE): -1/0/1, or -2 when the exact answer cannot
/// be determined (fs probe failed).
pub fn utimecmpat(
    dfd: RawFd,
    dst_name: &[u8],
    dst_stat: &libc::stat,
    src_stat: &libc::stat,
    truncate_source: bool,
) -> i32 {
    let dst_s = dst_stat.st_mtime;
    let mut src_s = src_stat.st_mtime;
    let dst_ns = stat_mtime_ns(dst_stat);
    let mut src_ns = stat_mtime_ns(src_stat);

    if truncate_source {
        // Quick exits: worst resolution is 2s.
        if dst_s == src_s && dst_ns == src_ns {
            return 0;
        }
        if dst_s <= src_s - 2 {
            return -1;
        }
        if src_s <= dst_s - 2 {
            return 1;
        }

        // Per-device resolution cache (gnulib static Hash_table).
        let cache =
            FS_RES_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
        let mut guard = cache.lock().unwrap();
        let dst_res = guard.entry(dst_stat.st_dev).or_insert(FsRes {
            resolution: 2 * UTIME_BILLION,
            exact: false,
        });

        let mut res = dst_res.resolution;

        if !dst_res.exact {
            // Deduce an upper bound on resolution from dst's timestamps.
            let dst_a_s = dst_stat.st_atime;
            let dst_c_s = dst_stat.st_ctime;
            let dst_m_s = dst_s;
            let dst_a_ns = stat_atime_ns(dst_stat);
            let dst_c_ns = stat_ctime_ns(dst_stat);
            let dst_m_ns = dst_ns;

            let odd_second = (dst_a_s | dst_c_s | dst_m_s) & 1 != 0;

            // SYSCALL_RESOLUTION (1) != BILLION branch.
            let mut a = dst_a_ns;
            let mut c = dst_c_ns;
            let mut m = dst_m_ns;
            let sr10 = SYSCALL_RESOLUTION * 10;

            if ((a % sr10) | (c % sr10) | (m % sr10)) != 0 {
                res = SYSCALL_RESOLUTION;
            } else {
                res = sr10;
                a /= sr10;
                c /= sr10;
                m /= sr10;
                while res < dst_res.resolution && ((a % 10) | (c % 10) | (m % 10)) == 0 {
                    if res == UTIME_BILLION {
                        if !odd_second {
                            res *= 2;
                        }
                        break;
                    }
                    res *= 10;
                    a /= 10;
                    c /= 10;
                    m /= 10;
                }
            }

            if SYSCALL_RESOLUTION < res {
                // Ignore src timestamp info necessarily lost via utimens.
                src_ns -= src_ns % SYSCALL_RESOLUTION;

                // Wide disagreement → answer directly, no fs probe.
                let s = src_s & !(if res == 2 * UTIME_BILLION { 1 } else { 0 });
                if src_s < dst_s || (src_s == dst_s && src_ns <= dst_ns) {
                    return 1;
                }
                if dst_s < s || (dst_s == s && dst_ns < src_ns - src_ns % res) {
                    return -1;
                }

                // Probe: set mtime to a value with trailing digits changed.
                let mut timespec = [
                    libc::timespec {
                        tv_sec: dst_a_s,
                        tv_nsec: dst_a_ns,
                    },
                    libc::timespec {
                        tv_sec: dst_m_s | if res == 2 * UTIME_BILLION { 1 } else { 0 },
                        tv_nsec: dst_m_ns + res / 9,
                    },
                ];

                if utimensat_times(dfd, dst_name, &timespec, libc::AT_SYMLINK_NOFOLLOW).is_err() {
                    return -2;
                }

                // Read back the mtime that was actually set.
                let stat_result = stat_at(dfd, dst_name, false);
                let changed = match &stat_result {
                    Ok(st) => (st.st_mtime ^ dst_m_s) != 0 || stat_mtime_ns(st) ^ dst_m_ns != 0,
                    Err(_) => true,
                };
                if changed {
                    // Restore mtime as best we can.
                    timespec[1] = libc::timespec {
                        tv_sec: dst_m_s,
                        tv_nsec: dst_m_ns,
                    };
                    let _ = utimensat_times(dfd, dst_name, &timespec, libc::AT_SYMLINK_NOFOLLOW);
                }
                let dst_status = match stat_result {
                    Ok(st) => st,
                    Err(_) => return -2,
                };

                // Exact resolution from the read-back mtime.
                let old_res = res;
                let mut a2 = UTIME_BILLION * (dst_status.st_mtime & 1) + stat_mtime_ns(&dst_status);
                res = SYSCALL_RESOLUTION;
                a2 /= res;
                while a2 % 10 == 0 {
                    if res == UTIME_BILLION {
                        res *= 2;
                        break;
                    }
                    res *= 10;
                    if res == old_res {
                        break;
                    }
                    a2 /= 10;
                }
            }

            dst_res.resolution = res;
            dst_res.exact = true;
        }

        // Truncate the source timestamp to the destination resolution.
        src_s &= !(if res == 2 * UTIME_BILLION { 1 } else { 0 });
        src_ns -= src_ns % res;
    }

    gl_cmp(dst_s, src_s)
        + if dst_s == src_s {
            gl_cmp(dst_ns, src_ns)
        } else {
            0
        }
}

/// gnulib UTIMECMP_TRUNCATE_SOURCE flag value (internal to utimecmp.c).
pub const UTIMECMP_TRUNCATE_SOURCE: i32 = 1;

// ------------------------------------------------------------------
// same.c same_nameat — dirfd-relative variant (CHECK_TRUNCATION on)
// ------------------------------------------------------------------

/// _PC_NAME_MAX via fpathconf; 255 on Linux filesystems.
pub fn fpathconf_name_max(fd: RawFd) -> i64 {
    // SAFETY: fd valid.
    let r = unsafe { libc::fpathconf(fd, libc::_PC_NAME_MAX) };
    r as i64
}

/// same_nameat(source_dfd, source, dest_dfd, dest): basename compare +
/// parent-dir dev/ino compare. Errors exit(1) like gnulib error(1,..).
pub fn same_nameat(source_dfd: RawFd, source: &[u8], dest_dfd: RawFd, dest: &[u8]) -> bool {
    // Compare the basenames.
    let sb = last_component(source);
    let db = last_component(dest);
    let sblen = base_len(sb);
    let dblen = base_len(db);
    let identical = sblen == dblen && sb[..sblen] == db[..dblen];
    let mut compare_dirs = identical;

    // CHECK_TRUNCATION (HAVE_LONG_FILE_NAMES): names sharing the first
    // _POSIX_NAME_MAX (255) bytes are compared via the parent dirs too.
    const SLEN_MAX: usize = 255;
    let min_baselen = sblen.min(dblen);
    if SLEN_MAX <= min_baselen && sb[..SLEN_MAX] == db[..SLEN_MAX] {
        compare_dirs = true;
    }

    if !compare_dirs {
        return false;
    }

    // Compare the parent directories (via device and inode numbers).
    let sdir = dir_name(source);
    let sst = match stat_at(source_dfd, &sdir, false) {
        Ok(s) => s,
        Err(e) => {
            error(1, e, &sdir);
            unreachable!()
        }
    };
    let ddir = dir_name(dest);

    // gnulib opens the dest dir with O_SEARCH|O_CLOEXEC|O_DIRECTORY
    // (== O_PATH|O_CLOEXEC|O_DIRECTORY on Linux) and fstats it, so
    // symlinks in the dest path are followed.
    let mut same = false;
    let mut destdir_errno: i32 = 0;
    match openat(
        dest_dfd,
        &ddir,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    ) {
        Ok(dfd) => {
            match fstat(dfd) {
                Ok(dst) => {
                    if same_file(&sst, &dst) {
                        same = identical;
                        if !same {
                            let name_max = fpathconf_name_max(dfd);
                            if name_max < 0 {
                                destdir_errno = errno();
                            } else {
                                let nm = name_max as usize;
                                same = nm <= min_baselen && sb[..nm] == db[..nm];
                            }
                        }
                    }
                }
                Err(e) => destdir_errno = e,
            }
            let _ = close(dfd);
        }
        Err(e) => destdir_errno = e,
    }
    if destdir_errno != 0 {
        // Shouldn't happen.
        error(1, destdir_errno, &ddir);
    }
    same
}

/// same_name(source, dest) — both at AT_FDCWD.
pub fn same_name_at_fdcwd(source: &[u8], dest: &[u8]) -> bool {
    same_nameat(AT_FDCWD, source, AT_FDCWD, dest)
}

// ------------------------------------------------------------------
// stat field helpers (stat-size.h / stat-time.h)
// ------------------------------------------------------------------

/// STP_BLKSIZE: st_blksize if 0 < blksize <= SIZE_MAX/8+1 else DEV_BSIZE.
pub fn stp_blksize(st: &libc::stat) -> i64 {
    let b = st.st_blksize;
    if 0 < b && (b as u64) <= (usize::MAX as u64) / 8 + 1 {
        b
    } else {
        4096
    }
}

/// STP_NBLOCKS: raw st_blocks (gnulib does not clamp).
pub fn stp_nblocks(st: &libc::stat) -> i64 {
    st.st_blocks
}

/// ST_NBLOCKSIZE = 512 on Linux (S_BLKSIZE).
pub const ST_NBLOCKSIZE: i64 = 512;

/// io_blksize (src/ioblksize.h): min IO_BUFSIZE=256KiB rounded up to a
/// multiple of the stat blocksize; power-of-2 for non-pow2 regular
/// files; capped at IDX_MAX/2+1.
pub fn io_blksize(st: &libc::stat) -> usize {
    const IO_BUFSIZE: usize = 256 * 1024;
    let bs = stp_blksize(st);
    let mut blocksize: usize = if bs <= 0 { IO_BUFSIZE } else { bs as usize };
    blocksize += (IO_BUFSIZE - 1) - (IO_BUFSIZE - 1) % blocksize;
    let mode = st.st_mode;
    if mode & S_IFMT == S_IFREG && blocksize & (blocksize - 1) != 0 {
        // next power of two
        let mut p = 1usize;
        while p < blocksize {
            p <<= 1;
        }
        blocksize = p;
    }
    let cap = (usize::MAX / 2) + 1;
    blocksize.min(cap)
}

/// buffer_lcm(a, b, lcm_max): lcm if in range else a; cap at lcm_max.
pub fn buffer_lcm(a: usize, b: usize, lcm_max: usize) -> usize {
    let size = if a == 0 {
        if b == 0 {
            8 * 1024
        } else {
            b
        }
    } else if b != 0 {
        // gcd
        let (mut m, mut n) = (a, b);
        while n != 0 {
            let r = m % n;
            m = n;
            n = r;
        }
        let n = m; // gcd
        let q = a / n;
        let lcm = q.wrapping_mul(b);
        if lcm <= lcm_max && lcm / b == q {
            return lcm;
        }
        a
    } else {
        a
    };
    if size <= lcm_max {
        size
    } else {
        lcm_max
    }
}

/// get_stat_atime/get_stat_mtime → timespec pair for utimens.
pub fn stat_times(st: &libc::stat) -> [libc::timespec; 2] {
    [st_atime_ts(st), st_mtime_ts(st)]
}

/// SAME_OWNER_AND_GROUP.
pub fn same_owner_and_group(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_uid == b.st_uid && a.st_gid == b.st_gid
}

// ------------------------------------------------------------------
// dirfd/flag syscall wrappers used by the engine
// ------------------------------------------------------------------

/// mkdirat(dirfd, path, mode).
pub fn mkdirat(dirfd: RawFd, path: &[u8], mode: u32) -> Result<(), i32> {
    let c = cstr(path);
    // SAFETY: path valid.
    let r = unsafe { libc::mkdirat(dirfd, c.as_ptr(), mode as libc::mode_t) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// fchmod_or_lchmod(desc, dirfd, name, mode): fchmod when desc >= 0.
pub fn fchmod_or_lchmod(desc: RawFd, dirfd: RawFd, name: &[u8], mode: u32) -> Result<(), i32> {
    if desc >= 0 {
        return fchmod(desc, mode);
    }
    lchmodat(dirfd, name, mode)
}

/// fchown_or_lchown(desc, dirfd, name, uid, gid): fchown when desc >= 0.
/// uid/gid of u32::MAX mean "don't change" (gnulib uses -1).
pub fn fchown_or_lchown(
    desc: RawFd,
    dirfd: RawFd,
    name: &[u8],
    uid: u32,
    gid: u32,
) -> Result<(), i32> {
    if desc >= 0 {
        return fchown(desc, uid, gid);
    }
    lchownat(dirfd, name, uid, gid)
}

/// fdutimensat(fd, dirfd, name, times, atflag) — gnulib utimens.c:
/// futimens when fd >= 0 (fallback to utimensat only on ENOSYS),
/// else utimensat(dirfd, name, times, atflag).
pub fn fdutimensat(
    fd: RawFd,
    dirfd: RawFd,
    name: &[u8],
    times: &[libc::timespec; 2],
    atflag: i32,
) -> Result<(), i32> {
    let mut result: i32 = 1; // gnulib sentinel: "not attempted"
    let mut err = 0;
    if fd >= 0 {
        match futimens(fd, times) {
            Ok(()) => result = 0,
            Err(e) => {
                result = -1;
                err = e;
            }
        }
    }
    let need_fallback = fd < 0 || (result == -1 && err == libc::ENOSYS);
    if !name.is_empty() && need_fallback {
        return utimensat_times(dirfd, name, times, atflag);
    }
    if result == 1 {
        return Err(libc::EBADF);
    }
    if result == -1 {
        Err(err)
    } else {
        Ok(())
    }
}

/// full_write_n(): like write_full but returns bytes written
/// (gnulib full_write semantics: loops on EINTR/partial writes,
/// stops at first error returning count so far).
pub fn full_write_n(fd: RawFd, buf: &[u8]) -> isize {
    let mut written: isize = 0;
    let mut rest = buf;
    while !rest.is_empty() {
        match write(fd, rest) {
            Ok(0) => break,
            Ok(n) => {
                written += n;
                rest = &rest[n as usize..];
            }
            Err(e) if e == libc::EINTR => continue,
            Err(_) => break,
        }
    }
    written
}

// ------------------------------------------------------------------
// force_linkat / force_symlinkat (gnulib force-link.c / force-symlink.c)
// ------------------------------------------------------------------

/// Return convention shared by force_linkat/force_symlinkat:
/// Ok(-1) success & dst existed; Ok(0) success & dst new;
/// Err(errno) failure. (gnulib returns the errno value directly.)
pub type ForceResult = Result<i32, i32>;

fn samedir_template(dstname: &[u8]) -> Vec<u8> {
    // last_component(dstname) - dstname = dir prefix length.
    let lc_off = last_component_off(dstname);
    // strip trailing slashes of the dir part like last_component does?
    // C: dstdirlen = last_component(dstname) - dstname — includes any
    // slashes before the basename.
    let mut v = Vec::with_capacity(lc_off + 8);
    v.extend_from_slice(&dstname[..lc_off]);
    v.extend_from_slice(b"CuXXXXXX");
    v
}

const TEMP_LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// try_tempname_len with a callback: dsttmp is the full relative
/// template (dir prefix + "CuXXXXXX"); its trailing X's are replaced
/// with random letters and f(candidate) is called with the full
/// relative candidate path until it returns true. Returns the winning
/// candidate path, or None after attempts are exhausted.
fn try_tempname<F: FnMut(&[u8]) -> bool>(
    dsttmp: &[u8],
    x_suffix_len: usize,
    mut f: F,
) -> Option<Vec<u8>> {
    // Count trailing X's within the last x_suffix_len bytes.
    let xcount = dsttmp
        .iter()
        .rev()
        .take(x_suffix_len)
        .take_while(|&&c| c == b'X')
        .count();
    if xcount == 0 {
        return None;
    }
    let base_len = dsttmp.len() - xcount;
    let mut seed = {
        use std::io::Read;
        let mut b = [0u8; 8];
        let ok = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut b))
            .is_ok();
        if ok {
            u64::from_le_bytes(b)
        } else {
            ((getpid() as u64) << 32) | (unsafe { libc::time(std::ptr::null_mut()) } as u32 as u64)
        }
    };
    let mut next = move || {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545F4914F6CDD1D)
    };
    for _ in 0..10000 {
        let mut cand = Vec::with_capacity(dsttmp.len());
        cand.extend_from_slice(&dsttmp[..base_len]);
        for _ in 0..xcount {
            cand.push(TEMP_LETTERS[(next() % 62) as usize]);
        }
        if f(&cand) {
            return Some(cand);
        }
    }
    None
}

/// force_linkat(srcdir, srcname, dstdir, dstname, flags, force):
/// gnulib force-link.c. dstname is relative to dstdir; the temp name
/// is created next to it (same directory) then renamed over dstname.
/// Returns Ok(-1) success+existed, Ok(0) success+new, Err(errno).
pub fn force_linkat(
    srcdir: RawFd,
    srcname: &[u8],
    dstdir: RawFd,
    dstname: &[u8],
    flags: i32,
    force: bool,
) -> ForceResult {
    let link_errno = match linkat(srcdir, srcname, dstdir, dstname, flags) {
        Ok(()) => 0,
        Err(e) => e,
    };
    if !force || link_errno != libc::EEXIST {
        return if link_errno == 0 {
            Ok(0)
        } else {
            Err(link_errno)
        };
    }
    let dsttmp = samedir_template(dstname);
    let mut err: i32;
    match try_tempname(&dsttmp, 6, |cand| {
        linkat(srcdir, srcname, dstdir, cand, flags).is_ok()
    }) {
        None => {
            err = errno();
            if err == 0 {
                err = libc::EEXIST;
            }
        }
        Some(tmpname) => {
            err = match rename_at(dstdir, &tmpname, dstdir, dstname) {
                Ok(()) => -1,
                Err(e) => e,
            };
            // Always unlink dsttmp (rename may be a no-op for hardlinks).
            let _ = unlinkat(dstdir, &tmpname);
        }
    }
    if err > 0 {
        Err(err)
    } else {
        Ok(err)
    }
}

/// force_symlinkat(srcname, dstdir, dstname, force):
/// gnulib force-symlink.c. dstname relative to dstdir.
/// Returns Ok(-1) success+existed, Ok(0) success+new, Err(errno).
pub fn force_symlinkat(srcname: &[u8], dstdir: RawFd, dstname: &[u8], force: bool) -> ForceResult {
    let sym_errno = match symlinkat(srcname, dstdir, dstname) {
        Ok(()) => 0,
        Err(e) => e,
    };
    if !force || sym_errno != libc::EEXIST {
        return if sym_errno == 0 {
            Ok(0)
        } else {
            Err(sym_errno)
        };
    }
    let dsttmp = samedir_template(dstname);
    let mut err: i32;
    match try_tempname(&dsttmp, 6, |cand| symlinkat(srcname, dstdir, cand).is_ok()) {
        None => {
            err = errno();
            if err == 0 {
                err = libc::EEXIST;
            }
        }
        Some(tmpname) => match rename_at(dstdir, &tmpname, dstdir, dstname) {
            Ok(()) => {
                // Don't worry about renameat being a no-op.
                err = -1;
            }
            Err(e) => {
                err = e;
                let _ = unlinkat(dstdir, &tmpname);
            }
        },
    }
    if err > 0 {
        Err(err)
    } else {
        Ok(err)
    }
}

// ------------------------------------------------------------------
// clone error classifiers (copy.c)
// ------------------------------------------------------------------

/// is_terminal_error: FICLONE/copy_file_range terminal failures.
pub fn is_terminal_error(err: i32) -> bool {
    err == libc::EIO || err == libc::ENOMEM || err == libc::ENOSPC || err == libc::EDQUOT
}

/// is_CLONENOTSUP: clone operation unsupported/not allowed.
pub fn is_clonentsup(err: i32) -> bool {
    err == libc::ENOSYS
        || err == libc::ENOTTY
        || is_enotsup(err)
        || err == libc::EINVAL
        || err == libc::EBADF
        || err == libc::EXDEV
        || err == libc::ETXTBSY
        || err == libc::EPERM
        || err == libc::EACCES
}

/// readlinkat existence probe: Ok(()) iff dst is a symlink.
pub fn is_symlink_at(dirfd: RawFd, name: &[u8]) -> bool {
    areadlinkat(dirfd, name).is_ok()
}
