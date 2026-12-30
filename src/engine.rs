//! Copy engine — faithful port of coreutils-9.7 src/copy.c.
#![allow(missing_docs)]

use crate::options::*;
use crate::quotearg::{quoteaf, quotef};
use crate::sets;
use crate::util;
use crate::{acl, backup, xattr};
use std::cell::Cell;
use std::io::Write;
use std::os::fd::RawFd;

// ------------------------------------------------------------------
// copy_debug — copy.c's file-scope static.
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum DebugVal {
    Unknown,
    No,
    Yes,
    External,
    ExternalInternal,
    Avoided,
    Unsupported,
}

#[derive(Clone, Copy)]
struct CopyDebug {
    offload: DebugVal,
    reflink: DebugVal,
    sparse_detection: DebugVal,
}

impl Default for CopyDebug {
    fn default() -> Self {
        Self {
            offload: DebugVal::Unknown,
            reflink: DebugVal::Unknown,
            sparse_detection: DebugVal::Unknown,
        }
    }
}

thread_local! {
    static COPY_DEBUG: Cell<CopyDebug> = Cell::new(CopyDebug::default());
    static TOP_SRC: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    static TOP_DST: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn dbg_set_offload(v: DebugVal) {
    COPY_DEBUG.with(|c| {
        let mut d = c.get();
        d.offload = v;
        c.set(d);
    });
}
fn dbg_set_reflink(v: DebugVal) {
    COPY_DEBUG.with(|c| {
        let mut d = c.get();
        d.reflink = v;
        c.set(d);
    });
}
fn dbg_set_sparse(v: DebugVal) {
    COPY_DEBUG.with(|c| {
        let mut d = c.get();
        d.sparse_detection = v;
        c.set(d);
    });
}
fn dbg_get() -> CopyDebug {
    COPY_DEBUG.with(Cell::get)
}

fn dbg_str(v: DebugVal) -> &'static str {
    match v {
        DebugVal::No => "no",
        DebugVal::Yes => "yes",
        DebugVal::Avoided => "avoided",
        DebugVal::Unsupported => "unsupported",
        _ => "unknown",
    }
}

fn dbg_sparse_str(v: DebugVal) -> &'static str {
    match v {
        DebugVal::No => "no",
        DebugVal::Yes => "zeros",
        DebugVal::External => "SEEK_HOLE",
        DebugVal::ExternalInternal => "SEEK_HOLE + zeros",
        _ => "unknown",
    }
}

/// Bitwise copy of a libc::stat (POD; stat is not Clone in libc).
fn st_copy(st: &libc::stat) -> libc::stat {
    unsafe { std::ptr::read(st) }
}

fn top_level_names() -> (Vec<u8>, Vec<u8>) {
    (
        TOP_SRC.with(|c| c.borrow().clone()),
        TOP_DST.with(|c| c.borrow().clone()),
    )
}

/// emit_debug(): "copy offload: %s, reflink: %s, sparse detection: %s\n".
fn emit_debug(x: &CpOptions) {
    if !x.hard_link && !x.symbolic_link && x.data_copy_required {
        let d = dbg_get();
        let line = format!(
            "copy offload: {}, reflink: {}, sparse detection: {}\n",
            dbg_str(d.offload),
            dbg_str(d.reflink),
            dbg_sparse_str(d.sparse_detection)
        );
        let _ = std::io::stdout().write_all(line.as_bytes());
    }
}

// ------------------------------------------------------------------
// Message helpers — quoteaf (shell-escape+colon) by default.
// ------------------------------------------------------------------

fn msg1(pre: &[u8], a: &[u8], post: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(pre.len() + a.len() + post.len() + 8);
    m.extend_from_slice(pre);
    m.extend_from_slice(&quoteaf(a));
    m.extend_from_slice(post);
    m
}

fn msg2(pre: &[u8], a: &[u8], mid: &[u8], b: &[u8], post: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(pre.len() + a.len() + mid.len() + b.len() + post.len() + 8);
    m.extend_from_slice(pre);
    m.extend_from_slice(&quoteaf(a));
    m.extend_from_slice(mid);
    m.extend_from_slice(&quoteaf(b));
    m.extend_from_slice(post);
    m
}

fn out1(s: &[u8]) {
    let _ = std::io::stdout().write_all(s);
}

// ------------------------------------------------------------------
// punch_hole / create_hole / write_zeros
// ------------------------------------------------------------------

fn punch_hole(fd: RawFd, offset: i64, length: i64) -> Result<(), i32> {
    util::fallocate(
        fd,
        util::FALLOC_FL_PUNCH_HOLE | util::FALLOC_FL_KEEP_SIZE,
        offset,
        length,
    )
}

/// create_hole(): lseek(fd, size, SEEK_CUR) then optional punch_hole.
fn create_hole(fd: RawFd, name: &[u8], punch: bool, size: i64) -> bool {
    let file_end = match util::lseek(fd, size, libc::SEEK_CUR) {
        Ok(v) => v,
        Err(e) => {
            util::error(0, e, &msg1(b"cannot lseek ", name, b""));
            return false;
        }
    };
    if punch {
        if let Err(e) = punch_hole(fd, file_end - size, size) {
            util::error(0, e, &msg1(b"error deallocating ", name, b""));
            return false;
        }
    }
    true
}

/// write_zeros(): write N_BYTES of zeros.
fn write_zeros(fd: RawFd, mut n_bytes: i64) -> bool {
    const NZ: usize = 128 * 1024;
    let zeros = vec![0u8; NZ];
    while n_bytes > 0 {
        let n = (NZ as i64).min(n_bytes) as usize;
        if util::full_write_n(fd, &zeros[..n]) != n as isize {
            return false;
        }
        n_bytes -= n as i64;
    }
    true
}

// ------------------------------------------------------------------
// sparse_copy — copy.c sparse_copy()
// ------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn sparse_copy(
    src_fd: RawFd,
    dest_fd: RawFd,
    abuf: &mut Option<Vec<u8>>,
    buf_size: usize,
    hole_size: usize,
    punch_holes: bool,
    allow_reflink: bool,
    src_name: &[u8],
    dst_name: &[u8],
    max_n_read0: u64,
    total_n_read: &mut i64,
    last_write_made_hole: &mut bool,
) -> bool {
    *last_write_made_hole = false;
    *total_n_read = 0;
    let mut max_n_read = max_n_read0;

    {
        let d = dbg_get();
        if d.sparse_detection == DebugVal::Unknown {
            dbg_set_sparse(if hole_size != 0 {
                DebugVal::Yes
            } else {
                DebugVal::No
            });
        } else if hole_size != 0 && d.sparse_detection == DebugVal::External {
            dbg_set_sparse(DebugVal::ExternalInternal);
        }
    }

    // If not looking for holes, use copy_file_range if functional,
    // but don't use if reflink disallowed as that may be implicit.
    if hole_size == 0 && allow_reflink {
        // copy_max = MIN(SSIZE_MAX, SIZE_MAX) >> 30 << 30
        const COPY_MAX: u64 = ((i64::MAX as u64) >> 30) << 30;
        while max_n_read != 0 {
            let want = max_n_read.min(COPY_MAX) as usize;
            match util::copy_file_range(src_fd, None, dest_fd, None, want, 0) {
                Ok(0) => {
                    if *total_n_read == 0 {
                        break;
                    }
                    dbg_set_offload(DebugVal::Yes);
                    return true;
                }
                Ok(n) => {
                    dbg_set_offload(DebugVal::Yes);
                    max_n_read -= n as u64;
                    *total_n_read += n as i64;
                }
                Err(e) => {
                    dbg_set_offload(DebugVal::Unsupported);
                    if *total_n_read == 0 && util::is_clonentsup(e) {
                        break;
                    }
                    if *total_n_read == 0 && e == libc::ENOENT {
                        break;
                    }
                    if e == libc::EINTR {
                        continue;
                    }
                    util::error(
                        0,
                        e,
                        &msg2(b"error copying ", src_name, b" to ", dst_name, b""),
                    );
                    return false;
                }
            }
        }
    } else {
        dbg_set_offload(DebugVal::Avoided);
    }

    let mut make_hole = false;
    let mut psize: i64 = 0;

    while max_n_read != 0 {
        if abuf.is_none() {
            *abuf = Some(vec![0u8; buf_size]);
        }
        let buf = abuf.as_mut().unwrap();
        let want = max_n_read.min(buf_size as u64) as usize;
        let n_read = match util::read(src_fd, &mut buf[..want]) {
            Ok(n) => n as usize,
            Err(e) => {
                if e == libc::EINTR {
                    continue;
                }
                util::error(0, e, &msg1(b"error reading ", src_name, b""));
                return false;
            }
        };
        if n_read == 0 {
            break;
        }
        max_n_read -= n_read as u64;
        *total_n_read += n_read as i64;

        // Loop over the input buffer in chunks of hole_size.
        let mut csize: usize = if hole_size != 0 { hole_size } else { buf_size };
        let mut coff = 0usize; // cbuf
        let mut poff = 0usize; // pbuf
        let mut n_left = n_read;

        while n_left != 0 {
            let prev_hole = make_hole;
            csize = csize.min(n_left);

            if hole_size != 0 && csize != 0 {
                make_hole = util::is_nul(&buf[coff..coff + csize]);
            }

            let transition = (make_hole != prev_hole) && psize != 0;
            let last_chunk = (n_left == csize && !make_hole) || csize == 0;

            if transition || last_chunk {
                if !transition {
                    psize += csize as i64;
                }
                if !prev_hole {
                    if util::full_write_n(dest_fd, &buf[poff..poff + psize as usize])
                        != psize as isize
                    {
                        util::error(0, util::errno(), &msg1(b"error writing ", dst_name, b""));
                        return false;
                    }
                } else if !create_hole(dest_fd, dst_name, punch_holes, psize) {
                    return false;
                }
                poff = coff;
                psize = csize as i64;

                if last_chunk {
                    if csize == 0 {
                        n_left = 0;
                    }
                    if transition {
                        csize = 0;
                    } else {
                        psize = 0;
                    }
                }
            } else {
                // Coalesce writes/seeks; ckd_add overflow check.
                match psize.checked_add(csize as i64) {
                    Some(v) => psize = v,
                    None => {
                        util::error(0, 0, &msg1(b"overflow reading ", src_name, b""));
                        return false;
                    }
                }
            }

            n_left -= csize;
            coff += csize;
        }

        *last_write_made_hole = make_hole;
    }

    !(make_hole && !create_hole(dest_fd, dst_name, punch_holes, psize))
}

// ------------------------------------------------------------------
// lseek_copy — SEEK_HOLE/SEEK_DATA extent copy
// ------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn lseek_copy(
    src_fd: RawFd,
    dest_fd: RawFd,
    abuf: &mut Option<Vec<u8>>,
    buf_size: usize,
    hole_size: usize,
    mut ext_start: i64,
    mut src_total_size: i64,
    sparse_mode: SparseType,
    allow_reflink: bool,
    src_name: &[u8],
    dst_name: &[u8],
) -> bool {
    let mut last_ext_start: i64 = 0;
    let mut last_ext_len: i64 = 0;
    let mut dest_pos: i64 = 0;
    let mut wrote_hole_at_eof = true;

    dbg_set_sparse(DebugVal::External);

    while ext_start >= 0 {
        let mut ext_end = match util::lseek64(src_fd, ext_start, util::SEEK_HOLE) {
            Ok(v) => v,
            Err(e) => {
                if e != libc::ENXIO {
                    return lseek_fail(src_name, e);
                }
                let mut end = src_total_size;
                if end <= ext_start {
                    // The input file grew; get its current size.
                    match util::lseek64(src_fd, 0, libc::SEEK_END) {
                        Ok(v) => {
                            src_total_size = v;
                            if v <= ext_start {
                                break;
                            }
                            end = v;
                        }
                        Err(e2) => return lseek_fail(src_name, e2),
                    }
                }
                end
            }
        };
        // If the input file must have grown, increase its measured size.
        if src_total_size < ext_end {
            src_total_size = ext_end;
        }
        let _ = &mut ext_end;

        if util::lseek64(src_fd, ext_start, libc::SEEK_SET).is_err() {
            return lseek_fail(src_name, util::errno());
        }

        wrote_hole_at_eof = false;
        let ext_hole_size = ext_start - last_ext_start - last_ext_len;

        if ext_hole_size != 0 {
            if sparse_mode != SparseType::Never {
                if !create_hole(
                    dest_fd,
                    dst_name,
                    sparse_mode == SparseType::Always,
                    ext_hole_size,
                ) {
                    return false;
                }
                wrote_hole_at_eof = true;
            } else if !write_zeros(dest_fd, ext_hole_size) {
                let mut m = Vec::new();
                m.extend_from_slice(&quotef(dst_name));
                m.extend_from_slice(b": write failed");
                util::error(0, util::errno(), &m);
                return false;
            }
        }

        let ext_len = ext_end - ext_start;
        last_ext_start = ext_start;
        last_ext_len = ext_len;

        // Copy this extent, looking for further holes when --sparse=always.
        let sub_hole = if sparse_mode != SparseType::Always {
            0
        } else {
            hole_size
        };
        let mut n_read: i64 = 0;
        let mut read_hole = false;
        if !sparse_copy(
            src_fd,
            dest_fd,
            abuf,
            buf_size,
            sub_hole,
            true,
            allow_reflink,
            src_name,
            dst_name,
            ext_len as u64,
            &mut n_read,
            &mut read_hole,
        ) {
            return false;
        }

        dest_pos = ext_start + n_read;
        if n_read != 0 {
            wrote_hole_at_eof = read_hole;
        }
        if n_read < ext_len {
            // The input file shrank.
            src_total_size = dest_pos;
            break;
        }

        match util::lseek64(src_fd, dest_pos, util::SEEK_DATA) {
            Ok(v) => ext_start = v,
            Err(e) => {
                if e != libc::ENXIO {
                    return lseek_fail(src_name, e);
                }
                ext_start = -1;
            }
        }
    }

    // Complete a trailing source hole.
    if dest_pos < src_total_size || wrote_hole_at_eof {
        let ok = if sparse_mode == SparseType::Never {
            write_zeros(dest_fd, src_total_size - dest_pos)
        } else {
            util::ftruncate(dest_fd, src_total_size as u64).is_ok()
        };
        if !ok {
            util::error(0, util::errno(), &msg1(b"failed to extend ", dst_name, b""));
            return false;
        }
    }

    if sparse_mode == SparseType::Always
        && dest_pos < src_total_size
        && punch_hole(dest_fd, dest_pos, src_total_size - dest_pos).is_err()
    {
        util::error(
            0,
            util::errno(),
            &msg1(b"error deallocating ", dst_name, b""),
        );
        return false;
    }

    true
}

fn lseek_fail(src_name: &[u8], e: i32) -> bool {
    util::error(0, e, &msg1(b"cannot lseek ", src_name, b""));
    false
}

// ------------------------------------------------------------------
// is_ancestor / infer_scantype / handle_clone_fail
// ------------------------------------------------------------------

struct DirList<'a> {
    parent: Option<&'a DirList<'a>>,
    ino: u64,
    dev: u64,
}

fn is_ancestor(sb: &libc::stat, ancestors: Option<&DirList>) -> bool {
    let mut cur = ancestors;
    while let Some(d) = cur {
        if d.ino == sb.st_ino && d.dev == sb.st_dev {
            return true;
        }
        cur = d.parent;
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanType {
    Error,
    Plain,
    Zero,
    Lseek,
}

#[derive(Default, Clone, Copy)]
struct ScanInference {
    ext_start: i64,
}

fn infer_scantype(fd: RawFd, sb: &libc::stat) -> (ScanType, ScanInference) {
    let inf = ScanInference { ext_start: -1 };
    let sparse_heuristic = util::stp_nblocks(sb) < sb.st_size / util::ST_NBLOCKSIZE;
    if !(sb.st_mode & util::S_IFMT == util::S_IFREG && sparse_heuristic) {
        return (ScanType::Plain, inf);
    }
    match util::lseek64(fd, 0, libc::SEEK_DATA) {
        Ok(ext_start) => (ScanType::Lseek, ScanInference { ext_start }),
        Err(e) => {
            if e == libc::ENXIO {
                (ScanType::Lseek, ScanInference { ext_start: -1 })
            } else if e != libc::EINVAL && !util::is_enotsup(e) {
                (ScanType::Error, inf)
            } else {
                (ScanType::Zero, inf)
            }
        }
    }
}

/// handle_clone_fail(): false → terminal failure for this file.
#[allow(clippy::too_many_arguments)]
fn handle_clone_fail(
    dst_dirfd: RawFd,
    dst_relname: &[u8],
    src_name: &[u8],
    dst_name: &[u8],
    dest_desc: RawFd,
    new_dst: bool,
    reflink_mode: ReflinkType,
) -> bool {
    let e = util::errno();
    let report_failure = util::is_terminal_error(e);

    if reflink_mode == ReflinkType::Always || report_failure {
        util::error(
            0,
            e,
            &msg2(b"failed to clone ", dst_name, b" from ", src_name, b""),
        );
    }

    // Remove the destination if --reflink=always created it but cloned
    // no data.
    if new_dst
        && reflink_mode == ReflinkType::Always
        && (!report_failure || util::lseek(dest_desc, 0, libc::SEEK_END) == Ok(0))
    {
        match util::unlinkat(dst_dirfd, dst_relname) {
            Err(en) if en != libc::ENOENT => {
                util::error(0, en, &msg1(b"cannot remove ", dst_name, b""));
            }
            _ => {}
        }
    }

    if !report_failure {
        dbg_set_reflink(DebugVal::Unsupported);
    }

    !(reflink_mode == ReflinkType::Always || report_failure)
}

// ------------------------------------------------------------------
// set_owner / set_author / SELinux stubs
// ------------------------------------------------------------------

pub fn chown_failure_ok(x: &CpOptions) -> bool {
    (matches!(util::errno(), e if e == libc::EPERM || e == libc::EINVAL || e == libc::EACCES))
        && !x.chown_privileges
}

fn owner_failure_ok(x: &CpOptions) -> bool {
    (matches!(util::errno(), e if e == libc::EPERM || e == libc::EINVAL || e == libc::EACCES))
        && !x.owner_privileges
}

/// set_owner(): 1 success, 0 ok-to-drop, -1 failure.
#[allow(clippy::too_many_arguments)]
fn set_owner(
    x: &CpOptions,
    dst_name: &[u8],
    dst_dirfd: RawFd,
    dst_relname: &[u8],
    dest_desc: RawFd,
    src_sb: &libc::stat,
    new_dst: bool,
    dst_sb: &libc::stat,
) -> i32 {
    let uid = src_sb.st_uid;
    let gid = src_sb.st_gid;

    // Restrict permissions first to avoid a window of vulnerability.
    if !new_dst && (x.preserve_mode || x.move_mode || x.set_mode) {
        let old_mode = dst_sb.st_mode;
        let new_mode = if x.preserve_mode || x.move_mode {
            src_sb.st_mode
        } else {
            x.mode
        };
        let restrictive_temp_mode = old_mode & new_mode & util::S_IRWXU;

        // USE_ACL is 1 in this build → condition always true.
        if acl::qset_acl(dst_name, dest_desc, restrictive_temp_mode) != 0 {
            if !owner_failure_ok(x) {
                util::error(
                    0,
                    util::errno(),
                    &msg1(b"clearing permissions for ", dst_name, b""),
                );
            }
            return -(x.require_preserve as i32);
        }
    }

    if util::fchown_or_lchown(dest_desc, dst_dirfd, dst_relname, uid, gid).is_ok() {
        return 1;
    }

    if chown_failure_ok(x) {
        let _ = util::fchown_or_lchown(dest_desc, dst_dirfd, dst_relname, u32::MAX, gid);
    } else {
        util::error(
            0,
            util::errno(),
            &msg1(b"failed to preserve ownership for ", dst_name, b""),
        );
        if x.require_preserve {
            return -1;
        }
    }
    0
}

/// set_author(): no-op on Linux.
fn set_author(_dst_name: &[u8], _dest_desc: RawFd, _src_sb: &libc::stat) {}

/// SELinux stubs — unreachable for cp on a non-SELinux kernel.
fn set_process_security_ctx(
    _src_name: &[u8],
    _dst_name: &[u8],
    _mode: u32,
    _new_dst: bool,
    _x: &CpOptions,
) -> bool {
    true
}

fn set_file_security_ctx(_dst_name: &[u8], _recurse: bool, _x: &CpOptions) -> bool {
    true
}

fn restore_default_fscreatecon() {}

// ------------------------------------------------------------------
// copy_reg — copy.c copy_reg()
// ------------------------------------------------------------------

/// finish(): close dest (if >=0) then src, emit debug, return ret.
fn finish_copy_reg(
    mut ret: bool,
    dest_desc: RawFd,
    source_desc: RawFd,
    dst_name: &[u8],
    src_name: &[u8],
    x: &CpOptions,
) -> bool {
    if dest_desc >= 0 && util::close(dest_desc).is_err() {
        util::error(0, util::errno(), &msg1(b"failed to close ", dst_name, b""));
        ret = false;
    }
    if util::close(source_desc).is_err() {
        util::error(0, util::errno(), &msg1(b"failed to close ", src_name, b""));
        ret = false;
    }
    if x.debug {
        emit_debug(x);
    }
    ret
}

#[allow(clippy::too_many_arguments)]
fn copy_reg(
    src_name: &[u8],
    dst_name: &[u8],
    dst_dirfd: RawFd,
    dst_relname: &[u8],
    x: &CpOptions,
    dst_mode: u32,
    omitted_permissions0: u32,
    new_dst: &mut bool,
    src_sb: &mut libc::stat,
) -> bool {
    let mut return_val = true;
    let mut dest_desc: RawFd = -1;
    let mut dest_errno: i32 = 0;
    let mut omitted_permissions = omitted_permissions0;
    let mut extra_permissions: u32;
    let mut buf: Option<Vec<u8>> = None;
    let mut data_copy_required = x.data_copy_required;
    let preserve_xattr = x.preserve_xattr;

    dbg_set_offload(DebugVal::Unknown);
    dbg_set_reflink(if x.reflink_mode != ReflinkType::Never {
        DebugVal::Unknown
    } else {
        DebugVal::No
    });
    dbg_set_sparse(DebugVal::Unknown);

    // Open the source.
    let source_desc = match util::openat(
        util::AT_FDCWD,
        src_name,
        libc::O_RDONLY
            | if x.dereference == Deref::Never {
                libc::O_NOFOLLOW
            } else {
                0
            },
        0,
    ) {
        Ok(fd) => fd,
        Err(e) => {
            util::error(0, e, &msg1(b"cannot open ", src_name, b" for reading"));
            return false;
        }
    };

    let src_open_sb = match util::fstat(source_desc) {
        Ok(s) => s,
        Err(e) => {
            util::error(0, e, &msg1(b"cannot fstat ", src_name, b""));
            let _ = util::close(source_desc);
            return false;
        }
    };

    // Compare the open file's dev/ino with the earlier stat's.
    if !(src_sb.st_dev == src_open_sb.st_dev && src_sb.st_ino == src_open_sb.st_ino) {
        util::error(
            0,
            0,
            &msg1(
                b"skipping file ",
                src_name,
                b", as it was replaced while being copied",
            ),
        );
        let _ = util::close(source_desc);
        return false;
    }
    *src_sb = src_open_sb;
    let mut src_mode = src_sb.st_mode;

    // Open the destination.
    if !*new_dst {
        let open_flags = libc::O_WRONLY | if data_copy_required { libc::O_TRUNC } else { 0 };
        match util::openat(dst_dirfd, dst_relname, open_flags, 0) {
            Ok(fd) => {
                dest_desc = fd;
                if (x.set_security_context || x.preserve_security_context)
                    && !set_file_security_ctx(dst_name, false, x)
                    && x.require_preserve_context
                {
                    return finish_copy_reg(false, dest_desc, source_desc, dst_name, src_name, x);
                }
            }
            Err(e0) => {
                dest_errno = e0;
                if dest_desc < 0 && dest_errno != libc::ENOENT && x.unlink_dest_after_failed_open {
                    match util::unlinkat(dst_dirfd, dst_relname) {
                        Ok(()) => {
                            if x.verbose {
                                out1(&msg1(b"removed ", dst_name, b"\n"));
                            }
                        }
                        Err(e) if e != libc::ENOENT => {
                            util::error(0, e, &msg1(b"cannot remove ", dst_name, b""));
                            return finish_copy_reg(false, -1, source_desc, dst_name, src_name, x);
                        }
                        _ => {}
                    }
                    dest_errno = libc::ENOENT;
                }

                if dest_desc < 0 && dest_errno == libc::ENOENT {
                    if x.set_security_context
                        && !set_process_security_ctx(src_name, dst_name, dst_mode, true, x)
                    {
                        return finish_copy_reg(false, -1, source_desc, dst_name, src_name, x);
                    }
                    *new_dst = true;
                }
            }
        }
    }

    if *new_dst {
        // To allow copying xattrs on read-only files, create with u+w.
        let open_mode = (dst_mode & !omitted_permissions)
            | if preserve_xattr && !x.owner_privileges {
                util::S_IWUSR
            } else {
                0
            };
        extra_permissions = open_mode & !dst_mode; // either 0 or S_IWUSR

        let open_flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        match util::openat(dst_dirfd, dst_relname, open_flags, open_mode) {
            Ok(fd) => {
                dest_desc = fd;
                dest_errno = 0;
            }
            Err(e0) => {
                dest_errno = e0;
                // Dangling destination symlink handling.
                if dest_desc < 0 && dest_errno == libc::EEXIST && !x.move_mode {
                    // readlinkat(dst, 1) >= 0 iff dst is a symlink.
                    if util::is_symlink_at(dst_dirfd, dst_relname) {
                        if x.open_dangling_dest_symlink {
                            match util::openat(
                                dst_dirfd,
                                dst_relname,
                                open_flags & !libc::O_EXCL,
                                open_mode,
                            ) {
                                Ok(fd) => {
                                    dest_desc = fd;
                                    dest_errno = 0;
                                }
                                Err(e) => dest_errno = e,
                            }
                        } else {
                            util::error(
                                0,
                                0,
                                &msg1(b"not writing through dangling symlink ", dst_name, b""),
                            );
                            return finish_copy_reg(false, -1, source_desc, dst_name, src_name, x);
                        }
                    }
                }
                // Improve diagnostic for dst ending in '/' with EISDIR.
                if dest_desc < 0
                    && dest_errno == libc::EISDIR
                    && !dst_name.is_empty()
                    && dst_name[dst_name.len() - 1] == b'/'
                {
                    dest_errno = libc::ENOTDIR;
                }
            }
        }
    } else {
        omitted_permissions = 0;
        extra_permissions = 0;
    }

    if dest_desc < 0 {
        util::error(
            0,
            dest_errno,
            &msg1(b"cannot create regular file ", dst_name, b""),
        );
        return finish_copy_reg(false, -1, source_desc, dst_name, src_name, x);
    }

    // --attributes-only overrides --reflink.
    if data_copy_required && x.reflink_mode != ReflinkType::Never {
        match util::ioctl_ficlone(dest_desc, source_desc) {
            Ok(()) => {
                data_copy_required = false;
                dbg_set_reflink(DebugVal::Yes);
            }
            Err(e) => {
                util::set_errno(e);
                if !handle_clone_fail(
                    dst_dirfd,
                    dst_relname,
                    src_name,
                    dst_name,
                    dest_desc,
                    *new_dst,
                    x.reflink_mode,
                ) {
                    return finish_copy_reg(false, dest_desc, source_desc, dst_name, src_name, x);
                }
            }
        }
    }

    let mut sb: libc::stat = unsafe { std::mem::zeroed() };
    if !(data_copy_required || x.preserve_ownership || extra_permissions != 0) {
        sb.st_mode = 0;
    } else {
        match util::fstat(dest_desc) {
            Ok(s) => sb = s,
            Err(e) => {
                util::error(0, e, &msg1(b"cannot fstat ", dst_name, b""));
                return finish_copy_reg(false, dest_desc, source_desc, dst_name, src_name, x);
            }
        }
    }

    // If extra permissions needed for copy_xattr didn't happen (e.g.,
    // due to umask) chmod to add them temporarily.
    let temporary_mode = (sb.st_mode as u32) | extra_permissions;
    if temporary_mode != sb.st_mode as u32
        && util::fchmod_or_lchmod(dest_desc, dst_dirfd, dst_relname, temporary_mode).is_err()
    {
        extra_permissions = 0;
    }

    if data_copy_required {
        let mut buf_size = util::io_blksize(&sb);
        let hole_size = util::stp_blksize(&sb);

        let (scantype, scan_inference) = infer_scantype(source_desc, &src_open_sb);
        if scantype == ScanType::Error {
            util::error(0, util::errno(), &msg1(b"cannot lseek ", src_name, b""));
            return finish_copy_reg(false, dest_desc, source_desc, dst_name, src_name, x);
        }
        let make_holes = sb.st_mode & util::S_IFMT == util::S_IFREG
            && (x.sparse_mode == SparseType::Always
                || (x.sparse_mode == SparseType::Auto && scantype != ScanType::Plain));

        let _ = util::posix_fadvise(source_desc, 0, 0, util::FADVISE_SEQUENTIAL);

        if !make_holes {
            // Least common multiple of input/output buffer sizes.
            let blcm_max = i64::MAX as usize;
            let blcm = util::buffer_lcm(util::io_blksize(&src_open_sb), buf_size, blcm_max);

            if src_open_sb.st_mode & util::S_IFMT == util::S_IFREG
                && (src_open_sb.st_size as usize) < buf_size
            {
                buf_size = src_open_sb.st_size as usize + 1;
            }

            buf_size += blcm - 1;
            buf_size -= buf_size % blcm;
            if buf_size == 0 || blcm_max < buf_size {
                buf_size = blcm;
            }
        }

        let mut n_read: i64 = 0;
        let mut wrote_hole_at_eof = false;
        let copied = if scantype == ScanType::Lseek {
            lseek_copy(
                source_desc,
                dest_desc,
                &mut buf,
                buf_size,
                hole_size as usize,
                scan_inference.ext_start,
                src_open_sb.st_size,
                if make_holes {
                    x.sparse_mode
                } else {
                    SparseType::Never
                },
                x.reflink_mode != ReflinkType::Never,
                src_name,
                dst_name,
            )
        } else {
            sparse_copy(
                source_desc,
                dest_desc,
                &mut buf,
                buf_size,
                if make_holes { hole_size as usize } else { 0 },
                x.sparse_mode == SparseType::Always,
                x.reflink_mode != ReflinkType::Never,
                src_name,
                dst_name,
                u64::MAX,
                &mut n_read,
                &mut wrote_hole_at_eof,
            )
        };
        if !copied {
            return finish_copy_reg(false, dest_desc, source_desc, dst_name, src_name, x);
        }
        if wrote_hole_at_eof && util::ftruncate(dest_desc, n_read as u64).is_err() {
            util::error(0, util::errno(), &msg1(b"failed to extend ", dst_name, b""));
            return finish_copy_reg(false, dest_desc, source_desc, dst_name, src_name, x);
        }
    }

    if x.preserve_timestamps {
        let timespec = util::stat_times(src_sb);
        if util::fdutimensat(dest_desc, dst_dirfd, dst_relname, &timespec, 0).is_err() {
            util::error(
                0,
                util::errno(),
                &msg1(b"preserving times for ", dst_name, b""),
            );
            if x.require_preserve {
                return finish_copy_reg(false, dest_desc, source_desc, dst_name, src_name, x);
            }
        }
    }

    // Set ownership before xattrs (changing owners clears capabilities).
    if x.preserve_ownership && !util::same_owner_and_group(src_sb, &sb) {
        match set_owner(
            x,
            dst_name,
            dst_dirfd,
            dst_relname,
            dest_desc,
            src_sb,
            *new_dst,
            &sb,
        ) {
            -1 => {
                return finish_copy_reg(false, dest_desc, source_desc, dst_name, src_name, x);
            }
            0 => {
                src_mode &= !(util::S_ISUID | util::S_ISGID | util::S_ISVTX);
            }
            _ => {}
        }
    }

    if preserve_xattr
        && !xattr::copy_attr(src_name, source_desc, dst_name, dest_desc, x)
        && x.require_preserve_xattr
    {
        return_val = false;
    }

    set_author(dst_name, dest_desc, src_sb);

    if x.preserve_mode || x.move_mode {
        if acl::xcopy_acl(src_name, source_desc, dst_name, dest_desc, src_mode) != 0
            && x.require_preserve
        {
            return_val = false;
        }
    } else if x.set_mode {
        if acl::xset_acl(dst_name, dest_desc, x.mode) != 0 {
            return_val = false;
        }
    } else if x.explicit_no_preserve_mode && *new_dst {
        if acl::xset_acl(
            dst_name,
            dest_desc,
            util::MODE_RW_UGO & !util::cached_umask(),
        ) != 0
        {
            return_val = false;
        }
    } else if omitted_permissions | extra_permissions != 0 {
        omitted_permissions &= !util::cached_umask();
        if (omitted_permissions | extra_permissions) != 0
            && util::fchmod_or_lchmod(
                dest_desc,
                dst_dirfd,
                dst_relname,
                dst_mode & !util::cached_umask(),
            )
            .is_err()
        {
            util::error(
                0,
                util::errno(),
                &msg1(b"preserving permissions for ", dst_name, b""),
            );
            if x.require_preserve {
                return_val = false;
            }
        }
    }

    if dest_desc < 0 {
        return finish_copy_reg(return_val, -1, source_desc, dst_name, src_name, x);
    }
    finish_copy_reg(return_val, dest_desc, source_desc, dst_name, src_name, x)
}

// ------------------------------------------------------------------
// same_file_ok / writable_destination / overwrite_ok / abandon_move
// ------------------------------------------------------------------

/// same_file_ok(): may src and dst be treated as the same file?
/// `return_now` set → caller must return immediately.
#[allow(clippy::too_many_arguments)]
fn same_file_ok(
    src_name: &[u8],
    src_sb: &libc::stat,
    dst_dirfd: RawFd,
    dst_relname: &[u8],
    dst_sb: &libc::stat,
    x: &CpOptions,
    return_now: &mut bool,
) -> bool {
    let tmp_dst_sb: libc::stat;
    let tmp_src_sb: libc::stat;

    *return_now = false;
    let same = util::same_file(src_sb, dst_sb);

    if same && x.hard_link {
        *return_now = true;
        return true;
    }

    let (src_sb_link, dst_sb_link, same_link);
    if x.dereference == Deref::Never {
        same_link = same;

        if src_sb.st_mode & util::S_IFMT == util::S_IFLNK
            && dst_sb.st_mode & util::S_IFMT == util::S_IFLNK
        {
            let sn = util::same_nameat(util::AT_FDCWD, src_name, dst_dirfd, dst_relname);
            if !sn {
                if x.backup_type != BackupType::NoBackups {
                    return true;
                }
                if same_link {
                    *return_now = true;
                    return !x.move_mode;
                }
            }
            return !sn;
        }

        src_sb_link = src_sb;
        dst_sb_link = dst_sb;
    } else {
        if !same {
            return true;
        }
        // Re-stat both without following symlinks.
        match (
            util::stat_at(dst_dirfd, dst_relname, false),
            util::lstat(src_name),
        ) {
            (Ok(d), Ok(s)) => {
                tmp_dst_sb = d;
                tmp_src_sb = s;
            }
            _ => return true,
        }
        src_sb_link = &tmp_src_sb;
        dst_sb_link = &tmp_dst_sb;
        same_link = util::same_file(src_sb_link, dst_sb_link);

        if src_sb_link.st_mode & util::S_IFMT == util::S_IFLNK
            && dst_sb_link.st_mode & util::S_IFMT == util::S_IFLNK
            && x.unlink_dest_before_opening
        {
            return true;
        }
    }

    // Backup code ensures there's a copy, so it's usually ok to remove
    // any destination file.
    if x.backup_type != BackupType::NoBackups {
        if !same_link {
            if !x.move_mode
                && x.dereference != Deref::Never
                && src_sb_link.st_mode & util::S_IFMT == util::S_IFLNK
                && dst_sb_link.st_mode & util::S_IFMT != util::S_IFLNK
            {
                return false;
            }
            return true;
        }
        return !util::same_nameat(util::AT_FDCWD, src_name, dst_dirfd, dst_relname);
    }

    if x.move_mode || x.unlink_dest_before_opening {
        if dst_sb_link.st_mode & util::S_IFMT == util::S_IFLNK {
            return true;
        }
        if same_link
            && dst_sb_link.st_nlink > 1
            && !util::same_nameat(util::AT_FDCWD, src_name, dst_dirfd, dst_relname)
        {
            return !x.move_mode;
        }
    }

    if src_sb_link.st_mode & util::S_IFMT != util::S_IFLNK
        && dst_sb_link.st_mode & util::S_IFMT != util::S_IFLNK
    {
        if !util::same_file(src_sb_link, dst_sb_link) {
            return true;
        }
        if x.hard_link {
            *return_now = true;
            return true;
        }
    }

    // mv symlink-onto-referent narrow case (mv only).
    if x.move_mode && src_sb.st_mode & util::S_IFMT == util::S_IFLNK && dst_sb_link.st_nlink > 1 {
        if let Some(abs_src) = util::canonicalize_file_name(src_name) {
            return !util::same_nameat(util::AT_FDCWD, &abs_src, dst_dirfd, dst_relname);
        }
    }

    // It's ok to recreate a destination symlink.
    if x.symbolic_link && dst_sb_link.st_mode & util::S_IFMT == util::S_IFLNK {
        return true;
    }

    if x.dereference == Deref::Never {
        let ts = if src_sb_link.st_mode & util::S_IFMT != util::S_IFLNK {
            st_copy(src_sb_link)
        } else {
            match util::stat(src_name) {
                Ok(s) => s,
                Err(_) => return true,
            }
        };
        let td = if dst_sb_link.st_mode & util::S_IFMT != util::S_IFLNK {
            st_copy(dst_sb_link)
        } else {
            match util::stat_at(dst_dirfd, dst_relname, true) {
                Ok(s) => s,
                Err(_) => return true,
            }
        };
        if !util::same_file(&ts, &td) {
            return true;
        }
        if x.hard_link {
            *return_now = dst_sb_link.st_mode & util::S_IFMT != util::S_IFLNK;
            return true;
        }
    }

    false
}

/// writable_destination(): is dst writable (mv sense)?
fn writable_destination(dst_dirfd: RawFd, dst_relname: &[u8], mode: u32) -> bool {
    mode & util::S_IFMT == util::S_IFLNK
        || util::can_write_any_file()
        || util::faccessat(dst_dirfd, dst_relname, libc::W_OK, libc::AT_EACCESS).is_ok()
}

/// overwrite_ok(): prompt; true → proceed.
fn overwrite_ok(
    x: &CpOptions,
    dst_name: &[u8],
    dst_dirfd: RawFd,
    dst_relname: &[u8],
    dst_sb: &libc::stat,
) -> bool {
    use std::io::Write;
    if !writable_destination(dst_dirfd, dst_relname, dst_sb.st_mode) {
        let mut perms = [0u8; 11];
        util::strmode(dst_sb.st_mode, &mut perms);
        let prog = crate::program_invocation_name();
        let mut m = Vec::new();
        m.extend_from_slice(prog);
        m.extend_from_slice(b": ");
        if x.move_mode || x.unlink_dest_before_opening || x.unlink_dest_after_failed_open {
            m.extend_from_slice(b"replace ");
            m.extend_from_slice(&quoteaf(dst_name));
            m.extend_from_slice(b", overriding mode ");
            m.extend_from_slice(
                format!("{:04o}", dst_sb.st_mode & util::CHMOD_MODE_BITS).as_bytes(),
            );
            m.extend_from_slice(b" (");
            m.extend_from_slice(&perms[1..10]);
            m.extend_from_slice(b")? ");
        } else {
            m.extend_from_slice(b"unwritable ");
            m.extend_from_slice(&quoteaf(dst_name));
            m.extend_from_slice(b" (mode ");
            m.extend_from_slice(
                format!("{:04o}", dst_sb.st_mode & util::CHMOD_MODE_BITS).as_bytes(),
            );
            m.extend_from_slice(b", ");
            m.extend_from_slice(&perms[1..10]);
            m.extend_from_slice(b"); try anyway? ");
        }
        let _ = std::io::stderr().write_all(&m);
        let _ = std::io::stderr().flush();
    } else {
        let prog = crate::program_invocation_name();
        let mut m = Vec::new();
        m.extend_from_slice(prog);
        m.extend_from_slice(b": overwrite ");
        m.extend_from_slice(&quoteaf(dst_name));
        m.extend_from_slice(b"? ");
        let _ = std::io::stderr().write_all(&m);
        let _ = std::io::stderr().flush();
    }
    util::yesno()
}

/// abandon_move(): mv-only; cp never calls it (guarded by move_mode).
fn abandon_move(
    x: &CpOptions,
    dst_name: &[u8],
    dst_dirfd: RawFd,
    dst_relname: &[u8],
    dst_sb: &libc::stat,
) -> bool {
    debug_assert!(x.move_mode);
    x.update == UpdateType::None
        || x.update == UpdateType::NoneFail
        || ((x.interactive == Interactive::AskUser
            || (x.interactive == Interactive::Unspecified
                && x.stdin_tty
                && !writable_destination(dst_dirfd, dst_relname, dst_sb.st_mode)))
            && !overwrite_ok(x, dst_name, dst_dirfd, dst_relname, dst_sb))
}

// ------------------------------------------------------------------
// emit_verbose / create_hard_link / should_dereference /
// source_is_dst_backup
// ------------------------------------------------------------------

/// emit_verbose(): printf("%s -> %s") with quoteaf_n; optional backup.
fn emit_verbose(format_kind: VerboseKind, src: &[u8], dst: &[u8], backup_dst_name: Option<&[u8]>) {
    use std::io::Write;
    let mut m = Vec::new();
    match format_kind {
        VerboseKind::Arrow => {
            m.extend_from_slice(&quoteaf(src));
            m.extend_from_slice(b" -> ");
            m.extend_from_slice(&quoteaf(dst));
        }
        VerboseKind::Renamed => {
            m.extend_from_slice(b"renamed ");
            m.extend_from_slice(&quoteaf(src));
            m.extend_from_slice(b" -> ");
            m.extend_from_slice(&quoteaf(dst));
        }
        VerboseKind::Exchanged => {
            m.extend_from_slice(b"exchanged ");
            m.extend_from_slice(&quoteaf(src));
            m.extend_from_slice(b" <-> ");
            m.extend_from_slice(&quoteaf(dst));
        }
        VerboseKind::Copied => {
            m.extend_from_slice(b"copied ");
            m.extend_from_slice(&quoteaf(src));
            m.extend_from_slice(b" -> ");
            m.extend_from_slice(&quoteaf(dst));
        }
    }
    if let Some(b) = backup_dst_name {
        m.extend_from_slice(b" (backup: ");
        m.extend_from_slice(&quoteaf(b));
        m.push(b')');
    }
    m.push(b'\n');
    let _ = std::io::stdout().write_all(&m);
    let _ = std::io::stdout().flush();
}

#[derive(Clone, Copy)]
enum VerboseKind {
    Arrow,     // "%s -> %s"
    Renamed,   // "renamed %s -> %s"
    Exchanged, // "exchanged %s <-> %s"
    Copied,    // "copied %s -> %s"
}

/// create_hard_link(): force_linkat wrapper with diagnostics.
#[allow(clippy::too_many_arguments)]
fn create_hard_link(
    src_name: Option<&[u8]>,
    src_dirfd: RawFd,
    src_relname: &[u8],
    dst_name: &[u8],
    dst_dirfd: RawFd,
    dst_relname: &[u8],
    replace: bool,
    verbose: bool,
    dereference: bool,
) -> bool {
    // subst_suffix when src_name is None: dst prefix + src_relname.
    let owned_src;
    let src_name_eff = match src_name {
        Some(n) => n,
        None => {
            // dst_name[..len-dst_relname.len()] + src_relname
            owned_src = util::subst_suffix(dst_name, dst_relname.len(), src_relname);
            &owned_src[..]
        }
    };
    let flags = if dereference {
        libc::AT_SYMLINK_FOLLOW
    } else {
        0
    };
    match util::force_linkat(
        src_dirfd,
        src_relname,
        dst_dirfd,
        dst_relname,
        flags,
        replace,
    ) {
        Err(e) => {
            util::error(
                0,
                e,
                &msg2(
                    b"cannot create hard link ",
                    dst_name,
                    b" to ",
                    src_name_eff,
                    b"",
                ),
            );
            false
        }
        Ok(v) => {
            // v < 0: dst existed and was replaced; v == 0: new link.
            if v < 0 && verbose {
                out1(&msg1(b"removed ", dst_name, b"\n"));
            }
            true
        }
    }
}

fn should_dereference(x: &CpOptions, command_line_arg: bool) -> bool {
    x.dereference == Deref::Always
        || (x.dereference == Deref::CommandLineArguments && command_line_arg)
}

/// source_is_dst_backup(): is srcbase the simple-backup name of dst?
fn source_is_dst_backup(
    srcbase: &[u8],
    src_st: &libc::stat,
    dst_dirfd: RawFd,
    dst_relname: &[u8],
) -> bool {
    let dstbase = util::last_component(dst_relname);
    let suffix = backup::simple_backup_suffix();
    let srcbaselen = srcbase.len();
    let dstbaselen = dstbase.len();
    let suffixlen = suffix.len();
    if !(srcbaselen == dstbaselen + suffixlen
        && srcbase[..dstbaselen] == dstbase[..]
        && srcbase[dstbaselen..] == suffix[..])
    {
        return false;
    }
    // dst_back = dst_relname with simple_backup_suffix appended.
    let mut dst_back = dst_relname.to_vec();
    dst_back.extend_from_slice(&suffix);
    match util::stat_at(dst_dirfd, &dst_back, true) {
        Ok(s) => util::same_file(src_st, &s),
        Err(_) => false,
    }
}

// ------------------------------------------------------------------
// copy_dir — copy.c copy_dir()
// ------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn copy_dir(
    src_name_in: &[u8],
    dst_name_in: &[u8],
    dst_dirfd: RawFd,
    dst_relname_in: &[u8],
    new_dst: bool,
    src_sb: &libc::stat,
    ancestors: Option<&DirList>,
    x: &CpOptions,
    first_dir_created_per_command_line_arg: &mut bool,
    copy_into_self: &mut bool,
) -> bool {
    let mut ok = true;

    let names = match util::savedir_names(src_name_in) {
        Ok(n) => n,
        Err(e) => {
            util::error(0, e, &msg1(b"cannot access ", src_name_in, b""));
            return false;
        }
    };

    // For cp's -H option, dereference command line arguments only.
    let mut non_command_line_options: CpOptions;
    let x_eff: &CpOptions = if x.dereference == Deref::CommandLineArguments {
        non_command_line_options = x.clone();
        non_command_line_options.dereference = Deref::Never;
        &non_command_line_options
    } else {
        x
    };

    // dst_relname_in is a suffix of dst_name_in; keep the offset.
    let rel_off = dst_name_in.len() - dst_relname_in.len();
    let mut new_first_dir_created = false;

    for namep in &names {
        let src_name = util::file_name_concat(src_name_in, namep);
        let dst_name = util::file_name_concat(dst_name_in, namep);
        let dst_relname = &dst_name[rel_off..];
        let mut first_dir_created = *first_dir_created_per_command_line_arg;
        let mut local_copy_into_self = false;
        let mut rename_succeeded = false;

        ok &= copy_internal(
            &src_name,
            &dst_name,
            dst_dirfd,
            dst_relname,
            if new_dst { 1 } else { 0 },
            Some(src_sb),
            ancestors,
            x_eff,
            false,
            &mut first_dir_created,
            &mut local_copy_into_self,
            &mut rename_succeeded,
        );
        *copy_into_self |= local_copy_into_self;

        // If copying into self, no point continuing (would infloop).
        if local_copy_into_self {
            break;
        }
        new_first_dir_created |= first_dir_created;
    }

    *first_dir_created_per_command_line_arg = new_first_dir_created;
    ok
}

// ------------------------------------------------------------------
// copy_internal — copy.c copy_internal()
// ------------------------------------------------------------------

/// dst_relname must be a suffix of dst_name (possibly empty).
#[allow(clippy::too_many_arguments)]
fn copy_internal(
    src_name: &[u8],
    dst_name: &[u8],
    dst_dirfd: RawFd,
    dst_relname: &[u8],
    mut nonexistent_dst: i32,
    parent: Option<&libc::stat>,
    ancestors: Option<&DirList>,
    x: &CpOptions,
    command_line_arg: bool,
    first_dir_created_per_command_line_arg: &mut bool,
    copy_into_self: &mut bool,
    rename_succeeded: &mut bool,
) -> bool {
    let mut src_sb = unsafe { std::mem::zeroed() };
    let mut dst_sb = unsafe { std::mem::zeroed() };
    let mut have_src_sb = false;
    let mut have_dst_sb = false;
    let mut src_mode: u32 = 0;
    let mut dst_mode: u32 = 0;
    let mut restore_dst_mode = false;
    let mut earlier_file: Option<Vec<u8>> = None;
    let mut dst_backup: Option<Vec<u8>> = None;
    let drelname: &[u8] = if dst_relname.is_empty() {
        b"."
    } else {
        dst_relname
    };
    let mut delayed_ok: bool;
    let mut copied_as_regular = false;
    let mut dest_is_symlink = false;
    let mut have_dst_lstat = false;

    *copy_into_self = false;
    *rename_succeeded = false;

    // rel_off: byte offset of dst_relname within dst_name.
    let rel_off = dst_name.len() - dst_relname.len();

    let mut rename_errno = x.rename_errno;
    if x.move_mode && !x.exchange {
        if rename_errno < 0 {
            rename_errno = match backup::renameatu(
                util::AT_FDCWD,
                src_name,
                dst_dirfd,
                drelname,
                backup::RENAME_NOREPLACE,
            ) {
                Ok(()) => 0,
                Err(e) => e,
            };
        }
        nonexistent_dst = if rename_errno == 0 { 1 } else { 0 };
        *rename_succeeded = rename_errno == 0;
    }

    // Stat the source (or destination after successful rename).
    if rename_errno == 0 {
        if !x.last_file {
            match util::stat_at(dst_dirfd, drelname, x.dereference != Deref::Never) {
                Ok(s) => {
                    src_sb = s;
                    have_src_sb = true;
                }
                Err(e) => {
                    util::error(0, e, &msg1(b"cannot stat ", dst_name, b""));
                    return false;
                }
            }
        }
    } else if rename_errno != libc::EEXIST
        || (x.update != UpdateType::None && x.update != UpdateType::NoneFail)
    {
        let fstatat_flags = if x.dereference == Deref::Never {
            libc::AT_SYMLINK_NOFOLLOW
        } else {
            0
        };
        match util::stat_at(util::AT_FDCWD, src_name, fstatat_flags == 0) {
            Ok(s) => {
                src_sb = s;
                have_src_sb = true;
            }
            Err(e) => {
                util::error(0, e, &msg1(b"cannot stat ", src_name, b""));
                return false;
            }
        }
    }

    if have_src_sb {
        src_mode = src_sb.st_mode as u32;
        if src_mode & util::S_IFMT == util::S_IFDIR && !x.recursive {
            let mut m = Vec::new();
            if !x.install_mode {
                m.extend_from_slice(b"-r not specified; omitting directory ");
            } else {
                m.extend_from_slice(b"omitting directory ");
            }
            m.extend_from_slice(&quoteaf(src_name));
            util::error(0, 0, &m);
            return false;
        }
    }

    // Detect the same source file specified more than once.
    if command_line_arg {
        if let Some(ref info) = x.src_info {
            if have_src_sb
                && src_mode & util::S_IFMT != util::S_IFDIR
                && x.backup_type == BackupType::NoBackups
                && info.seen_file(src_name, src_sb.st_ino as u64, src_sb.st_dev as u64)
            {
                util::error(
                    0,
                    0,
                    &msg1(
                        b"warning: source file ",
                        src_name,
                        b" specified more than once",
                    ),
                );
                return true;
            }
            if have_src_sb {
                info.record_file(src_name, src_sb.st_ino as u64, src_sb.st_dev as u64);
            }
        }
    }

    let dereference = should_dereference(x, command_line_arg);

    let mut new_dst = 0 < nonexistent_dst;

    if !new_dst {
        // Fill in dst_sb or set new_dst — except when rename_errno==EEXIST
        // and not updating (move abandoned without looking at dst_sb).
        if !(rename_errno == libc::EEXIST
            && (x.update == UpdateType::None || x.update == UpdateType::NoneFail))
        {
            let use_lstat = !(src_mode & util::S_IFMT == util::S_IFREG
                && (!x.copy_as_regular
                    || (src_mode & util::S_IFMT == util::S_IFDIR && !x.keep_directory_symlink)
                    || src_mode & util::S_IFMT == util::S_IFLNK))
                || x.move_mode
                || x.symbolic_link
                || x.hard_link
                || x.backup_type != BackupType::NoBackups
                || x.unlink_dest_before_opening;

            if !use_lstat && nonexistent_dst < 0 {
                new_dst = true;
            } else {
                let lflag = if use_lstat {
                    libc::AT_SYMLINK_NOFOLLOW
                } else {
                    0
                };
                match util::stat_at(dst_dirfd, drelname, lflag == 0) {
                    Ok(s) => {
                        dst_sb = s;
                        have_dst_sb = true;
                        have_dst_lstat = use_lstat;
                        rename_errno = libc::EEXIST;
                    }
                    Err(e) => {
                        if e == libc::ENOENT {
                            new_dst = true;
                        } else if e == libc::ELOOP && !use_lstat && x.unlink_dest_after_failed_open
                        {
                            // cp -f's destination might be a symlink loop.
                        } else {
                            util::error(0, e, &msg1(b"cannot stat ", dst_name, b""));
                            return false;
                        }
                    }
                }
            }
        }

        if rename_errno == libc::EEXIST {
            let mut return_now = false;
            let mut return_val = true;
            let mut skipped = false;

            if (x.update != UpdateType::None && x.update != UpdateType::NoneFail)
                && !same_file_ok(
                    src_name,
                    &src_sb,
                    dst_dirfd,
                    drelname,
                    &dst_sb,
                    x,
                    &mut return_now,
                )
            {
                util::error(
                    0,
                    0,
                    &msg2(b"", src_name, b" and ", dst_name, b" are the same file"),
                );
                return false;
            }

            if x.update == UpdateType::Older && !(src_mode & util::S_IFMT == util::S_IFDIR) {
                let mut options = 0;
                if x.preserve_timestamps && !(x.move_mode && dst_sb.st_dev == src_sb.st_dev) {
                    options = util::UTIMECMP_TRUNCATE_SOURCE;
                }
                if util::utimecmpat(dst_dirfd, drelname, &dst_sb, &src_sb, options != 0) >= 0 {
                    *rename_succeeded = true;
                    earlier_file =
                        sets::remember_copied(drelname, src_sb.st_ino as u64, src_sb.st_dev as u64);
                    if let Some(ref ef) = earlier_file {
                        if !create_hard_link(
                            None,
                            dst_dirfd,
                            ef,
                            dst_name,
                            dst_dirfd,
                            drelname,
                            true,
                            x.verbose,
                            dereference,
                        ) {
                            // goto un_backup
                            return un_backup(
                                x,
                                dst_name,
                                dst_dirfd,
                                drelname,
                                rel_off,
                                earlier_file.is_none(),
                                src_sb.st_ino as u64,
                                src_sb.st_dev as u64,
                                dst_backup.as_deref(),
                            );
                        }
                    }
                    // goto skip
                    if x.update == UpdateType::NoneFail {
                        util::error(0, 0, &msg1(b"not replacing ", dst_name, b""));
                    } else if x.debug {
                        out1(&msg1(b"skipped ", dst_name, b"\n"));
                    }
                    return return_val;
                }
            }

            if x.move_mode {
                if abandon_move(x, dst_name, dst_dirfd, drelname, &dst_sb) {
                    *rename_succeeded = true;
                    skipped = true;
                    return_val = x.update == UpdateType::None;
                }
            } else if !(src_mode & util::S_IFMT == util::S_IFDIR)
                && (x.update == UpdateType::None
                    || x.update == UpdateType::NoneFail
                    || (x.interactive == Interactive::AskUser
                        && !overwrite_ok(x, dst_name, dst_dirfd, drelname, &dst_sb)))
            {
                skipped = true;
                return_val = x.update == UpdateType::None;
            }

            // skip: label
            if skipped {
                if x.update == UpdateType::NoneFail {
                    util::error(0, 0, &msg1(b"not replacing ", dst_name, b""));
                } else if x.debug {
                    out1(&msg1(b"skipped ", dst_name, b"\n"));
                }
                return_now = true;
            }
            if return_now {
                return return_val;
            }

            // Copying a directory onto a non-directory, or vice versa.
            let src_is_dir = src_mode & util::S_IFMT == util::S_IFDIR;
            let dst_is_dir = dst_sb.st_mode & util::S_IFMT == util::S_IFDIR;
            if src_is_dir != dst_is_dir && x.backup_type == BackupType::NoBackups && !x.exchange {
                if src_is_dir {
                    util::error(
                        0,
                        0,
                        &msg2(
                            b"cannot overwrite non-directory ",
                            dst_name,
                            b" with directory ",
                            src_name,
                            b"",
                        ),
                    );
                } else {
                    util::error(
                        0,
                        0,
                        &msg2(
                            b"cannot overwrite directory ",
                            dst_name,
                            b" with non-directory ",
                            src_name,
                            b"",
                        ),
                    );
                }
                return false;
            }

            // Don't destroy just-created files.
            if !dst_is_dir
                && command_line_arg
                && x.backup_type != BackupType::NumberedBackups
                && !x.exchange
                && x.dest_info
                    .as_ref()
                    .map(|info| {
                        info.seen_file(drelname, dst_sb.st_ino as u64, dst_sb.st_dev as u64)
                    })
                    .unwrap_or(false)
            {
                util::error(
                    0,
                    0,
                    &msg2(
                        b"will not overwrite just-created ",
                        dst_name,
                        b" with ",
                        src_name,
                        b"",
                    ),
                );
                return false;
            }

            // Backup handling.
            let srcbase = util::last_component(src_name);
            if x.backup_type != BackupType::NoBackups
                && !util::dot_or_dotdot(srcbase)
                && (x.move_mode || !dst_is_dir)
            {
                if x.backup_type != BackupType::NumberedBackups
                    && source_is_dst_backup(srcbase, &src_sb, dst_dirfd, drelname)
                {
                    let fmt: &[u8] = if x.move_mode {
                        b"backing up %s might destroy source;  %s not moved"
                    } else {
                        b"backing up %s might destroy source;  %s not copied"
                    };
                    // quoteaf_n(0, dst_name), quoteaf_n(1, src_name)
                    let mut m = Vec::new();
                    // substitute first %s with dst, second with src
                    let mut parts = fmt.split(|&c| c == b'%');
                    m.extend_from_slice(parts.next().unwrap());
                    m.extend_from_slice(&quoteaf(dst_name));
                    m.extend_from_slice(parts.next().unwrap());
                    m.extend_from_slice(&quoteaf(src_name));
                    m.extend_from_slice(parts.next().unwrap_or(b""));
                    util::error(0, 0, &m);
                    return false;
                }

                match backup::backup_file_rename(dst_dirfd, drelname, x.backup_type) {
                    Ok(tmp_backup) => {
                        // dst_backup = dst_name[..rel_off] + tmp_backup
                        let mut db = Vec::with_capacity(rel_off + tmp_backup.len());
                        db.extend_from_slice(&dst_name[..rel_off]);
                        db.extend_from_slice(&tmp_backup);
                        dst_backup = Some(db);
                    }
                    Err(e) => {
                        if e != libc::ENOENT {
                            util::error(0, e, &msg1(b"cannot backup ", dst_name, b""));
                            return false;
                        }
                    }
                }
                new_dst = true;
            } else if !dst_is_dir
                && !x.move_mode
                && (x.unlink_dest_before_opening
                    || (x.data_copy_required
                        && ((x.preserve_links && dst_sb.st_nlink > 1)
                            || (x.dereference == Deref::Never
                                && src_mode & util::S_IFMT != util::S_IFREG))))
            {
                match util::unlinkat(dst_dirfd, drelname) {
                    Ok(()) => {}
                    Err(e) if e != libc::ENOENT => {
                        util::error(0, e, &msg1(b"cannot remove ", dst_name, b""));
                        return false;
                    }
                    _ => {}
                }
                new_dst = true;
                if x.verbose {
                    out1(&msg1(b"removed ", dst_name, b"\n"));
                }
            }
        }
    }

    // Never copy through a symlink we just created.
    if command_line_arg
        && x.dest_info.is_some()
        && !x.move_mode
        && x.backup_type == BackupType::NoBackups
    {
        let dst_lstat_sb = if have_dst_lstat {
            Some(dst_sb)
        } else {
            util::stat_at(dst_dirfd, drelname, false).ok()
        };
        if let (Some(sb), Some(info)) = (dst_lstat_sb.as_ref(), x.dest_info.as_ref()) {
            if sb.st_mode & util::S_IFMT == util::S_IFLNK
                && info.seen_file(drelname, sb.st_ino, sb.st_dev)
            {
                util::error(
                    0,
                    0,
                    &msg2(
                        b"will not copy ",
                        src_name,
                        b" through just-created symlink ",
                        dst_name,
                        b"",
                    ),
                );
                return false;
            }
        }
    }

    // Verbose announcement for non-directories.
    if x.verbose && !x.move_mode && !(src_mode & util::S_IFMT == util::S_IFDIR) {
        emit_verbose(
            VerboseKind::Arrow,
            src_name,
            dst_name,
            dst_backup.as_deref(),
        );
    }

    // Associate dst dev/ino with src for hard-link detection.
    if rename_errno == 0 || x.exchange {
        earlier_file = None;
    } else if x.recursive && src_mode & util::S_IFMT == util::S_IFDIR {
        if command_line_arg {
            earlier_file =
                sets::remember_copied(drelname, src_sb.st_ino as u64, src_sb.st_dev as u64);
        } else {
            earlier_file = sets::src_to_dest_lookup(src_sb.st_ino as u64, src_sb.st_dev as u64);
        }
    } else if x.move_mode && (src_sb.st_nlink as i64) == 1 {
        earlier_file = sets::src_to_dest_lookup(src_sb.st_ino as u64, src_sb.st_dev as u64);
    } else if x.preserve_links
        && !x.hard_link
        && ((src_sb.st_nlink as i64) > 1
            || (command_line_arg && x.dereference == Deref::CommandLineArguments)
            || x.dereference == Deref::Always)
    {
        earlier_file = sets::remember_copied(drelname, src_sb.st_ino as u64, src_sb.st_dev as u64);
    }

    // Second hard link to the same inode?
    if let Some(ref ef) = earlier_file {
        if src_mode & util::S_IFMT == util::S_IFDIR {
            if util::same_nameat(util::AT_FDCWD, src_name, dst_dirfd, ef) {
                let (ts, td) = top_level_names();
                util::error(
                    0,
                    0,
                    &msg2(
                        b"cannot copy a directory, ",
                        &ts,
                        b", into itself, ",
                        &td,
                        b"",
                    ),
                );
                *copy_into_self = true;
                return un_backup(
                    x,
                    dst_name,
                    dst_dirfd,
                    drelname,
                    rel_off,
                    earlier_file.is_none(),
                    src_sb.st_ino as u64,
                    src_sb.st_dev as u64,
                    dst_backup.as_deref(),
                );
            } else if util::same_nameat(dst_dirfd, drelname, dst_dirfd, ef) {
                let (ts, _td) = top_level_names();
                util::error(
                    0,
                    0,
                    &msg1(
                        b"warning: source directory ",
                        &ts,
                        b" specified more than once",
                    ),
                );
                if x.move_mode {
                    *rename_succeeded = true;
                }
                return true;
            } else if !(x.dereference == Deref::Always
                || (command_line_arg && x.dereference == Deref::CommandLineArguments))
            {
                // will not create hard link %s to directory %s
                let earlier = util::subst_suffix(dst_name, drelname.len(), ef);
                util::error(
                    0,
                    0,
                    &msg2(
                        b"will not create hard link ",
                        dst_name,
                        b" to directory ",
                        &earlier,
                        b"",
                    ),
                );
                return un_backup(
                    x,
                    dst_name,
                    dst_dirfd,
                    drelname,
                    rel_off,
                    earlier_file.is_none(),
                    src_sb.st_ino as u64,
                    src_sb.st_dev as u64,
                    dst_backup.as_deref(),
                );
            }
        } else {
            if !create_hard_link(
                None,
                dst_dirfd,
                ef,
                dst_name,
                dst_dirfd,
                drelname,
                true,
                x.verbose,
                dereference,
            ) {
                return un_backup(
                    x,
                    dst_name,
                    dst_dirfd,
                    drelname,
                    rel_off,
                    earlier_file.is_none(),
                    src_sb.st_ino as u64,
                    src_sb.st_dev as u64,
                    dst_backup.as_deref(),
                );
            }
            return true;
        }
    }

    // move_mode rename handling (unreachable for cp).
    if x.move_mode {
        if rename_errno == libc::EEXIST {
            rename_errno = match backup::renameatu(
                util::AT_FDCWD,
                src_name,
                dst_dirfd,
                drelname,
                if x.exchange {
                    backup::RENAME_EXCHANGE
                } else {
                    0
                },
            ) {
                Ok(()) => 0,
                Err(e) => e,
            };
        }
        if rename_errno == 0 {
            if x.verbose {
                emit_verbose(
                    if x.exchange {
                        VerboseKind::Exchanged
                    } else {
                        VerboseKind::Renamed
                    },
                    src_name,
                    dst_name,
                    dst_backup.as_deref(),
                );
            }
            if x.set_security_context {
                let _ = set_file_security_ctx(dst_name, true, x);
            }
            *rename_succeeded = true;
            if command_line_arg && !x.last_file {
                if let Some(ref info) = x.dest_info {
                    info.record_file(drelname, src_sb.st_ino as u64, src_sb.st_dev as u64);
                }
            }
            return true;
        }
        if rename_errno == libc::EINVAL {
            let (ts, td) = top_level_names();
            util::error(
                0,
                0,
                &msg2(
                    b"cannot move ",
                    &ts,
                    b" to a subdirectory of itself, ",
                    &td,
                    b"",
                ),
            );
            *copy_into_self = true;
            return true;
        }
        if rename_errno != libc::EXDEV || x.no_copy || x.exchange {
            let dst_quoted = quoteaf(dst_name);
            if x.exchange {
                let mut m = Vec::new();
                m.extend_from_slice(b"cannot exchange ");
                m.extend_from_slice(&quoteaf(src_name));
                m.extend_from_slice(b" and ");
                m.extend_from_slice(&dst_quoted);
                util::error(0, rename_errno, &m);
            } else {
                match rename_errno {
                    e if e == libc::EDQUOT
                        || e == libc::EEXIST
                        || e == libc::EISDIR
                        || e == libc::EMLINK
                        || e == libc::ENOSPC
                        || e == libc::ETXTBSY
                        || e == libc::ENOTEMPTY =>
                    {
                        let mut m = Vec::new();
                        m.extend_from_slice(b"cannot overwrite ");
                        m.extend_from_slice(&dst_quoted);
                        util::error(0, rename_errno, &m);
                    }
                    _ => {
                        let mut m = Vec::new();
                        m.extend_from_slice(b"cannot move ");
                        m.extend_from_slice(&quoteaf(src_name));
                        m.extend_from_slice(b" to ");
                        m.extend_from_slice(&dst_quoted);
                        util::error(0, rename_errno, &m);
                    }
                }
            }
            sets::forget_created(src_sb.st_ino as u64, src_sb.st_dev as u64);
            return false;
        }
        // Remove existing destination for cross-device move.
        let flags = if src_mode & util::S_IFMT == util::S_IFDIR {
            libc::AT_REMOVEDIR
        } else {
            0
        };
        let ur = if flags != 0 {
            util::unlinkat_dir(dst_dirfd, drelname)
        } else {
            util::unlinkat(dst_dirfd, drelname)
        };
        match ur {
            Ok(()) => {}
            Err(e) if e != libc::ENOENT => {
                util::error(
                    0,
                    e,
                    &msg2(
                        b"inter-device move failed: ",
                        src_name,
                        b" to ",
                        dst_name,
                        b"; unable to remove target",
                    ),
                );
                sets::forget_created(src_sb.st_ino as u64, src_sb.st_dev as u64);
                return false;
            }
            _ => {}
        }
        if x.verbose && !(src_mode & util::S_IFMT == util::S_IFDIR) {
            emit_verbose(
                VerboseKind::Copied,
                src_name,
                dst_name,
                dst_backup.as_deref(),
            );
        }
        new_dst = true;
    }

    // Omitted permissions for security.
    let dst_mode_bits = (if x.set_mode { x.mode } else { src_mode }) & util::CHMOD_MODE_BITS;
    let mut omitted_permissions: u32 = dst_mode_bits
        & if x.preserve_ownership {
            util::S_IRWXG | util::S_IRWXO
        } else if src_mode & util::S_IFMT == util::S_IFDIR {
            util::S_IWGRP | util::S_IWOTH
        } else {
            0
        };

    delayed_ok = true;

    if !set_process_security_ctx(src_name, dst_name, src_mode, new_dst, x) {
        return false;
    }

    if src_mode & util::S_IFMT == util::S_IFDIR {
        // Directory handling.
        if is_ancestor(&src_sb, ancestors) {
            util::error(
                0,
                0,
                &msg1(b"cannot copy cyclic symbolic link ", src_name, b""),
            );
            return un_backup(
                x,
                dst_name,
                dst_dirfd,
                drelname,
                rel_off,
                earlier_file.is_none(),
                src_sb.st_ino as u64,
                src_sb.st_dev as u64,
                dst_backup.as_deref(),
            );
        }

        let dir = DirList {
            parent: ancestors,
            ino: src_sb.st_ino as u64,
            dev: src_sb.st_dev as u64,
        };

        if new_dst || !(have_dst_sb && dst_sb.st_mode & util::S_IFMT == util::S_IFDIR) {
            let mode = dst_mode_bits & !omitted_permissions;
            if util::mkdirat(dst_dirfd, drelname, mode).is_err() {
                let e = util::errno();
                util::error(0, e, &msg1(b"cannot create directory ", dst_name, b""));
                return un_backup(
                    x,
                    dst_name,
                    dst_dirfd,
                    drelname,
                    rel_off,
                    earlier_file.is_none(),
                    src_sb.st_ino as u64,
                    src_sb.st_dev as u64,
                    dst_backup.as_deref(),
                );
            }
            if util::stat_at(dst_dirfd, drelname, false).is_err() {
                let e = util::errno();
                util::error(0, e, &msg1(b"cannot stat ", dst_name, b""));
                return un_backup(
                    x,
                    dst_name,
                    dst_dirfd,
                    drelname,
                    rel_off,
                    earlier_file.is_none(),
                    src_sb.st_ino as u64,
                    src_sb.st_dev as u64,
                    dst_backup.as_deref(),
                );
            } else {
                dst_sb = util::stat_at(dst_dirfd, drelname, false).unwrap();
            }
            if dst_sb.st_mode as u32 & util::S_IRWXU != util::S_IRWXU {
                dst_mode = dst_sb.st_mode as u32;
                restore_dst_mode = true;
                if util::lchmodat(dst_dirfd, drelname, dst_mode | util::S_IRWXU).is_err() {
                    let e = util::errno();
                    util::error(0, e, &msg1(b"setting permissions for ", dst_name, b""));
                    return un_backup(
                        x,
                        dst_name,
                        dst_dirfd,
                        drelname,
                        rel_off,
                        earlier_file.is_none(),
                        src_sb.st_ino as u64,
                        src_sb.st_dev as u64,
                        dst_backup.as_deref(),
                    );
                }
            }
            if !*first_dir_created_per_command_line_arg {
                sets::remember_copied(drelname, dst_sb.st_ino as u64, dst_sb.st_dev as u64);
                *first_dir_created_per_command_line_arg = true;
            }
            if x.verbose {
                if x.move_mode {
                    out1(&msg1(b"created directory ", dst_name, b"\n"));
                } else {
                    emit_verbose(VerboseKind::Arrow, src_name, dst_name, None);
                }
            }
        } else {
            omitted_permissions = 0;
            if (x.set_security_context || x.preserve_security_context)
                && !set_file_security_ctx(dst_name, false, x)
                && x.require_preserve_context
            {
                return un_backup(
                    x,
                    dst_name,
                    dst_dirfd,
                    drelname,
                    rel_off,
                    earlier_file.is_none(),
                    src_sb.st_ino as u64,
                    src_sb.st_dev as u64,
                    dst_backup.as_deref(),
                );
            }
        }

        // Copy directory contents.
        if !(x.one_file_system && parent.map(|p| p.st_dev != src_sb.st_dev).unwrap_or(false)) {
            delayed_ok = copy_dir(
                src_name,
                dst_name,
                dst_dirfd,
                drelname,
                new_dst,
                &src_sb,
                Some(&dir),
                x,
                first_dir_created_per_command_line_arg,
                copy_into_self,
            );
        }
    } else if x.symbolic_link {
        dest_is_symlink = true;
        if !src_name.is_empty() && src_name[0] != b'/' {
            // Check dst is in the current directory for relative links.
            let dst_parent = util::dir_name(drelname);
            let dot_sb = util::stat(b".");
            let dst_parent_sb = util::stat_at(dst_dirfd, &dst_parent, true);
            let in_current_dir = (dst_dirfd == util::AT_FDCWD && dst_parent == b".".to_vec())
                || dot_sb.is_err()
                || dst_parent_sb.is_err()
                || match (dot_sb, dst_parent_sb) {
                    (Ok(a), Ok(b)) => util::same_file(&a, &b),
                    _ => true,
                };
            if !in_current_dir {
                // "%s: can make relative symbolic links only in current directory"
                // uses quotef(dst_name) — shell-escape-always.
                let mut m2 = Vec::new();
                m2.extend_from_slice(&quotef(dst_name));
                m2.extend_from_slice(
                    b": can make relative symbolic links only in current directory",
                );
                util::error(0, 0, &m2);
                return un_backup(
                    x,
                    dst_name,
                    dst_dirfd,
                    drelname,
                    rel_off,
                    earlier_file.is_none(),
                    src_sb.st_ino as u64,
                    src_sb.st_dev as u64,
                    dst_backup.as_deref(),
                );
            }
        }

        if let Err(e) = util::force_symlinkat(
            src_name,
            dst_dirfd,
            drelname,
            x.unlink_dest_after_failed_open,
        ) {
            util::error(
                0,
                e,
                &msg2(
                    b"cannot create symbolic link ",
                    dst_name,
                    b" to ",
                    src_name,
                    b"",
                ),
            );
            return un_backup(
                x,
                dst_name,
                dst_dirfd,
                drelname,
                rel_off,
                earlier_file.is_none(),
                src_sb.st_ino as u64,
                src_sb.st_dev as u64,
                dst_backup.as_deref(),
            );
        }
    } else if x.hard_link
        && !(!util::CAN_HARDLINK_SYMLINKS
            && src_mode & util::S_IFMT == util::S_IFLNK
            && x.dereference == Deref::Never)
    {
        let replace = x.unlink_dest_after_failed_open || x.interactive == Interactive::AskUser;
        if !create_hard_link(
            Some(src_name),
            util::AT_FDCWD,
            src_name,
            dst_name,
            dst_dirfd,
            drelname,
            replace,
            false,
            dereference,
        ) {
            return un_backup(
                x,
                dst_name,
                dst_dirfd,
                drelname,
                rel_off,
                earlier_file.is_none(),
                src_sb.st_ino as u64,
                src_sb.st_dev as u64,
                dst_backup.as_deref(),
            );
        }
    } else if src_mode & util::S_IFMT == util::S_IFREG
        || (x.copy_as_regular && src_mode & util::S_IFMT != util::S_IFLNK)
    {
        copied_as_regular = true;
        let mut new_dst_reg = new_dst;
        if !copy_reg(
            src_name,
            dst_name,
            dst_dirfd,
            drelname,
            x,
            dst_mode_bits & util::S_IRWXUGO,
            omitted_permissions,
            &mut new_dst_reg,
            &mut src_sb,
        ) {
            return un_backup(
                x,
                dst_name,
                dst_dirfd,
                drelname,
                rel_off,
                earlier_file.is_none(),
                src_sb.st_ino as u64,
                src_sb.st_dev as u64,
                dst_backup.as_deref(),
            );
        }
        new_dst = new_dst_reg;
    } else if src_mode & util::S_IFMT == util::S_IFIFO {
        let mode = src_mode & !omitted_permissions;
        let r = util::mknodat(dst_dirfd, drelname, mode, 0);
        if r.is_err() && util::mkfifoat(dst_dirfd, drelname, mode & !util::S_IFIFO).is_err() {
            let e = util::errno();
            util::error(0, e, &msg1(b"cannot create fifo ", dst_name, b""));
            return un_backup(
                x,
                dst_name,
                dst_dirfd,
                drelname,
                rel_off,
                earlier_file.is_none(),
                src_sb.st_ino as u64,
                src_sb.st_dev as u64,
                dst_backup.as_deref(),
            );
        }
    } else if src_mode & util::S_IFMT == util::S_IFBLK
        || src_mode & util::S_IFMT == util::S_IFCHR
        || src_mode & util::S_IFMT == util::S_IFSOCK
    {
        let mode = src_mode & !omitted_permissions;
        if util::mknodat(dst_dirfd, drelname, mode, src_sb.st_rdev as u64).is_err() {
            let e = util::errno();
            util::error(0, e, &msg1(b"cannot create special file ", dst_name, b""));
            return un_backup(
                x,
                dst_name,
                dst_dirfd,
                drelname,
                rel_off,
                earlier_file.is_none(),
                src_sb.st_ino as u64,
                src_sb.st_dev as u64,
                dst_backup.as_deref(),
            );
        }
    } else if src_mode & util::S_IFMT == util::S_IFLNK {
        dest_is_symlink = true;
        let src_link_val = match util::areadlink(src_name) {
            Ok(v) => v,
            Err(e) => {
                util::error(0, e, &msg1(b"cannot read symbolic link ", src_name, b""));
                return un_backup(
                    x,
                    dst_name,
                    dst_dirfd,
                    drelname,
                    rel_off,
                    earlier_file.is_none(),
                    src_sb.st_ino as u64,
                    src_sb.st_dev as u64,
                    dst_backup.as_deref(),
                );
            }
        };

        let mut symlink_err = match util::force_symlinkat(
            &src_link_val,
            dst_dirfd,
            drelname,
            x.unlink_dest_after_failed_open,
        ) {
            Err(e) => e,
            Ok(_) => 0,
        };
        if symlink_err > 0
            && x.update == UpdateType::Older
            && !new_dst
            && have_dst_sb
            && dst_sb.st_mode & util::S_IFMT == util::S_IFLNK
            && dst_sb.st_size as usize == src_link_val.len()
        {
            if let Ok(dest_link_val) = util::areadlinkat(dst_dirfd, drelname) {
                if dest_link_val == src_link_val {
                    symlink_err = 0;
                }
            }
        }
        if symlink_err > 0 {
            util::error(
                0,
                symlink_err,
                &msg1(b"cannot create symbolic link ", dst_name, b""),
            );
            return un_backup(
                x,
                dst_name,
                dst_dirfd,
                drelname,
                rel_off,
                earlier_file.is_none(),
                src_sb.st_ino as u64,
                src_sb.st_dev as u64,
                dst_backup.as_deref(),
            );
        }

        if x.preserve_security_context {
            restore_default_fscreatecon();
        }

        if x.preserve_ownership
            && util::lchownat(dst_dirfd, drelname, src_sb.st_uid, src_sb.st_gid).is_err()
            && !chown_failure_ok(x)
        {
            let e = util::errno();
            util::error(
                0,
                e,
                &msg1(b"failed to preserve ownership for ", dst_name, b""),
            );
            if x.require_preserve {
                return un_backup(
                    x,
                    dst_name,
                    dst_dirfd,
                    drelname,
                    rel_off,
                    earlier_file.is_none(),
                    src_sb.st_ino as u64,
                    src_sb.st_dev as u64,
                    dst_backup.as_deref(),
                );
            }
        }
    } else {
        util::error(0, 0, &msg1(b"", src_name, b" has unknown file type"));
        return un_backup(
            x,
            dst_name,
            dst_dirfd,
            drelname,
            rel_off,
            earlier_file.is_none(),
            src_sb.st_ino as u64,
            src_sb.st_dev as u64,
            dst_backup.as_deref(),
        );
    }

    // SELinux context for existing files.
    if !new_dst
        && !x.copy_as_regular
        && !(src_mode & util::S_IFMT == util::S_IFDIR)
        && (x.set_security_context || x.preserve_security_context)
        && !set_file_security_ctx(dst_name, false, x)
        && x.require_preserve_context
    {
        return un_backup(
            x,
            dst_name,
            dst_dirfd,
            drelname,
            rel_off,
            earlier_file.is_none(),
            src_sb.st_ino as u64,
            src_sb.st_dev as u64,
            dst_backup.as_deref(),
        );
    }

    // Record destination info.
    if command_line_arg && x.dest_info.is_some() {
        if let Ok(sb) = util::stat_at(dst_dirfd, drelname, false) {
            if let Some(ref info) = x.dest_info {
                info.record_file(drelname, sb.st_ino, sb.st_dev);
            }
        }
    }

    // --link non-dir done.
    if x.hard_link
        && !(src_mode & util::S_IFMT == util::S_IFDIR)
        && !(!util::CAN_HARDLINK_SYMLINKS
            && src_mode & util::S_IFMT == util::S_IFLNK
            && x.dereference == Deref::Never)
    {
        return delayed_ok;
    }
    if copied_as_regular {
        return delayed_ok;
    }

    // Preserve timestamps.
    if x.preserve_timestamps {
        let timespec = util::stat_times(&src_sb);
        let flags = if dest_is_symlink {
            libc::AT_SYMLINK_NOFOLLOW
        } else {
            0
        };
        if util::utimensat_times(dst_dirfd, drelname, &timespec, flags).is_err() {
            let e = util::errno();
            util::error(0, e, &msg1(b"preserving times for ", dst_name, b""));
            if x.require_preserve {
                return false;
            }
        }
    }

    // Ownership.
    if !dest_is_symlink
        && x.preserve_ownership
        && (new_dst || !util::same_owner_and_group(&src_sb, &dst_sb))
    {
        match set_owner(
            x, dst_name, dst_dirfd, drelname, -1, &src_sb, new_dst, &dst_sb,
        ) {
            -1 => return false,
            0 => {
                src_mode &= !(util::S_ISUID | util::S_ISGID | util::S_ISVTX);
            }
            _ => {}
        }
    }

    // xattrs.
    if x.preserve_xattr
        && !xattr::copy_attr(src_name, -1, dst_name, -1, x)
        && x.require_preserve_xattr
    {
        return false;
    }

    // Operations beyond this point may dereference a symlink.
    if dest_is_symlink {
        return delayed_ok;
    }

    set_author(dst_name, -1, &src_sb);

    if x.preserve_mode || x.move_mode {
        if acl::xcopy_acl(src_name, -1, dst_name, -1, src_mode) != 0 && x.require_preserve {
            return false;
        }
    } else if x.set_mode {
        if acl::xset_acl(dst_name, -1, x.mode) != 0 {
            return false;
        }
    } else if x.explicit_no_preserve_mode && new_dst {
        let default_permissions = if src_mode & util::S_IFMT == util::S_IFDIR
            || src_mode & util::S_IFMT == util::S_IFSOCK
        {
            util::S_IRWXUGO
        } else {
            util::MODE_RW_UGO
        };
        dst_mode = dst_sb.st_mode as u32;
        let mut dp = default_permissions;
        if src_mode & util::S_IFMT == util::S_IFDIR {
            dp |= dst_mode & util::S_ISGID;
        }
        if acl::xset_acl(dst_name, -1, dp & !util::cached_umask()) != 0 {
            return false;
        }
    } else {
        if omitted_permissions != 0 {
            omitted_permissions &= !util::cached_umask();
            if omitted_permissions != 0 && !restore_dst_mode {
                if new_dst {
                    match util::stat_at(dst_dirfd, drelname, false) {
                        Err(e) => {
                            util::error(0, e, &msg1(b"cannot stat ", dst_name, b""));
                            return false;
                        }
                        Ok(s) => dst_sb = s,
                    }
                }
                dst_mode = dst_sb.st_mode as u32;
                if omitted_permissions & !dst_mode != 0 {
                    restore_dst_mode = true;
                }
            }
        }
        if restore_dst_mode
            && util::lchmodat(dst_dirfd, drelname, dst_mode | omitted_permissions).is_err()
        {
            let e = util::errno();
            util::error(0, e, &msg1(b"preserving permissions for ", dst_name, b""));
            if x.require_preserve {
                return false;
            }
        }
    }

    delayed_ok
}

/// un_backup: the goto un_backup tail of copy_internal.
#[allow(clippy::too_many_arguments)]
fn un_backup(
    x: &CpOptions,
    dst_name: &[u8],
    dst_dirfd: RawFd,
    drelname: &[u8],
    rel_off: usize,
    forget: bool,
    ino: u64,
    dev: u64,
    dst_backup: Option<&[u8]>,
) -> bool {
    if x.preserve_security_context {
        restore_default_fscreatecon();
    }
    if forget {
        sets::forget_created(ino, dev);
    }
    if let Some(db) = dst_backup {
        let dst_relbackup = &db[rel_off..];
        match util::rename_at(dst_dirfd, dst_relbackup, dst_dirfd, drelname) {
            Ok(()) => {
                if x.verbose {
                    let mut m = Vec::new();
                    m.extend_from_slice(&quoteaf(db));
                    m.extend_from_slice(b" -> ");
                    m.extend_from_slice(&quoteaf(dst_name));
                    m.extend_from_slice(b" (unbackup)\n");
                    out1(&m);
                }
            }
            Err(e) => {
                let e2 = e;
                util::error(0, e2, &msg1(b"cannot un-backup ", dst_name, b""));
            }
        }
    }
    false
}

// ------------------------------------------------------------------
// copy() — copy.c copy()
// ------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
pub fn copy(
    src_name: &[u8],
    dst_name: &[u8],
    dst_dirfd: RawFd,
    dst_relname: &[u8],
    nonexistent_dst: i32,
    x: &CpOptions,
    copy_into_self: &mut bool,
    rename_succeeded: &mut bool,
) -> bool {
    // valid_options affirmations are compile-time invariants for cp.
    TOP_SRC.with(|c| *c.borrow_mut() = src_name.to_vec());
    TOP_DST.with(|c| *c.borrow_mut() = dst_name.to_vec());
    let mut first_dir_created = false;
    copy_internal(
        src_name,
        dst_name,
        dst_dirfd,
        dst_relname,
        nonexistent_dst,
        None,
        None,
        x,
        true,
        &mut first_dir_created,
        copy_into_self,
        rename_succeeded,
    )
}
