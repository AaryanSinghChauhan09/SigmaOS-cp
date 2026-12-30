//! Extended attribute copying — faithful port of libattr's
//! attr_copy_file/attr_copy_fd/attr_copy_action/attr_copy_check_permissions
//! plus copy.c's copy_attr() error-context selection.
#![allow(missing_docs)]

use crate::options::CpOptions;
use crate::quotearg::quoteaf;
use crate::util;
use std::os::fd::RawFd;
use std::sync::{Mutex, OnceLock};

// ------------------------------------------------------------------
// /etc/xattr.conf parsing (attr_copy_action)
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum XAction {
    Skip,
    Permissions,
}

type XattrActions = Vec<(Vec<u8>, XAction)>;
static XATTR_ACTIONS: OnceLock<Mutex<Option<XattrActions>>> = OnceLock::new();

fn actions() -> &'static Mutex<Option<XattrActions>> {
    XATTR_ACTIONS.get_or_init(|| Mutex::new(None))
}

/// attr_parse_attr_conf: parse /etc/xattr.conf once. Returns true on
/// success (including ENOENT → empty list); false on parse/read error
/// (diagnostic emitted like libattr's error(ctx,...) — but ctx is NULL
/// for our callers so silent).
fn parse_xattr_conf() -> bool {
    let mut guard = actions().lock().unwrap();
    if guard.is_some() {
        return true;
    }
    let data = match std::fs::read("/etc/xattr.conf") {
        Ok(d) => d,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                *guard = Some(Vec::new());
                return true;
            }
            // fopen failure other than ENOENT → fail path (silent for us)
            *guard = Some(Vec::new());
            return false;
        }
    };
    // Tokenizer mirroring attr_parse_attr_conf.
    let mut list: Vec<(Vec<u8>, XAction)> = Vec::new();
    let mut i = 0usize;
    let n = data.len();
    let is_space = |c: u8| c == b' ' || c == b'\t' || c == b'\n';
    loop {
        while i < n && is_space(data[i]) {
            i += 1;
        }
        // pattern = strndup up to " \t\n#"
        let start = i;
        while i < n && !is_space(data[i]) && data[i] != b'#' {
            i += 1;
        }
        let plen = i - start;
        if i < n && data[i] == b'#' {
            if plen != 0 {
                // parse_error
                *guard = Some(Vec::new());
                return false;
            }
            while i < n && data[i] != b'\n' {
                i += 1;
            }
            continue;
        } else if i >= n {
            break;
        } else if data[i] == b'\n' {
            // parse_error (plen==0 case handled above? t[len]=='\n' →
            // parse_error only when reached here with plen possibly>0)
            *guard = Some(Vec::new());
            return false;
        }
        if plen == 0 {
            // t[len]==0 handled by i>=n; plen==0 with space → loop
            continue;
        }
        let pattern = data[start..start + plen].to_vec();
        while i < n && (data[i] == b' ' || data[i] == b'\t') {
            i += 1;
        }
        let astart = i;
        while i < n && !is_space(data[i]) && data[i] != b'#' {
            i += 1;
        }
        let alen = i - astart;
        let action = if alen == 4 && &data[astart..astart + 4] == b"skip" {
            XAction::Skip
        } else if alen == 11 && &data[astart..astart + 11] == b"permissions" {
            XAction::Permissions
        } else {
            *guard = Some(Vec::new());
            return false;
        };
        while i < n && (data[i] == b' ' || data[i] == b'\t') {
            i += 1;
        }
        if i < n && data[i] != b'#' && data[i] != b'\n' {
            *guard = Some(Vec::new());
            return false;
        }
        // prepend (later entries win)
        list.insert(0, (pattern, action));
        while i < n && data[i] != b'\n' {
            i += 1;
        }
    }
    *guard = Some(list);
    true
}

/// attr_copy_action(name): matched action or None (default 0=copy).
/// Returns Some(Skip)/Some(Permissions)/None.
fn attr_copy_action(name: &[u8]) -> Option<XAction> {
    if !parse_xattr_conf() {
        return None;
    }
    let guard = actions().lock().unwrap();
    let list = guard.as_ref().unwrap();
    for (pat, act) in list {
        if fnmatch(pat, name) {
            return Some(*act);
        }
    }
    None
}

fn fnmatch(pattern: &[u8], name: &[u8]) -> bool {
    let p = util::cstr_pub(pattern);
    let s = util::cstr_pub(name);
    // SAFETY: both NUL-terminated.
    unsafe { libc::fnmatch(p.as_ptr(), s.as_ptr(), 0) == 0 }
}

/// attr_copy_check_permissions: copy iff action == 0 (not skip,
/// not permissions).
fn check_permissions(name: &[u8]) -> bool {
    attr_copy_action(name).is_none()
}

/// is_attr_permissions (qcopy-acl.c): the ACL xattr names or any
/// xattr.conf "permissions" entry.
fn is_attr_permissions(name: &[u8]) -> bool {
    name == b"system.posix_acl_access"
        || name == b"system.posix_acl_default"
        || name == b"system.nfs4_acl"
        || matches!(attr_copy_action(name), Some(XAction::Permissions))
}

// ------------------------------------------------------------------
// Error reporting (copy.c copy_attr_error / copy_attr_allerror)
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ErrMode {
    /// copy_attr_allerror: report every errno.
    All,
    /// copy_attr_error: suppress ENOTSUP/ENODATA.
    SuppressUnsupported,
    /// ctx == NULL: silent.
    Silent,
}

/// verror(0, err, fmt-with-args): "prog: msg: strerror" — our fmt is
/// already formatted; err is the captured errno.
fn report(mode: ErrMode, err: i32, msg: &[u8]) {
    if mode == ErrMode::Silent {
        return;
    }
    if mode == ErrMode::SuppressUnsupported && util::errno_unsupported(err) {
        return;
    }
    util::error(0, err, msg);
}

// ------------------------------------------------------------------
// attr_copy_file / attr_copy_fd
// ------------------------------------------------------------------

/// attr_copy_file(src_path, dst_path, check=is_attr_permissions|None,
/// ctx). Returns 0 on success, -1 on failure (libattr semantics).
/// `check` selects which xattrs to copy: None → check_permissions,
/// Some → is_attr_permissions.
fn attr_copy_file(src: &[u8], dst: &[u8], mode: ErrMode, acl_only: bool) -> i32 {
    let check = |name: &[u8]| {
        if acl_only {
            is_attr_permissions(name)
        } else {
            check_permissions(name)
        }
    };

    // llistxattr(src, NULL, 0)
    let size = match util::listxattr_path(src, None, 0) {
        Ok(s) => s,
        Err(e) => {
            if e != libc::ENOSYS && !util::is_enotsup(e) {
                let mut m = b"listing attributes of ".to_vec();
                m.extend_from_slice(&quoteaf(src));
                report(mode, e, &m);
                return -1;
            }
            return 0;
        }
    };
    if size < 0 {
        return 0;
    }
    let size = size as usize;
    let mut names = vec![0u8; size + 1];
    let n = match util::listxattr_path(src, Some(&mut names), size) {
        Ok(s) => s,
        Err(e) => {
            let mut m = b"listing attributes of ".to_vec();
            m.extend_from_slice(&quoteaf(src));
            report(mode, e, &m);
            return -1;
        }
    };
    names.truncate(n as usize);
    names.push(0);

    let mut ret = 0i32;
    let mut setxattr_enotsup = 0u32;
    // Iterate NUL-separated names.
    let mut pos = 0usize;
    while pos < names.len() {
        let end = names[pos..]
            .iter()
            .position(|&c| c == 0)
            .map(|i| pos + i)
            .unwrap_or(names.len());
        let name = &names[pos..end];
        pos = end + 1;
        if name.is_empty() || !check(name) {
            continue;
        }
        // lgetxattr size
        let vsize = match util::getxattr_path_size(src, name) {
            Ok(s) => s,
            Err(e) => {
                let mut m = b"getting attribute ".to_vec();
                m.extend_from_slice(&quoteaf(name));
                m.extend_from_slice(b" of ");
                m.extend_from_slice(&quoteaf(src));
                report(mode, e, &m);
                ret = -1;
                continue;
            }
        };
        if vsize < 0 {
            continue;
        }
        let vsize = vsize as usize;
        let mut value = vec![0u8; vsize];
        match util::getxattr_path(src, name, &mut value) {
            Ok(_) => {}
            Err(e) => {
                let mut m = b"getting attribute ".to_vec();
                m.extend_from_slice(&quoteaf(name));
                m.extend_from_slice(b" of ");
                m.extend_from_slice(&quoteaf(src));
                report(mode, e, &m);
                ret = -1;
                continue;
            }
        }
        match util::setxattr_path(dst, name, &value, 0) {
            Ok(()) => {}
            Err(e) => {
                if e == libc::ENOTSUP {
                    setxattr_enotsup += 1;
                } else if e == libc::ENOSYS {
                    let mut m = b"setting attributes for ".to_vec();
                    m.extend_from_slice(&quoteaf(dst));
                    report(mode, e, &m);
                    ret = -1;
                    break;
                } else {
                    let mut m = b"setting attribute ".to_vec();
                    m.extend_from_slice(&quoteaf(name));
                    m.extend_from_slice(b" for ");
                    m.extend_from_slice(&quoteaf(dst));
                    report(mode, e, &m);
                    ret = -1;
                }
            }
        }
    }
    if setxattr_enotsup > 0 {
        let mut m = b"setting attributes for ".to_vec();
        m.extend_from_slice(&quoteaf(dst));
        report(mode, libc::ENOTSUP, &m);
        ret = -1;
    }
    ret
}

/// attr_copy_fd(src_path, src_fd, dst_path, dst_fd, check, ctx).
fn attr_copy_fd(
    src: &[u8],
    src_fd: RawFd,
    dst: &[u8],
    dst_fd: RawFd,
    mode: ErrMode,
    acl_only: bool,
) -> i32 {
    let check = |name: &[u8]| {
        if acl_only {
            is_attr_permissions(name)
        } else {
            check_permissions(name)
        }
    };

    let size = match util::flistxattr(src_fd, None, 0) {
        Ok(s) => s,
        Err(e) => {
            if e != libc::ENOSYS && !util::is_enotsup(e) {
                let mut m = b"listing attributes of ".to_vec();
                m.extend_from_slice(&quoteaf(src));
                report(mode, e, &m);
                return -1;
            }
            return 0;
        }
    };
    if size < 0 {
        return 0;
    }
    let size = size as usize;
    let mut names = vec![0u8; size + 1];
    let n = match util::flistxattr(src_fd, Some(&mut names), size) {
        Ok(s) => s,
        Err(e) => {
            let mut m = b"listing attributes of ".to_vec();
            m.extend_from_slice(&quoteaf(src));
            report(mode, e, &m);
            return -1;
        }
    };
    names.truncate(n as usize);
    names.push(0);

    let mut ret = 0i32;
    let mut setxattr_enotsup = 0u32;
    let mut pos = 0usize;
    while pos < names.len() {
        let end = names[pos..]
            .iter()
            .position(|&c| c == 0)
            .map(|i| pos + i)
            .unwrap_or(names.len());
        let name = &names[pos..end];
        pos = end + 1;
        if name.is_empty() || !check(name) {
            continue;
        }
        let vsize = match util::fgetxattr_size(src_fd, name) {
            Ok(s) => s,
            Err(e) => {
                let mut m = b"getting attribute ".to_vec();
                m.extend_from_slice(&quoteaf(name));
                m.extend_from_slice(b" of ");
                m.extend_from_slice(&quoteaf(src));
                report(mode, e, &m);
                ret = -1;
                continue;
            }
        };
        if vsize < 0 {
            continue;
        }
        let vsize = vsize as usize;
        let mut value = vec![0u8; vsize];
        match util::fgetxattr(src_fd, name, &mut value) {
            Ok(_) => {}
            Err(e) => {
                let mut m = b"getting attribute ".to_vec();
                m.extend_from_slice(&quoteaf(name));
                m.extend_from_slice(b" of ");
                m.extend_from_slice(&quoteaf(src));
                report(mode, e, &m);
                ret = -1;
                continue;
            }
        }
        match util::fsetxattr(dst_fd, name, &value, 0) {
            Ok(()) => {}
            Err(e) => {
                if e == libc::ENOTSUP {
                    setxattr_enotsup += 1;
                } else if e == libc::ENOSYS {
                    let mut m = b"setting attributes for ".to_vec();
                    m.extend_from_slice(&quoteaf(dst));
                    report(mode, e, &m);
                    ret = -1;
                    break;
                } else {
                    let mut m = b"setting attribute ".to_vec();
                    m.extend_from_slice(&quoteaf(name));
                    m.extend_from_slice(b" for ");
                    m.extend_from_slice(&quoteaf(dst));
                    report(mode, e, &m);
                    ret = -1;
                }
            }
        }
    }
    if setxattr_enotsup > 0 {
        let mut m = b"setting attributes for ".to_vec();
        m.extend_from_slice(&quoteaf(dst));
        report(mode, libc::ENOTSUP, &m);
        ret = -1;
    }
    ret
}

// ------------------------------------------------------------------
// copy_attr() — copy.c's wrapper with error-context selection
// ------------------------------------------------------------------

/// copy_attr(src_path, src_fd, dst_path, dst_fd, x) → true on success.
/// fd path used only when both fds >= 0.
pub fn copy_attr(
    src_path: &[u8],
    src_fd: RawFd,
    dst_path: &[u8],
    dst_fd: RawFd,
    x: &CpOptions,
) -> bool {
    let all_errors = !x.data_copy_required || x.require_preserve_xattr;
    let some_errors = !all_errors && !x.reduce_diagnostics;
    let mode = if all_errors {
        ErrMode::All
    } else if some_errors {
        ErrMode::SuppressUnsupported
    } else {
        ErrMode::Silent
    };
    // check = nullptr (no SELinux in SigmaOS) → check_permissions.
    let ret = if src_fd >= 0 && dst_fd >= 0 {
        attr_copy_fd(src_path, src_fd, dst_path, dst_fd, mode, false)
    } else {
        attr_copy_file(src_path, dst_path, mode, false)
    };
    ret >= 0
}

/// attr_copy with the ACL-only check (qcopy-acl.c's is_attr_permissions),
/// ctx=NULL (silent). Returns attr_copy's 0/-1.
pub fn copy_acl_xattrs(src_path: &[u8], src_fd: RawFd, dst_path: &[u8], dst_fd: RawFd) -> i32 {
    if src_fd >= 0 && dst_fd >= 0 {
        attr_copy_fd(src_path, src_fd, dst_path, dst_fd, ErrMode::Silent, true)
    } else {
        attr_copy_file(src_path, dst_path, ErrMode::Silent, true)
    }
}
