//! ACL/permission application — faithful port of the USE_XATTR paths
//! in gnulib qcopy-acl.c / copy-acl.c / qset-acl.c / set-acl.c, plus
//! set_permissions' Linux reduction (mode-only ctx → chmod_or_fchmod).
#![allow(missing_docs)]

use crate::quotearg::quote_locale;
use crate::util;
use crate::xattr;
use std::os::fd::RawFd;

/// qcopy_acl(src_name, source_desc, dst_name, dest_desc, mode):
/// chmod_or_fchmod first, then copy ACL xattrs only (silent ctx).
/// Returns 0/-2(src err)/-1(dst err) — attr_copy collapses to -1.
fn qcopy_acl(
    src_name: &[u8],
    source_desc: RawFd,
    dst_name: &[u8],
    dest_desc: RawFd,
    mode: u32,
) -> i32 {
    // chmod_or_fchmod(dst_name, dest_desc, mode)
    let ret = match util::chmod_or_fchmod(dest_desc, dst_name, mode) {
        Ok(()) => 0,
        Err(e) => {
            util::set_errno(e);
            -1
        }
    };
    if ret == 0 {
        xattr::copy_acl_xattrs(src_name, source_desc, dst_name, dest_desc)
    } else {
        ret
    }
}

/// xcopy_acl: qcopy_acl + diagnostics. -2 → quote(src_name);
/// -1 → "preserving permissions for %s" quote(dst_name).
pub fn xcopy_acl(
    src_name: &[u8],
    source_desc: RawFd,
    dst_name: &[u8],
    dest_desc: RawFd,
    mode: u32,
) -> i32 {
    let ret = qcopy_acl(src_name, source_desc, dst_name, dest_desc, mode);
    match ret {
        -2 => {
            let m = quote_locale(src_name);
            util::error(0, util::errno(), &m);
        }
        -1 => {
            let mut m = b"preserving permissions for ".to_vec();
            m.extend_from_slice(&quote_locale(dst_name));
            util::error(0, util::errno(), &m);
        }
        _ => {}
    }
    ret
}

/// qset_acl(name, desc, mode): set_permissions with a mode-only ctx.
/// On Linux with USE_XATTR this reduces to chmod_or_fchmod for files
/// that have no non-trivial ACL yet (all cp call sites create the dest
/// or only chmod); see set-permissions.c. Public: copy.c's set_owner
/// calls it directly.
pub fn qset_acl(name: &[u8], desc: RawFd, mode: u32) -> i32 {
    match util::chmod_or_fchmod(desc, name, mode) {
        Ok(()) => 0,
        Err(e) => {
            util::set_errno(e);
            -1
        }
    }
}

/// xset_acl: qset_acl + diagnostic on failure.
pub fn xset_acl(name: &[u8], desc: RawFd, mode: u32) -> i32 {
    let ret = qset_acl(name, desc, mode);
    if ret != 0 {
        let mut m = b"setting permissions for ".to_vec();
        m.extend_from_slice(&quote_locale(name));
        util::error(0, util::errno(), &m);
    }
    ret
}
