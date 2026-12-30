//! cp_options state, argmatch tables, and --preserve decoding —
//! faithful to cp.c cp_option_init/decode_preserve_arg and gnulib
//! argmatch.c XARGMATCH diagnostics.
#![allow(missing_docs)]

use crate::quotearg::{quote_locale, stderr_write, try_help_pub};
pub const CHMOD_MODE_BITS: u32 = 0o7777;
/// MODE_RW_UGO from system.h.
pub const MODE_RW_UGO: u32 = 0o666;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Deref {
    Undefined,
    Never,
    Always,
    CommandLineArguments,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SparseType {
    Never,
    Auto,
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReflinkType {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UpdateType {
    All,
    None,
    NoneFail,
    Older,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackupType {
    NoBackups,
    SimpleBackups,
    NumberedExistingBackups,
    NumberedBackups,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Interactive {
    Unspecified,
    AlwaysYes,
    AlwaysSkip,
    AskUser,
}

/// Port of struct cp_options (copy.h), cp-only fields.
#[derive(Clone)]
pub struct CpOptions {
    pub backup_type: BackupType,
    pub dereference: Deref,
    pub interactive: Interactive,
    pub sparse_mode: SparseType,
    /// set_mode: if true, chmod dest to exactly `mode`.
    pub set_mode: bool,
    pub mode: u32,
    /// copy_as_regular: treat everything as a regular file.
    pub copy_as_regular: bool,
    pub unlink_dest_before_opening: bool,
    pub unlink_dest_after_failed_open: bool,
    pub hard_link: bool,
    pub move_mode: bool,
    pub no_copy: bool,
    pub exchange: bool,
    pub install_mode: bool,
    pub chown_privileges: bool,
    pub owner_privileges: bool,
    pub one_file_system: bool,
    pub preserve_ownership: bool,
    pub preserve_mode: bool,
    pub preserve_timestamps: bool,
    pub explicit_no_preserve_mode: bool,
    pub preserve_security_context: bool,
    pub require_preserve_context: bool,
    /// selabel handle in C; SigmaOS has no SELinux so this is a flag
    /// that is never set (kept for structural parity with copy.c).
    pub set_security_context: bool,
    pub preserve_links: bool,
    pub data_copy_required: bool,
    pub require_preserve: bool,
    pub reduce_diagnostics: bool,
    pub preserve_xattr: bool,
    pub require_preserve_xattr: bool,
    pub recursive: bool,
    pub symbolic_link: bool,
    pub update: UpdateType,
    pub verbose: bool,
    pub keep_directory_symlink: bool,
    pub debug: bool,
    /// cp never sets stdin_tty (only mv does); kept for parity.
    pub stdin_tty: bool,
    pub open_dangling_dest_symlink: bool,
    pub last_file: bool,
    /// -1 = no rename attempted; >=0 = rename errno result (mv only).
    pub rename_errno: i32,
    pub reflink_mode: ReflinkType,
    pub dest_info: Option<crate::sets::FileSet>,
    pub src_info: Option<crate::sets::FileSet>,
}

impl Default for CpOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl CpOptions {
    /// cp_option_init + cp_options_default + the cp-specific tail
    /// (`x.copy_as_regular = copy_contents` is applied by main).
    pub fn new() -> Self {
        // SAFETY: geteuid is always available.
        let euid = unsafe { libc::geteuid() };
        CpOptions {
            // cp_options_default.
            chown_privileges: euid == 0,
            owner_privileges: euid == 0,
            rename_errno: -1,
            // cp_option_init.
            backup_type: BackupType::NoBackups,
            dereference: Deref::Undefined,
            interactive: Interactive::Unspecified,
            sparse_mode: SparseType::Auto,
            set_mode: false,
            mode: 0,
            copy_as_regular: true,
            unlink_dest_before_opening: false,
            unlink_dest_after_failed_open: false,
            hard_link: false,
            move_mode: false,
            no_copy: false,
            exchange: false,
            install_mode: false,
            one_file_system: false,
            reflink_mode: ReflinkType::Auto,
            preserve_ownership: false,
            preserve_mode: false,
            preserve_timestamps: false,
            explicit_no_preserve_mode: false,
            preserve_security_context: false,
            require_preserve_context: false,
            set_security_context: false,
            preserve_links: false,
            data_copy_required: true,
            require_preserve: false,
            reduce_diagnostics: false,
            preserve_xattr: false,
            require_preserve_xattr: false,
            recursive: false,
            symbolic_link: false,
            update: UpdateType::All,
            verbose: false,
            keep_directory_symlink: false,
            debug: false,
            stdin_tty: false,
            open_dangling_dest_symlink: std::env::var_os("POSIXLY_CORRECT").is_some(),
            last_file: false,
            dest_info: None,
            src_info: None,
        }
    }
}

// ------------------------------------------------------------------
// argmatch — unique-prefix matching over a table of (name -> value).
// ------------------------------------------------------------------

/// One argmatch table row.
pub struct ArgMatch<'a, T: Copy> {
    pub name: &'a [u8],
    pub value: T,
}

/// Valid-arguments block for diagnostics, formatted exactly like
/// argmatch.c's "Valid arguments are:\n  - 'a', 'b'\n  - 'c'\n".
pub fn valid_args_block(groups: &[&[&[u8]]]) -> Vec<u8> {
    let mut v = b"Valid arguments are:\n".to_vec();
    for g in groups {
        v.extend_from_slice(b"  - ");
        for (i, n) in g.iter().enumerate() {
            if i > 0 {
                v.extend_from_slice(b", ");
            }
            v.extend_from_slice(&quote_locale(n));
        }
        v.push(b'\n');
    }
    v
}

/// XARGMATCH: match ARG against TABLE (exact then unique-prefix with
/// same-value dedup). On failure print the argmatch diagnostic and
/// exit via try_help (status 1), exactly like argmatch_die + usage.
pub fn argmatch<T: Copy + PartialEq>(
    opt_name: &[u8],
    arg: &[u8],
    table: &[ArgMatch<'_, T>],
    groups: &[&[&[u8]]],
) -> T {
    let q = |s: &[u8]| quote_locale(s);
    // Exact match wins immediately.
    for row in table {
        if arg == row.name {
            return row.value;
        }
    }
    // Prefix matches; ambiguous iff they map to >1 distinct value.
    let hits: Vec<&ArgMatch<'_, T>> = table
        .iter()
        .filter(|r| r.name.len() > arg.len() && r.name.starts_with(arg))
        .collect();
    let mut distinct: Vec<T> = Vec::new();
    for h in &hits {
        if !distinct.contains(&h.value) {
            distinct.push(h.value);
        }
    }
    if distinct.len() == 1 {
        return distinct[0];
    }
    let mut m = Vec::new();
    if hits.is_empty() {
        m.extend_from_slice(b"invalid argument ");
        m.extend_from_slice(&q(arg));
    } else {
        m.extend_from_slice(b"ambiguous argument ");
        m.extend_from_slice(&q(arg));
    }
    m.extend_from_slice(b" for ");
    m.extend_from_slice(&q(opt_name));
    // argmatch_invalid → error(0,0,...): adds "prog: " prefix + newline.
    crate::util::error(0, 0, &m);
    // argmatch_valid → "Valid arguments are:\n  - 'a', 'b'\n..."
    stderr_write(&valid_args_block(groups));
    try_help_pub();
}

// ------------------------------------------------------------------
// decode_preserve_arg — --preserve[=ATTR_LIST] / --no-preserve=...
// ------------------------------------------------------------------

const PRESERVE_ARGS: &[&[u8]] = &[
    b"mode",
    b"timestamps",
    b"ownership",
    b"links",
    b"context",
    b"xattr",
    b"all",
];
const PRESERVE_GROUPS: &[&[&[u8]]] = &[
    &[b"mode"],
    &[b"timestamps"],
    &[b"ownership"],
    &[b"links"],
    &[b"context"],
    &[b"xattr"],
    &[b"all"],
];

/// Port of decode_preserve_arg. SELinux disabled ⇒ 'all' does not set
/// preserve_security_context, matching `if (selinux_enabled)`.
pub fn decode_preserve_arg(arg: &[u8], x: &mut CpOptions, on_off: bool) {
    for s in arg.split(|&c| c == b',') {
        let idx = argmatch_index(
            if on_off {
                b"--preserve"
            } else {
                b"--no-preserve"
            },
            s,
            PRESERVE_ARGS,
            PRESERVE_GROUPS,
        );
        match idx {
            0 => {
                x.preserve_mode = on_off;
                x.explicit_no_preserve_mode = !on_off;
            }
            1 => x.preserve_timestamps = on_off,
            2 => x.preserve_ownership = on_off,
            3 => x.preserve_links = on_off,
            4 => {
                x.require_preserve_context = on_off;
                x.preserve_security_context = on_off;
            }
            5 => {
                x.preserve_xattr = on_off;
                x.require_preserve_xattr = on_off;
            }
            _ => {
                // PRESERVE_ALL
                x.preserve_mode = on_off;
                x.preserve_timestamps = on_off;
                x.preserve_ownership = on_off;
                x.preserve_links = on_off;
                x.explicit_no_preserve_mode = !on_off;
                // selinux_enabled is false for SigmaOS (no SELinux).
                x.preserve_xattr = on_off;
            }
        }
    }
}

/// argmatch returning the index into `names` (for decode_preserve_arg).
fn argmatch_index(opt_name: &[u8], arg: &[u8], names: &[&[u8]], groups: &[&[&[u8]]]) -> usize {
    for (i, n) in names.iter().enumerate() {
        if arg == *n {
            return i;
        }
    }
    let hits: Vec<usize> = names
        .iter()
        .enumerate()
        .filter(|(_, n)| n.len() > arg.len() && n.starts_with(arg))
        .map(|(i, _)| i)
        .collect();
    // argmatch is value-based; here each index is a distinct value,
    // so any >1 distinct hit is ambiguous.
    let distinct: std::collections::BTreeSet<usize> = hits.iter().copied().collect();
    if distinct.len() == 1 {
        return hits[0];
    }
    let mut m = Vec::new();
    if hits.is_empty() {
        m.extend_from_slice(b"invalid argument ");
        m.extend_from_slice(&quote_locale(arg));
    } else {
        m.extend_from_slice(b"ambiguous argument ");
        m.extend_from_slice(&quote_locale(arg));
    }
    m.extend_from_slice(b" for ");
    m.extend_from_slice(&quote_locale(opt_name));
    crate::util::error(0, 0, &m);
    stderr_write(&valid_args_block(groups));
    try_help_pub();
}

// ------------------------------------------------------------------
// xget_version — --backup[=CONTROL] / VERSION_CONTROL.
// ------------------------------------------------------------------

// backup_args / backup_types from gnulib backup-find.c — 8 entries,
// synonyms share values so argmatch dedups ambiguity by value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(clippy::enum_variant_names)]
enum VBackup {
    NoBackups,
    SimpleBackups,
    NumberedExistingBackups,
    NumberedBackups,
}

const VERSION_ROWS: &[ArgMatch<'static, VBackup>] = &[
    ArgMatch {
        name: b"none",
        value: VBackup::NoBackups,
    },
    ArgMatch {
        name: b"off",
        value: VBackup::NoBackups,
    },
    ArgMatch {
        name: b"simple",
        value: VBackup::SimpleBackups,
    },
    ArgMatch {
        name: b"never",
        value: VBackup::SimpleBackups,
    },
    ArgMatch {
        name: b"existing",
        value: VBackup::NumberedExistingBackups,
    },
    ArgMatch {
        name: b"nil",
        value: VBackup::NumberedExistingBackups,
    },
    ArgMatch {
        name: b"numbered",
        value: VBackup::NumberedBackups,
    },
    ArgMatch {
        name: b"t",
        value: VBackup::NumberedBackups,
    },
];

const VERSION_GROUPS: &[&[&[u8]]] = &[
    &[b"none", b"off"],
    &[b"simple", b"never"],
    &[b"existing", b"nil"],
    &[b"numbered", b"t"],
];

fn vbackup_to_backup(t: VBackup) -> BackupType {
    match t {
        VBackup::NoBackups => BackupType::NoBackups,
        VBackup::SimpleBackups => BackupType::SimpleBackups,
        VBackup::NumberedExistingBackups => BackupType::NumberedExistingBackups,
        VBackup::NumberedBackups => BackupType::NumberedBackups,
    }
}

/// get_version(context, version): NULL/empty → numbered_existing;
/// else XARGMATCH with context as the diagnostic name.
pub fn get_version(context: &[u8], version: Option<&[u8]>) -> BackupType {
    match version {
        None => vbackup_to_backup(VBackup::NumberedExistingBackups),
        Some([]) => vbackup_to_backup(VBackup::NumberedExistingBackups),
        Some(v) => {
            let t = argmatch(context, v, VERSION_ROWS, VERSION_GROUPS);
            vbackup_to_backup(t)
        }
    }
}

/// xget_version(context, version): nonempty version → get_version;
/// else get_version("$VERSION_CONTROL", $VERSION_CONTROL).
pub fn xget_version(context: &[u8], version: Option<&[u8]>) -> BackupType {
    match version {
        Some(v) if !v.is_empty() => get_version(context, Some(v)),
        _ => {
            let env = std::env::var_os("VERSION_CONTROL");
            let envb = env.as_ref().map(|s| {
                use std::os::unix::ffi::OsStrExt;
                s.as_bytes().to_vec()
            });
            get_version(b"$VERSION_CONTROL", envb.as_deref())
        }
    }
}
