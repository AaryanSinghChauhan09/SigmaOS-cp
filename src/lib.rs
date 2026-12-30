//! cp — copy files and directories.
//!
//! Faithful port of GNU coreutils 9.7 `cp`: the copy engine
//! (copy.c), option decoding (cp.c), and the gnulib helpers they
//! depend on. Unsafe FFI is confined to this library; main.rs keeps
//! `#![forbid(unsafe_code)]`.
#![allow(missing_docs)]

pub mod acl;
pub mod backup;
pub mod engine;
pub mod options;
pub mod quotearg;
pub mod sets;
pub mod util;
pub mod xattr;

pub use options::{BackupType, CpOptions, Deref, Interactive, ReflinkType, SparseType, UpdateType};

use std::sync::OnceLock;

// ------------------------------------------------------------------
// program name — gnulib progname.c
// ------------------------------------------------------------------

static PROGRAM_INVOCATION: OnceLock<Vec<u8>> = OnceLock::new();

/// set_program_name(argv[0]): store verbatim; also derive the
/// basename used by error() diagnostics (glibc program_invocation_
/// short_name semantics).
pub fn set_program_name(argv0: &[u8]) {
    let _ = PROGRAM_INVOCATION.set(argv0.to_vec());
}

/// program_invocation_name: argv[0] verbatim (used by usage(),
/// emit_try_help(), and getopt diagnostics).
pub fn program_invocation_name() -> &'static [u8] {
    PROGRAM_INVOCATION
        .get()
        .map(|v| v.as_slice())
        .unwrap_or(b"cp")
}

/// program_name(): basename of argv[0] — the prefix glibc error(3)
/// prints ("gnucp: ...").
pub fn program_name() -> &'static [u8] {
    let a0 = program_invocation_name();
    let base = match a0.iter().rposition(|&c| c == b'/') {
        Some(i) => &a0[i + 1..],
        None => a0,
    };
    if base.is_empty() {
        a0
    } else {
        // SAFETY-FREE: 'static via leaked copy is overkill; the
        // basename is a subslice of the 'static argv0 storage.
        unsafe { std::mem::transmute::<&[u8], &'static [u8]>(base) }
    }
}

// ------------------------------------------------------------------
// getopt_long replica — glibc _getopt_internal semantics
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ArgReq {
    NoArgument = 0,
    RequiredArgument = 1,
    OptionalArgument = 2,
}

/// One struct option entry.
pub struct LongOpt {
    pub name: &'static [u8],
    pub has_arg: ArgReq,
    /// value returned for this option (the getopt "val").
    pub val: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ordering {
    Permute,
    RequireOrder,
    ReturnInOrder,
}

/// cp.c file-scope statics.
static PARENTS_OPTION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static REMOVE_TRAILING_SLASHES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_parents_option(v: bool) {
    PARENTS_OPTION.store(v, std::sync::atomic::Ordering::SeqCst);
}
pub fn parents_option() -> bool {
    PARENTS_OPTION.load(std::sync::atomic::Ordering::SeqCst)
}
pub fn set_remove_trailing_slashes(v: bool) {
    REMOVE_TRAILING_SLASHES.store(v, std::sync::atomic::Ordering::SeqCst);
}
pub fn remove_trailing_slashes_flag() -> bool {
    REMOVE_TRAILING_SLASHES.load(std::sync::atomic::Ordering::SeqCst)
}

/// GNU getopt state for a single getopt_long pass.
pub struct Getopt {
    argv: Vec<Vec<u8>>,
    /// operands collected so far is implicit; this is the scan model:
    /// we process argv left-to-right and collect non-options.
    pos: usize,
    ordering: Ordering,
    /// set when "--" terminator was seen.
    done_opts: bool,
    /// optarg for the most recent option.
    pub optarg: Option<Vec<u8>>,
    /// first operand index in the (logically permuted) argv — i.e.
    /// number of option-events is irrelevant; operands list replaces it.
    pub operands: Vec<Vec<u8>>,
    /// Set to true when getopt would return 1 (RETURN_IN_ORDER
    /// non-option) — cp treats it via `default:` → usage(1).
    pub returned_nonoption: bool,
    /// The optstring (e.g. "bfint:uvS:TZ" for mv, cp's for cp).
    optstring: &'static [u8],
}

impl Getopt {
    /// new(argc, argv, optstring): argv includes argv[0] at index 0.
    pub fn new_with_optstring(args: &[Vec<u8>], optstring: &'static [u8]) -> Self {
        let ordering =
            if util::posixly_correct() || std::env::var_os("_POSIX_OPTION_ORDER").is_some() {
                Ordering::RequireOrder
            } else if args
                .first()
                .map(|a| a.first() == Some(&b'-'))
                .unwrap_or(false)
            {
                Ordering::ReturnInOrder
            } else {
                Ordering::Permute
            };
        Getopt {
            argv: args.to_vec(),
            pos: 1,
            ordering,
            done_opts: false,
            optarg: None,
            operands: Vec::new(),
            returned_nonoption: false,
            optstring,
        }
    }

    /// cp's optstring.
    pub fn new(args: &[Vec<u8>]) -> Self {
        Self::new_with_optstring(args, b"abdfHilLnprst:uvxPRS:TZ")
    }

    fn opt_req(&self, c: u8) -> Option<ArgReq> {
        let opts = self.optstring;
        let mut i = 0;
        while i < opts.len() {
            let ch = opts[i];
            if ch == c {
                return Some(if i + 1 < opts.len() && opts[i + 1] == b':' {
                    if i + 2 < opts.len() && opts[i + 2] == b':' {
                        ArgReq::OptionalArgument
                    } else {
                        ArgReq::RequiredArgument
                    }
                } else {
                    ArgReq::NoArgument
                });
            }
            i += 1;
        }
        None
    }

    fn err_unrecognized_long(&self, text: &[u8]) {
        let mut m = Vec::new();
        m.extend_from_slice(program_invocation_name());
        m.extend_from_slice(b": unrecognized option '--");
        m.extend_from_slice(text);
        m.extend_from_slice(b"'\n");
        crate::quotearg::stderr_write(&m);
    }

    fn err_ambiguous_long(&self, text: &[u8], matches: &[&'static [u8]]) {
        let mut m = Vec::new();
        m.extend_from_slice(program_invocation_name());
        m.extend_from_slice(b": option '--");
        m.extend_from_slice(text);
        m.extend_from_slice(b"' is ambiguous; possibilities:");
        for n in matches {
            m.extend_from_slice(b" '--");
            m.extend_from_slice(n);
            m.push(b'\'');
        }
        m.push(b'\n');
        crate::quotearg::stderr_write(&m);
    }

    fn err_no_arg_long(&self, name: &[u8]) {
        let mut m = Vec::new();
        m.extend_from_slice(program_invocation_name());
        m.extend_from_slice(b": option '--");
        m.extend_from_slice(name);
        m.extend_from_slice(b"' doesn't allow an argument\n");
        crate::quotearg::stderr_write(&m);
    }

    fn err_req_arg_long(&self, name: &[u8]) {
        let mut m = Vec::new();
        m.extend_from_slice(program_invocation_name());
        m.extend_from_slice(b": option '--");
        m.extend_from_slice(name);
        m.extend_from_slice(b"' requires an argument\n");
        crate::quotearg::stderr_write(&m);
    }

    fn err_invalid_short(&self, c: u8) {
        let mut m = Vec::new();
        m.extend_from_slice(program_invocation_name());
        m.extend_from_slice(b": invalid option -- '");
        m.push(c);
        m.extend_from_slice(b"'\n");
        crate::quotearg::stderr_write(&m);
    }

    fn err_req_arg_short(&self, c: u8) {
        let mut m = Vec::new();
        m.extend_from_slice(program_invocation_name());
        m.extend_from_slice(b": option requires an argument -- '");
        m.push(c);
        m.extend_from_slice(b"'\n");
        crate::quotearg::stderr_write(&m);
    }

    /// getopt_long(): returns Some(val) for an option, None at end of
    /// options. '?' (0x3f) is returned for errors (already diagnosed).
    /// Non-option args accumulate in self.operands.
    pub fn getopt_long(&mut self, longopts: &[LongOpt]) -> Option<i32> {
        loop {
            if self.pos >= self.argv.len() {
                return None;
            }
            let arg = self.argv[self.pos].clone();
            if self.done_opts {
                self.operands.push(arg);
                self.pos += 1;
                continue;
            }
            // "--" terminator.
            if arg == b"--" {
                self.done_opts = true;
                self.pos += 1;
                continue;
            }
            // Long option?
            if arg.len() > 2 && arg[0] == b'-' && arg[1] == b'-' {
                let body = &arg[2..];
                // Split name=value at first '='.
                let eq = body.iter().position(|&c| c == b'=');
                let (name, attached) = match eq {
                    Some(i) => (&body[..i], Some(body[i + 1..].to_vec())),
                    None => (body, None),
                };
                // Exact match first.
                let mut found: Option<&LongOpt> = None;
                for lo in longopts {
                    if lo.name == name {
                        found = Some(lo);
                        break;
                    }
                }
                if found.is_none() && !name.is_empty() {
                    let matches: Vec<&LongOpt> = longopts
                        .iter()
                        .filter(|lo| lo.name.len() > name.len() && lo.name.starts_with(name))
                        .collect();
                    match matches.len() {
                        0 => {
                            self.err_unrecognized_long(body);
                            self.pos += 1;
                            return Some(b'?' as i32);
                        }
                        1 => found = Some(matches[0]),
                        _ => {
                            let names: Vec<&'static [u8]> =
                                matches.iter().map(|m| m.name).collect();
                            self.err_ambiguous_long(body, &names);
                            self.pos += 1;
                            return Some(b'?' as i32);
                        }
                    }
                }
                let lo = match found {
                    Some(l) => l,
                    None => {
                        // "--=x" or "--" handled above; empty name.
                        self.err_unrecognized_long(body);
                        self.pos += 1;
                        return Some(b'?' as i32);
                    }
                };
                match lo.has_arg {
                    ArgReq::NoArgument => {
                        if attached.is_some() {
                            self.err_no_arg_long(name);
                            self.pos += 1;
                            return Some(b'?' as i32);
                        }
                        self.optarg = None;
                    }
                    ArgReq::RequiredArgument => {
                        if let Some(v) = attached {
                            self.optarg = Some(v);
                        } else if self.pos + 1 < self.argv.len() {
                            self.pos += 1;
                            self.optarg = Some(self.argv[self.pos].clone());
                        } else {
                            self.err_req_arg_long(name);
                            return Some(b'?' as i32);
                        }
                    }
                    ArgReq::OptionalArgument => {
                        self.optarg = attached;
                    }
                }
                self.pos += 1;
                return Some(lo.val);
            }
            // Short option cluster. argv[pos] holds the remaining
            // cluster as "-XYZ" (mutated as chars are consumed,
            // emulating glibc's nextchar pointer).
            if arg.len() > 1 && arg[0] == b'-' {
                let body = &arg[1..];
                let c = body[0];
                let req = match self.opt_req(c) {
                    Some(r) => r,
                    None => {
                        self.err_invalid_short(c);
                        // Consume the bad char; continue cluster if nonempty.
                        if body.len() > 1 {
                            let mut rest = vec![b'-'];
                            rest.extend_from_slice(&body[1..]);
                            self.argv[self.pos] = rest;
                        } else {
                            self.pos += 1;
                        }
                        return Some(b'?' as i32);
                    }
                };
                self.optarg = None;
                match req {
                    ArgReq::NoArgument => {
                        if body.len() > 1 {
                            let mut rest = vec![b'-'];
                            rest.extend_from_slice(&body[1..]);
                            self.argv[self.pos] = rest;
                        } else {
                            self.pos += 1;
                        }
                    }
                    ArgReq::RequiredArgument => {
                        if body.len() > 1 {
                            self.optarg = Some(body[1..].to_vec());
                            self.pos += 1;
                        } else {
                            self.pos += 1;
                            if self.pos < self.argv.len() {
                                self.optarg = Some(self.argv[self.pos].clone());
                                self.pos += 1;
                            } else {
                                self.err_req_arg_short(c);
                                return Some(b'?' as i32);
                            }
                        }
                    }
                    ArgReq::OptionalArgument => {
                        // glibc: optional short args are attached-only;
                        // the next argv element is never consumed.
                        if body.len() > 1 {
                            self.optarg = Some(body[1..].to_vec());
                        }
                        self.pos += 1;
                    }
                }
                return Some(c as i32);
            }
            // Non-option.
            match self.ordering {
                Ordering::RequireOrder => {
                    // Everything from here on is an operand.
                    self.done_opts = true;
                    self.operands.push(arg);
                    self.pos += 1;
                    continue;
                }
                Ordering::ReturnInOrder => {
                    self.operands.push(arg);
                    self.pos += 1;
                    self.returned_nonoption = true;
                    return Some(1);
                }
                Ordering::Permute => {
                    self.operands.push(arg);
                    self.pos += 1;
                    continue;
                }
            }
        }
    }
}

// ------------------------------------------------------------------
// usage() — cp.c, with the Ubuntu 9.7-3ubuntu2.1 oracle text verbatim
// ------------------------------------------------------------------

pub fn usage(status: i32) -> ! {
    if status != 0 {
        util::try_help();
        std::process::exit(status);
    }
    let p = program_invocation_name();
    let help = HELP_TEXT.replace("@PROG@", &String::from_utf8_lossy(p));
    print!("{}", help);
    use std::io::Write;
    let _ = std::io::stdout().flush();
    std::process::exit(0);
}

const HELP_TEXT: &str = r#"Usage: @PROG@ [OPTION]... [-T] SOURCE DEST
  or:  @PROG@ [OPTION]... SOURCE... DIRECTORY
  or:  @PROG@ [OPTION]... -t DIRECTORY SOURCE...
Copy SOURCE to DEST, or multiple SOURCE(s) to DIRECTORY.

Mandatory arguments to long options are mandatory for short options too.
  -a, --archive                same as -dR --preserve=all
      --attributes-only        don't copy the file data, just the attributes
      --backup[=CONTROL]       make a backup of each existing destination file
  -b                           like --backup but does not accept an argument
      --copy-contents          copy contents of special files when recursive
  -d                           same as --no-dereference --preserve=links
      --debug                  explain how a file is copied.  Implies -v
  -f, --force                  if an existing destination file cannot be
                                 opened, remove it and try again (this option
                                 is ignored when the -n option is also used)
  -i, --interactive            prompt before overwrite (overrides a previous -n
                                  option)
  -H                           follow command-line symbolic links in SOURCE
  -l, --link                   hard link files instead of copying
  -L, --dereference            always follow symbolic links in SOURCE
  -n, --no-clobber             (deprecated) do not overwrite an existing file
                                 and do not fail
 (overrides a -u or 
                                 previous -i option). See also --update; 
                                 equivalent to --update=none.
  -P, --no-dereference         never follow symbolic links in SOURCE
  -p                           same as --preserve=mode,ownership,timestamps
      --preserve[=ATTR_LIST]   preserve the specified attributes
      --no-preserve=ATTR_LIST  don't preserve the specified attributes
      --parents                use full source file name under DIRECTORY
  -R, -r, --recursive          copy directories recursively
      --reflink[=WHEN]         control clone/CoW copies. See below
      --remove-destination     remove each existing destination file before
                                 attempting to open it (contrast with --force)
      --sparse=WHEN            control creation of sparse files. See below
      --strip-trailing-slashes  remove any trailing slashes from each SOURCE
                                 argument
  -s, --symbolic-link          make symbolic links instead of copying
  -S, --suffix=SUFFIX          override the usual backup suffix
  -t, --target-directory=DIRECTORY  copy all SOURCE arguments into DIRECTORY
  -T, --no-target-directory    treat DEST as a normal file
      --update[=UPDATE]        control which existing files are updated;
                                 UPDATE={all,none,none-fail,older(default)}
  -u                           equivalent to --update[=older].  See below
  -v, --verbose                explain what is being done
      --keep-directory-symlink  follow existing symlinks to directories
  -x, --one-file-system        stay on this file system
  -Z                           set SELinux security context of destination
                                 file to default type
      --context[=CTX]          like -Z, or if CTX is specified then set the
                                 SELinux or SMACK security context to CTX
      --help        display this help and exit
      --version     output version information and exit

ATTR_LIST is a comma-separated list of attributes. Attributes are 'mode' for
permissions (including any ACL and xattr permissions), 'ownership' for user
and group, 'timestamps' for file timestamps, 'links' for hard links, 'context'
for security context, 'xattr' for extended attributes, and 'all' for all
attributes.

By default, sparse SOURCE files are detected by a crude heuristic and the
corresponding DEST file is made sparse as well.  That is the behavior
selected by --sparse=auto.  Specify --sparse=always to create a sparse DEST
file whenever the SOURCE file contains a long enough sequence of zero bytes.
Use --sparse=never to inhibit creation of sparse files.

UPDATE controls which existing files in the destination are replaced.
'all' is the default operation when an --update option is not specified,
and results in all existing files in the destination being replaced.
'none' is like the --no-clobber option, in that no files in the
destination are replaced, and skipped files do not induce a failure.
'none-fail' also ensures no files are replaced in the destination,
but any skipped files are diagnosed and induce a failure.
'older' is the default operation when --update is specified, and results
in files being replaced if they're older than the corresponding source file.

When --reflink[=always] is specified, perform a lightweight copy, where the
data blocks are copied only when modified.  If this is not possible the copy
fails, or if --reflink=auto is specified, fall back to a standard copy.
Use --reflink=never to ensure a standard copy is performed.

The backup suffix is '~', unless set with --suffix or SIMPLE_BACKUP_SUFFIX.
The version control method may be selected via the --backup option or through
the VERSION_CONTROL environment variable.  Here are the values:

  none, off       never make backups (even if --backup is given)
  numbered, t     make numbered backups
  existing, nil   numbered if numbered backups exist, simple otherwise
  simple, never   always make simple backups

As a special case, cp makes a backup of SOURCE when the force and backup
options are given and SOURCE and DEST are the same name for an existing,
regular file.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/cp>
or available locally via: info '(coreutils) cp invocation'
"#;

const VERSION_TEXT: &str = "\
cp (GNU coreutils) 9.7
Packaged by Ubuntu (9.7-3ubuntu2.1)
Copyright (C) 2025 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Torbjörn Granlund, David MacKenzie, and Jim Meyering.
";

// ------------------------------------------------------------------
// targetdir.c — target_directory_operand / target_dirfd_valid
// ------------------------------------------------------------------

/// must_be_working_directory: ".", "./.", ".///./", etc.
fn must_be_working_directory(f: &[u8]) -> bool {
    let mut i = 0;
    while i < f.len() && f[i] == b'.' {
        i += 1;
        if i >= f.len() || f[i] != b'/' {
            return i >= f.len();
        }
        while i < f.len() && f[i] == b'/' {
            i += 1;
        }
        if i >= f.len() {
            return true;
        }
    }
    false
}

/// target_directory_operand(file, &mut st) -> Result<fd, errno>.
/// On Linux O_PATHSEARCH == O_PATH; O_DIRECTORY always defined.
pub fn target_directory_operand(
    file: &[u8],
    _st: &mut libc::stat,
) -> Result<std::os::fd::RawFd, i32> {
    if must_be_working_directory(file) {
        return Ok(util::AT_FDCWD);
    }
    // O_PATH | O_DIRECTORY (targetdir.c: O_PATHSEARCH = O_PATH on Linux)
    // O_PATHSEARCH == O_SEARCH is false on Linux (O_PATH exists),
    // so no EACCES→stat adjustment.
    util::openat(util::AT_FDCWD, file, libc::O_PATH | libc::O_DIRECTORY, 0)
}

pub fn target_dirfd_valid(fd: std::os::fd::RawFd) -> bool {
    fd >= 0
}

/// target_directory_operand without the stat out-param; on Linux the
/// stat buffer is unused, so callers that only need the fd can use this.
pub fn target_directory_operand_simple(file: &[u8]) -> Result<std::os::fd::RawFd, i32> {
    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
    target_directory_operand(file, &mut st)
}

// ------------------------------------------------------------------
// cp.c do_copy support — dir_attr, re_protect, make_dir_parents_private
// ------------------------------------------------------------------

/// quoteaf(name) prefixed by a literal — the common diagnostic shape.
fn qmsg(pre: &[u8], name: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(pre.len() + name.len() + 8);
    m.extend_from_slice(pre);
    m.extend_from_slice(&quotearg::quoteaf(name));
    m
}

struct DirAttr {
    st: libc::stat,
    restore_mode: bool,
    slash_offset: usize,
    next: Option<Box<DirAttr>>,
}

#[allow(clippy::too_many_arguments)]
fn re_protect(
    const_dst_name: &[u8],
    dst_src_name_off: usize,
    dst_dirfd: std::os::fd::RawFd,
    dst_relname_off: usize,
    attr_list: &mut Option<Box<DirAttr>>,
    x: &CpOptions,
) -> bool {
    let mut dst_name = const_dst_name.to_vec();
    while let Some(mut p) = attr_list.take() {
        dst_name[p.slash_offset] = 0;
        let src_name = &dst_name[dst_src_name_off..];
        let relname = &dst_name[dst_relname_off..];
        let truncated = &dst_name[..p.slash_offset];
        let mut ok = true;

        if x.preserve_timestamps {
            let timespec = util::stat_times(&p.st);
            if util::utimensat_times(dst_dirfd, relname, &timespec, 0).is_err() {
                let e = util::errno();
                util::error(0, e, &qmsg(b"failed to preserve times for ", truncated));
                ok = false;
            }
        }
        if ok
            && x.preserve_ownership
            && util::lchownat(dst_dirfd, relname, p.st.st_uid, p.st.st_gid).is_err()
        {
            if !engine::chown_failure_ok(x) {
                let e = util::errno();
                util::error(0, e, &qmsg(b"failed to preserve ownership for ", truncated));
                ok = false;
            } else {
                let _ = util::lchownat(dst_dirfd, relname, u32::MAX, p.st.st_gid);
            }
        }
        if ok {
            if x.preserve_mode {
                if acl::xcopy_acl(src_name, -1, truncated, -1, p.st.st_mode) != 0 {
                    ok = false;
                }
            } else if p.restore_mode && util::lchmodat(dst_dirfd, relname, p.st.st_mode).is_err() {
                let e = util::errno();
                util::error(
                    0,
                    e,
                    &qmsg(b"failed to preserve permissions for ", truncated),
                );
                ok = false;
            }
        }

        dst_name[p.slash_offset] = b'/';
        *attr_list = p.next.take();
        if !ok {
            return false;
        }
    }
    true
}

/// make_dir_parents_private — creates leading dirs for --parents and
/// records DirAttr entries for re_protect.
#[allow(clippy::too_many_arguments)]
fn make_dir_parents_private(
    const_dir: &[u8],
    src_offset: usize,
    dst_dirfd: std::os::fd::RawFd,
    verbose: bool,
    attr_list: &mut Option<Box<DirAttr>>,
    new_dst: &mut bool,
    x: &CpOptions,
) -> bool {
    let dirlen = util::dir_len(const_dir);
    *attr_list = None;
    if dirlen <= src_offset {
        return true;
    }
    // dir: mutable copy of const_dir (components get NUL-truncated).
    let dir = const_dir.to_vec();
    // dst_dir = dir[..dirlen] used for the "exists but not a dir" error.
    let dst_dir = &dir[..dirlen];

    // dst_reldir/src are fixed offsets into `dir`; the C truncates `dir`
    // at each '/' so the rel paths grow cumulatively ("src", "src/sub").
    let mut rel_start = src_offset;
    while rel_start < dir.len() && dir[rel_start] == b'/' {
        rel_start += 1;
    }

    // Initial check: does the whole relative dest path exist?
    let initial_rel: Vec<u8> = dir[rel_start.min(dirlen)..dirlen].to_vec();
    match util::stat_at(dst_dirfd, &initial_rel, true) {
        Err(_) => {
            // Missing: walk each '/'-separated leading component.
            // cursor = C's `slash` (search position); rel_start fixed.
            let mut cursor = rel_start;
            loop {
                // strchr(cursor, '/') — first '/' at index >= cursor.
                let mut s = cursor;
                while s < dir.len() && dir[s] != b'/' {
                    s += 1;
                }
                if s >= dir.len() {
                    break;
                }
                // dir[..s] is the truncated name; dst_rel = dir[rel_start..s],
                // src_comp = dir[src_offset..s].
                let dst_rel: Vec<u8> = dir[rel_start..s].to_vec();
                let src_comp: Vec<u8> = dir[src_offset..s].to_vec();
                let dir_trunc: Vec<u8> = dir[..s].to_vec();
                let dst_st = util::stat_at(dst_dirfd, &dst_rel, true);
                let missing_dir = dst_st.is_err();

                if missing_dir || x.preserve_ownership || x.preserve_mode || x.preserve_timestamps {
                    let src_st = match util::stat(&src_comp) {
                        Ok(st) => {
                            if st.st_mode & util::S_IFMT != util::S_IFDIR {
                                util::error(
                                    0,
                                    libc::ENOTDIR,
                                    &qmsg(b"failed to get attributes of ", &src_comp),
                                );
                                return false;
                            }
                            st
                        }
                        Err(e) => {
                            util::error(0, e, &qmsg(b"failed to get attributes of ", &src_comp));
                            return false;
                        }
                    };
                    let new = DirAttr {
                        st: src_st,
                        restore_mode: false,
                        slash_offset: s,
                        next: attr_list.take(),
                    };
                    *attr_list = Some(Box::new(new));
                }

                // set_process_security_ctx — no-op without SELinux.
                if missing_dir {
                    let p = attr_list.as_ref().unwrap();
                    let src_mode = p.st.st_mode;
                    *new_dst = true;
                    let omitted_permissions = src_mode
                        & if x.preserve_ownership {
                            util::S_IRWXG | util::S_IRWXO
                        } else if x.preserve_mode {
                            util::S_IWGRP | util::S_IWOTH
                        } else {
                            0
                        };
                    let mkdir_mode = (if x.explicit_no_preserve_mode {
                        util::S_IRWXUGO
                    } else {
                        src_mode
                    }) & util::CHMOD_MODE_BITS
                        & !omitted_permissions;
                    if util::mkdirat(dst_dirfd, &dst_rel, mkdir_mode).is_err() {
                        let e = util::errno();
                        util::error(0, e, &qmsg(b"cannot make directory ", &dir_trunc));
                        return false;
                    } else if verbose {
                        // printf("%s -> %s\n", src, dir)
                        let mut m = Vec::new();
                        m.extend_from_slice(&src_comp);
                        m.extend_from_slice(b" -> ");
                        m.extend_from_slice(&dir_trunc);
                        m.push(b'\n');
                        use std::io::Write as _;
                        let _ = std::io::stdout().write_all(&m);
                    }
                    // fstatat NOFOLLOW for the new dir's real mode.
                    let st2 = match util::stat_at(dst_dirfd, &dst_rel, false) {
                        Ok(s) => s,
                        Err(e) => {
                            util::error(0, e, &qmsg(b"failed to get attributes of ", &dir_trunc));
                            return false;
                        }
                    };
                    let mut omitted = omitted_permissions;
                    if !x.preserve_mode {
                        if omitted & !st2.st_mode != 0 {
                            omitted &= !util::cached_umask();
                        }
                        if (omitted & !st2.st_mode != 0)
                            || (st2.st_mode & util::S_IRWXU) != util::S_IRWXU
                        {
                            let p = attr_list.as_mut().unwrap();
                            p.st.st_mode = st2.st_mode | omitted;
                            p.restore_mode = true;
                        }
                    }
                    let accessible = st2.st_mode | util::S_IRWXU;
                    if st2.st_mode != accessible
                        && util::lchmodat(dst_dirfd, &dst_rel, accessible).is_err()
                    {
                        let e = util::errno();
                        util::error(0, e, &qmsg(b"setting permissions for ", &dir_trunc));
                        return false;
                    }
                } else {
                    // exists: must be a directory (stats already fetched).
                    match dst_st {
                        Ok(st) if st.st_mode & util::S_IFMT == util::S_IFDIR => {
                            *new_dst = false;
                        }
                        _ => {
                            util::error(
                                0,
                                0,
                                &qmsg(b"", &dir_trunc)
                                    .into_iter()
                                    .chain(b" exists but is not a directory".iter().cloned())
                                    .collect::<Vec<u8>>(),
                            );
                            return false;
                        }
                    }
                }
                // (set_file_security_ctx for existing dirs — SELinux no-op.)
                // *slash++ = '/'; then skip redundant '/'s; strchr resumes.
                cursor = s + 1;
                while cursor < dir.len() && dir[cursor] == b'/' {
                    cursor += 1;
                }
            }
        }
        Ok(st) => {
            if st.st_mode & util::S_IFMT != util::S_IFDIR {
                util::error(
                    0,
                    0,
                    &qmsg(b"", dst_dir)
                        .into_iter()
                        .chain(b" exists but is not a directory".iter().cloned())
                        .collect::<Vec<u8>>(),
                );
                return false;
            }
            *new_dst = false;
        }
    }
    true
}

// ------------------------------------------------------------------
// do_copy — cp.c do_copy()
// ------------------------------------------------------------------

fn do_copy(
    files: &[Vec<u8>],
    target_directory: Option<&[u8]>,
    no_target_directory: bool,
    x: &mut CpOptions,
) -> bool {
    let n_files = files.len();
    let mut sb: libc::stat = unsafe { std::mem::zeroed() };
    let mut new_dst = false;
    let mut ok = true;
    let mut target_dirfd: std::os::fd::RawFd = util::AT_FDCWD;
    let mut td: Option<Vec<u8>> = target_directory.map(|t| t.to_vec());

    if n_files <= (!td.is_some()) as usize {
        if n_files == 0 {
            util::error(0, 0, b"missing file operand");
        } else {
            util::error(
                0,
                0,
                &qmsg(b"missing destination file operand after ", &files[0]),
            );
        }
        usage(1);
    }

    if no_target_directory {
        if td.is_some() {
            util::error(
                1,
                0,
                b"cannot combine --target-directory (-t) and --no-target-directory (-T)",
            );
        }
        if n_files > 2 {
            util::error(0, 0, &qmsg(b"extra operand ", &files[2]));
            usage(1);
        }
    } else if let Some(ref t) = td {
        match target_directory_operand(t, &mut sb) {
            Ok(fd) => {
                if !target_dirfd_valid(fd) {
                    let e = util::errno();
                    util::error(1, e, &qmsg(b"target directory ", t));
                }
                target_dirfd = fd;
            }
            Err(e) => {
                util::error(1, e, &qmsg(b"target directory ", t));
            }
        }
    } else {
        let lastfile = &files[n_files - 1];
        match target_directory_operand(lastfile, &mut sb) {
            Ok(fd) if target_dirfd_valid(fd) => {
                target_dirfd = fd;
                td = Some(lastfile.clone());
            }
            _ => {
                let err = util::errno();
                if err == libc::ENOENT {
                    new_dst = true;
                }
                // O_PATHSEARCH == O_SEARCH is false on Linux.
                if n_files > 2
                    || (err == libc::EACCES
                        && (sb.st_mode != 0 || util::stat(lastfile).is_ok())
                        && {
                            let st = if sb.st_mode != 0 {
                                Some(sb)
                            } else {
                                util::stat(lastfile).ok()
                            };
                            st.map(|s| s.st_mode & util::S_IFMT == util::S_IFDIR)
                                .unwrap_or(false)
                        })
                {
                    util::error(1, err, &qmsg(b"target ", lastfile));
                }
            }
        }
    }

    if let Some(ref target) = td {
        // cp file1...filen edir — dest_info/src_info only when >= 2
        // sources.
        let src_count = if target_directory.is_some() {
            files.len()
        } else {
            files.len() - 1
        };
        if src_count >= 2 {
            x.dest_info = Some(sets::dest_info_init());
            x.src_info = Some(sets::src_info_init());
        }

        let srcs: &[Vec<u8>] = if target_directory.is_some() {
            files
        } else {
            &files[..files.len() - 1]
        };
        for arg0 in srcs {
            let mut arg = arg0.clone();
            if remove_trailing_slashes_flag() {
                util::strip_trailing_slashes(&mut arg);
            }
            let mut attr_list: Option<Box<DirAttr>> = None;
            let mut parent_exists = true;
            let (dst_name, arg_in_concat) = if parents_option() {
                let mut arg_nots = arg.clone();
                util::strip_trailing_slashes(&mut arg_nots);
                let (dn, off) = util::file_name_concat_off(target, &arg_nots);
                parent_exists = make_dir_parents_private(
                    &dn,
                    off,
                    target_dirfd,
                    x.verbose,
                    &mut attr_list,
                    &mut new_dst,
                    x,
                );
                (dn, off)
            } else {
                let lc = util::last_component(&arg);
                let mut arg_base = lc.to_vec();
                util::strip_trailing_slashes(&mut arg_base);
                if arg_base == b".." {
                    // arg_base += 1 (skip the STREQ-true pointer bump —
                    // C does `arg_base += STREQ(arg_base,"..")` which is
                    // a no-op offset of 1 byte into ".."+NUL = "."? No:
                    // STREQ is 1 → arg_base+1 points at second '.',
                    // i.e. base becomes "." — verified gnulib idiom.)
                    arg_base = arg_base[1..].to_vec();
                }
                util::file_name_concat_off(target, &arg_base)
            };

            if !parent_exists {
                ok = false;
            } else {
                let mut dst_relname = &dst_name[arg_in_concat..];
                while dst_relname.first() == Some(&b'/') {
                    dst_relname = &dst_relname[1..];
                }
                let rel_off = dst_name.len() - dst_relname.len();
                let mut copy_into_self = false;
                let mut rename_succeeded = false;
                ok &= engine::copy(
                    &arg,
                    &dst_name,
                    target_dirfd,
                    dst_relname,
                    if new_dst { 1 } else { 0 },
                    x,
                    &mut copy_into_self,
                    &mut rename_succeeded,
                );
                if parents_option() {
                    ok &= re_protect(
                        &dst_name,
                        arg_in_concat,
                        target_dirfd,
                        rel_off,
                        &mut attr_list,
                        x,
                    );
                }
            }
            // attr_list freed with the Box chain.
        }
    } else {
        // !target_directory: SOURCE DEST
        let source = &files[0];
        let dest = &files[1];
        if parents_option() {
            util::error(0, 0, b"with --parents, the destination must be a directory");
            usage(1);
        }

        let mut dest_v = dest.clone();
        let mut x_eff: &CpOptions = x;
        let x_tmp: Option<CpOptions>;
        if x.unlink_dest_after_failed_open
            && x.backup_type != BackupType::NoBackups
            && source == dest
            && !new_dst
            && {
                let st = if sb.st_mode != 0 {
                    Some(sb)
                } else {
                    util::stat(dest).ok()
                };
                st.map(|s| s.st_mode & util::S_IFMT == util::S_IFREG)
                    .unwrap_or(false)
            }
        {
            if let Ok(bn) = backup::find_backup_file_name(util::AT_FDCWD, dest, x.backup_type) {
                dest_v = bn;
                let mut t = x.clone();
                t.backup_type = BackupType::NoBackups;
                x_tmp = Some(t);
                x_eff = x_tmp.as_ref().unwrap();
            }
        }
        let mut unused = false;
        let mut rs = false;
        ok = engine::copy(
            source,
            &dest_v,
            util::AT_FDCWD,
            &dest_v,
            -i32::from(new_dst),
            x_eff,
            &mut unused,
            &mut rs,
        );
    }
    ok
}

// ------------------------------------------------------------------
// main — cp.c main()
// ------------------------------------------------------------------

// Pseudo-option values: CHAR_MAX + 1 .. CHAR_MAX + 11 (= 128..138 on
// Linux where char is signed).

const LONG_OPTS: &[LongOpt] = &[
    LongOpt {
        name: b"archive",
        has_arg: ArgReq::NoArgument,
        val: b'a' as i32,
    },
    LongOpt {
        name: b"attributes-only",
        has_arg: ArgReq::NoArgument,
        val: 128,
    },
    LongOpt {
        name: b"backup",
        has_arg: ArgReq::OptionalArgument,
        val: b'b' as i32,
    },
    LongOpt {
        name: b"copy-contents",
        has_arg: ArgReq::NoArgument,
        val: 129,
    },
    LongOpt {
        name: b"debug",
        has_arg: ArgReq::NoArgument,
        val: 130,
    },
    LongOpt {
        name: b"dereference",
        has_arg: ArgReq::NoArgument,
        val: b'L' as i32,
    },
    LongOpt {
        name: b"force",
        has_arg: ArgReq::NoArgument,
        val: b'f' as i32,
    },
    LongOpt {
        name: b"interactive",
        has_arg: ArgReq::NoArgument,
        val: b'i' as i32,
    },
    LongOpt {
        name: b"link",
        has_arg: ArgReq::NoArgument,
        val: b'l' as i32,
    },
    LongOpt {
        name: b"no-clobber",
        has_arg: ArgReq::NoArgument,
        val: b'n' as i32,
    },
    LongOpt {
        name: b"no-dereference",
        has_arg: ArgReq::NoArgument,
        val: b'P' as i32,
    },
    LongOpt {
        name: b"no-preserve",
        has_arg: ArgReq::RequiredArgument,
        val: 131,
    },
    LongOpt {
        name: b"no-target-directory",
        has_arg: ArgReq::NoArgument,
        val: b'T' as i32,
    },
    LongOpt {
        name: b"one-file-system",
        has_arg: ArgReq::NoArgument,
        val: b'x' as i32,
    },
    LongOpt {
        name: b"parents",
        has_arg: ArgReq::NoArgument,
        val: 132,
    },
    LongOpt {
        name: b"path",
        has_arg: ArgReq::NoArgument,
        val: 132,
    },
    LongOpt {
        name: b"preserve",
        has_arg: ArgReq::OptionalArgument,
        val: 133,
    },
    LongOpt {
        name: b"recursive",
        has_arg: ArgReq::NoArgument,
        val: b'R' as i32,
    },
    LongOpt {
        name: b"remove-destination",
        has_arg: ArgReq::NoArgument,
        val: 134,
    },
    LongOpt {
        name: b"sparse",
        has_arg: ArgReq::RequiredArgument,
        val: 135,
    },
    LongOpt {
        name: b"reflink",
        has_arg: ArgReq::OptionalArgument,
        val: 136,
    },
    LongOpt {
        name: b"strip-trailing-slashes",
        has_arg: ArgReq::NoArgument,
        val: 137,
    },
    LongOpt {
        name: b"suffix",
        has_arg: ArgReq::RequiredArgument,
        val: b'S' as i32,
    },
    LongOpt {
        name: b"symbolic-link",
        has_arg: ArgReq::NoArgument,
        val: b's' as i32,
    },
    LongOpt {
        name: b"target-directory",
        has_arg: ArgReq::RequiredArgument,
        val: b't' as i32,
    },
    LongOpt {
        name: b"update",
        has_arg: ArgReq::OptionalArgument,
        val: b'u' as i32,
    },
    LongOpt {
        name: b"verbose",
        has_arg: ArgReq::NoArgument,
        val: b'v' as i32,
    },
    LongOpt {
        name: b"keep-directory-symlink",
        has_arg: ArgReq::NoArgument,
        val: 138,
    },
    LongOpt {
        name: b"context",
        has_arg: ArgReq::OptionalArgument,
        val: b'Z' as i32,
    },
    LongOpt {
        name: b"help",
        has_arg: ArgReq::NoArgument,
        val: -129,
    },
    LongOpt {
        name: b"version",
        has_arg: ArgReq::NoArgument,
        val: -130,
    },
];

// Sparse/reflink/update argmatch tables.
const SPARSE_ROWS: &[options::ArgMatch<'static, SparseType>] = &[
    options::ArgMatch {
        name: b"never",
        value: SparseType::Never,
    },
    options::ArgMatch {
        name: b"auto",
        value: SparseType::Auto,
    },
    options::ArgMatch {
        name: b"always",
        value: SparseType::Always,
    },
];
const SPARSE_GROUPS: &[&[&[u8]]] = &[&[b"never"], &[b"auto"], &[b"always"]];

const REFLINK_ROWS: &[options::ArgMatch<'static, ReflinkType>] = &[
    options::ArgMatch {
        name: b"auto",
        value: ReflinkType::Auto,
    },
    options::ArgMatch {
        name: b"always",
        value: ReflinkType::Always,
    },
    options::ArgMatch {
        name: b"never",
        value: ReflinkType::Never,
    },
];
const REFLINK_GROUPS: &[&[&[u8]]] = &[&[b"auto"], &[b"always"], &[b"never"]];

const UPDATE_ROWS: &[options::ArgMatch<'static, UpdateType>] = &[
    options::ArgMatch {
        name: b"all",
        value: UpdateType::All,
    },
    options::ArgMatch {
        name: b"none",
        value: UpdateType::None,
    },
    options::ArgMatch {
        name: b"none-fail",
        value: UpdateType::NoneFail,
    },
    options::ArgMatch {
        name: b"older",
        value: UpdateType::Older,
    },
];
const UPDATE_GROUPS: &[&[&[u8]]] = &[&[b"all"], &[b"none"], &[b"none-fail"], &[b"older"]];

/// cp_main(argc_argv): full cp.c main(). Returns exit status.
pub fn cp_main(args: &[Vec<u8>]) -> i32 {
    // initialize_main + setlocale + set_program_name.
    if let Some(a0) = args.first() {
        set_program_name(a0);
    }
    // setlocale(LC_ALL, "") — for quotearg locale decisions.
    let _ = quotearg::lc_messages_is_en();

    let mut x = CpOptions::new();
    let mut make_backups = false;
    let mut backup_suffix: Option<Vec<u8>> = None;
    let mut version_control_string: Option<Vec<u8>> = None;
    let mut copy_contents = false;
    let mut target_directory: Option<Vec<u8>> = None;
    let mut no_target_directory = false;
    let mut scontext: Option<Vec<u8>> = None;
    // selinux_enabled = false (no SELinux on SigmaOS).
    let selinux_enabled = false;

    let mut g = Getopt::new(args);
    while let Some(c) = g.getopt_long(LONG_OPTS) {
        let optarg = g.optarg.take();
        if c == -129 {
            usage(0);
        }
        if c == -130 {
            print!("{}", VERSION_TEXT);
            use std::io::Write as _;
            let _ = std::io::stdout().flush();
            return 0;
        }
        match c as u8 {
            128 => x.data_copy_required = false, // ATTRIBUTES_ONLY
            129 => copy_contents = true,         // COPY_CONTENTS
            130 => {
                // DEBUG
                x.debug = true;
                x.verbose = true;
            }
            131 => options::decode_preserve_arg(optarg.as_deref().unwrap_or(b""), &mut x, false),
            132 => set_parents_option(true), // PARENTS / --path
            133 => {
                // PRESERVE_ATTRIBUTES
                match optarg {
                    None => {
                        x.preserve_ownership = true;
                        x.preserve_mode = true;
                        x.preserve_timestamps = true;
                        x.require_preserve = true;
                    }
                    Some(v) => {
                        options::decode_preserve_arg(&v, &mut x, true);
                        x.require_preserve = true;
                    }
                }
            }
            134 => x.unlink_dest_before_opening = true, // UNLINK_DEST_BEFORE_OPENING
            135 => {
                // SPARSE
                let v = optarg.expect("--sparse requires an argument");
                x.sparse_mode = options::argmatch(b"--sparse", &v, SPARSE_ROWS, SPARSE_GROUPS);
            }
            136 => {
                // REFLINK
                x.reflink_mode = match optarg {
                    None => ReflinkType::Always,
                    Some(v) => options::argmatch(b"--reflink", &v, REFLINK_ROWS, REFLINK_GROUPS),
                };
            }
            137 => set_remove_trailing_slashes(true),
            138 => x.keep_directory_symlink = true,
            b'a' => {
                x.dereference = Deref::Never;
                x.preserve_links = true;
                x.preserve_ownership = true;
                x.preserve_mode = true;
                x.preserve_timestamps = true;
                x.require_preserve = true;
                if selinux_enabled {
                    x.preserve_security_context = true;
                }
                x.preserve_xattr = true;
                x.reduce_diagnostics = true;
                x.recursive = true;
            }
            b'b' => {
                make_backups = true;
                if let Some(v) = optarg {
                    version_control_string = Some(v);
                }
            }
            b'd' => {
                x.preserve_links = true;
                x.dereference = Deref::Never;
            }
            b'f' => x.unlink_dest_after_failed_open = true,
            b'H' => x.dereference = Deref::CommandLineArguments,
            b'i' => x.interactive = Interactive::AskUser,
            b'l' => x.hard_link = true,
            b'L' => x.dereference = Deref::Always,
            b'n' => {
                x.interactive = Interactive::AlwaysSkip;
                // Ubuntu 9.7-3ubuntu2.1 patch: per-occurrence warning.
                util::error(
                    0,
                    0,
                    b"warning: behavior of -n is non-portable and may change in future; use --update=none instead",
                );
            }
            b'P' => x.dereference = Deref::Never,
            b'p' => {
                x.preserve_ownership = true;
                x.preserve_mode = true;
                x.preserve_timestamps = true;
                x.require_preserve = true;
            }
            b'r' | b'R' => x.recursive = true,
            b's' => x.symbolic_link = true,
            b'S' => {
                make_backups = true;
                backup_suffix = optarg;
            }
            b't' => {
                if target_directory.is_some() {
                    util::error(1, 0, b"multiple target directories specified");
                }
                target_directory = optarg;
            }
            b'T' => no_target_directory = true,
            b'u' => {
                x.update = UpdateType::Older;
                if let Some(v) = optarg {
                    x.update = options::argmatch(b"--update", &v, UPDATE_ROWS, UPDATE_GROUPS);
                }
            }
            b'v' => x.verbose = true,
            b'x' => x.one_file_system = true,
            b'Z' => {
                if selinux_enabled {
                    if let Some(v) = optarg {
                        scontext = Some(v);
                    } else {
                        // selabel_open fails w/o SELinux → warning.
                        util::error(0, util::errno(), b"warning: ignoring --context");
                    }
                } else if optarg.is_some() {
                    util::error(
                        0,
                        0,
                        b"warning: ignoring --context; it requires an SELinux-enabled kernel",
                    );
                }
            }
            _ => usage(1),
        }
    }

    // --sparse=never disables reflink auto.
    if x.reflink_mode == ReflinkType::Auto && x.sparse_mode == SparseType::Never {
        x.reflink_mode = ReflinkType::Never;
    }
    if x.hard_link && x.symbolic_link {
        util::error(0, 0, b"cannot make both hard and symbolic links");
        usage(1);
    }
    if x.interactive == Interactive::AlwaysSkip {
        x.update = UpdateType::None;
    }
    if make_backups && (x.update == UpdateType::None || x.update == UpdateType::NoneFail) {
        util::error(
            0,
            0,
            b"--backup is mutually exclusive with -n or --update=none-fail",
        );
        usage(1);
    }
    if x.reflink_mode == ReflinkType::Always && x.sparse_mode != SparseType::Auto {
        util::error(0, 0, b"--reflink can be used only with --sparse=auto");
        usage(1);
    }

    x.backup_type = if make_backups {
        options::xget_version(b"backup type", version_control_string.as_deref())
    } else {
        BackupType::NoBackups
    };
    backup::set_simple_backup_suffix(backup_suffix.as_deref());

    if x.dereference == Deref::Undefined {
        if x.recursive && !x.hard_link {
            x.dereference = Deref::Never;
        } else {
            x.dereference = Deref::Always;
        }
    }
    if x.recursive {
        x.copy_as_regular = copy_contents;
    }
    if (x.set_security_context || scontext.is_some()) && !x.require_preserve_context {
        x.preserve_security_context = false;
    }
    if x.preserve_security_context && (x.set_security_context || scontext.is_some()) {
        util::error(1, 0, b"cannot set target context and preserve it");
    }
    if x.require_preserve_context && !selinux_enabled {
        util::error(
            1,
            0,
            b"cannot preserve security context without an SELinux-enabled kernel",
        );
    }
    if let Some(ref sc) = scontext {
        // setfscreatecon — no-op success path on non-SELinux systems is
        // unreachable here (scontext only set when selinux_enabled).
        let _ = sc;
    }

    sets::hash_init();
    let files = g.operands;
    if do_copy(
        &files,
        target_directory.as_deref(),
        no_target_directory,
        &mut x,
    ) {
        0
    } else {
        1
    }
}
