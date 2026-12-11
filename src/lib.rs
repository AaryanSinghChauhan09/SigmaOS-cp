//! cp — copy files and directories.
#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Copy options.
#[derive(Debug, Default, Clone)]
pub struct CpOpts {
    pub recursive: bool,
    pub force: bool,
    pub preserve: bool,
    pub verbose: bool,
}

/// Copy src to dst. If dst is an existing directory, copy into it.
pub fn copy(src: &str, dst: &str, opts: &CpOpts) -> io::Result<()> {
    let s = Path::new(src);
    let d = Path::new(dst);
    let md = fs::symlink_metadata(s)?;
    if md.is_dir() {
        if !opts.recursive {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "omitting directory",
            ));
        }
        copy_dir(s, d, opts)
    } else {
        // if dst is dir, place inside
        let target = if d.is_dir() {
            d.join(s.file_name().unwrap_or_default())
        } else {
            d.to_path_buf()
        };
        copy_file(s, &target, opts)
    }
}

fn copy_file(s: &Path, d: &Path, opts: &CpOpts) -> io::Result<()> {
    if let Some(parent) = d.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(s, d)?;
    if opts.preserve {
        let md = fs::metadata(s)?;
        let _ = fs::set_permissions(d, md.permissions());
    }
    if opts.verbose {
        eprintln!("'{}' -> '{}'", s.display(), d.display());
    }
    Ok(())
}

fn copy_dir(s: &Path, d: &Path, opts: &CpOpts) -> io::Result<()> {
    // if d exists as dir and doesn't already contain src basename? GNU cp -r src dst:
    // if dst exists -> dst/src_basename; else dst becomes the copy.
    let target = if d.exists() && d.is_dir() {
        // check if d looks like it should contain the dir (i.e., dst given as existing dir)
        // GNU: cp -r a b where b exists -> b/a
        d.join(s.file_name().unwrap_or_default())
    } else {
        d.to_path_buf()
    };
    fs::create_dir_all(&target)?;
    for entry in fs::read_dir(s)? {
        let e = entry?;
        let sp = e.path();
        let dp = target.join(e.file_name());
        let md = fs::symlink_metadata(&sp)?;
        if md.is_dir() && !md.file_type().is_symlink() {
            copy_dir(&sp, &dp, opts)?;
        } else {
            copy_file(&sp, &dp, opts)?;
        }
    }
    if opts.verbose {
        eprintln!("'{}' -> '{}'", s.display(), target.display());
    }
    Ok(())
}

/// cp -r with multiple sources into a directory target.
pub fn copy_into_dir(sources: &[String], dir: &str, opts: &CpOpts) -> io::Result<()> {
    let d = PathBuf::from(dir);
    if !d.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target directory does not exist",
        ));
    }
    for s in sources {
        copy(s, &d.to_string_lossy(), opts)?;
    }
    Ok(())
}
