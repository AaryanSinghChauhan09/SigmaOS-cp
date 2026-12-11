#![forbid(unsafe_code)]
use sigmaos_cp::{copy, CpOpts};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "--version") {
        println!("Usage: cp [OPTION]... SOURCE DEST\n  or:  cp [OPTION]... SOURCE... DIRECTORY\n\nCopy SOURCE to DEST, or multiple SOURCE(s) to DIRECTORY.\n\n  -a, --archive         same as -dR --preserve=all\n  -d                    same as --no-dereference --preserve=links\n  -f, --force           if an existing destination file cannot be\n                        opened, remove it and try again (this option\n                        is ignored when the -n option is also used)\n  -i, --interactive     prompt before overwrite\n  -l, --link            hard link files instead of copying\n  -L, --dereference     always follow symbolic links in SOURCE\n  -n, --no-clobber      do not overwrite an existing file\n  -P, --no-dereference  never follow symbolic links in SOURCE\n  -p                    same as --preserve=mode,ownership,timestamps\n  -r, -R, --recursive   copy directories recursively\n  -s, --symbolic-link   make symbolic links instead of copying\n  -u, --update          copy only when the SOURCE file is newer\n                        than the destination file or when the\n                        destination file is missing\n  -v, --verbose         explain what is being done\n  -x, --one-file-system  stay on this file system\n      --help        display this help and exit\n      --version     output version information and exit");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        println!("cp (SigmaOS) 0.1.0");
        return ExitCode::SUCCESS;
    }
    let mut o = CpOpts::default();
    let mut files: Vec<String> = Vec::new();
    for a in &args {
        match a.as_str() {
            "-r" | "-R" | "--recursive" => o.recursive = true,
            "-a" | "--archive" => {
                o.recursive = true;
                o.preserve = true;
            }
            "-p" => o.preserve = true,
            "-f" | "--force" => o.force = true,
            "-v" | "--verbose" => o.verbose = true,
            "-d" | "-L" | "--dereference" | "-P" | "--no-dereference" | "-i" | "--interactive"
            | "-n" | "--no-clobber" | "-l" | "--link" | "-s" | "--symbolic-link" | "-u"
            | "--update" | "-x" | "--one-file-system" => {}
            s if s.starts_with('-') && s.len() > 1 => {
                let mut ok = true;
                for c in s[1..].chars() {
                    match c {
                        'r' | 'R' => o.recursive = true,
                        'a' | 'p' => {
                            o.recursive = true;
                            o.preserve = true;
                        }
                        'f' => o.force = true,
                        'v' => o.verbose = true,
                        'd' | 'L' | 'P' | 'i' | 'n' | 'l' | 's' | 'u' | 'x' => {}
                        _ => ok = false,
                    }
                }
                if !ok {
                    eprintln!("cp: invalid option -- '{}'", &s[1..2]);
                    eprintln!("Try 'cp --help' for more information.");
                    return ExitCode::from(1);
                }
            }
            _ => files.push(a.clone()),
        }
    }
    if files.len() < 2 {
        eprintln!("cp: missing destination file operand");
        eprintln!("Try 'cp --help' for more information.");
        return ExitCode::from(1);
    }
    let (sources, dest) = files.split_at(files.len() - 1);
    let dest = &dest[0];
    let mut status = ExitCode::SUCCESS;
    // multiple sources require dest to be a directory
    if sources.len() > 1 {
        if !std::path::Path::new(dest).is_dir() {
            eprintln!("cp: target '{dest}' is not a directory");
            return ExitCode::from(1);
        }
        for s in sources {
            if let Err(e) = copy(s, dest, &o) {
                eprintln!("cp: cannot copy '{s}': {e}");
                status = ExitCode::from(1);
            }
        }
    } else {
        if let Err(e) = copy(&sources[0], dest, &o) {
            eprintln!(
                "cp: cannot copy '{sources:?}' to '{dest}': {e}",
                sources = sources[0]
            );
            status = ExitCode::from(1);
        }
    }
    status
}
