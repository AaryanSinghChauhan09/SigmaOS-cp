#![forbid(unsafe_code)]
//! cp — copy files and directories (SigmaOS port of GNU coreutils cp).

use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<Vec<u8>> = std::env::args_os()
        .map(|a| a.as_os_str().as_bytes().to_vec())
        .collect();
    ExitCode::from(sigmaos_cp::cp_main(&args) as u8)
}
