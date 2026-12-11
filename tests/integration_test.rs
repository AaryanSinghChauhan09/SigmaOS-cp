use pretty_assertions::assert_eq;
use sigmaos_cp::{copy, CpOpts};
use std::fs;

#[test]
fn copies_file() {
    let dir = std::env::temp_dir().join(format!("sigcp-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::write(&src, b"data").unwrap();
    copy(
        src.to_str().unwrap(),
        dst.to_str().unwrap(),
        &CpOpts::default(),
    )
    .unwrap();
    assert_eq!(fs::read(&dst).unwrap(), b"data");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn copies_into_dir() {
    let dir = std::env::temp_dir().join(format!("sigcp2-{}", std::process::id()));
    let sub = dir.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(dir.join("f"), b"x").unwrap();
    copy(
        dir.join("f").to_str().unwrap(),
        sub.to_str().unwrap(),
        &CpOpts::default(),
    )
    .unwrap();
    assert!(sub.join("f").exists());
    let _ = fs::remove_dir_all(&dir);
}
