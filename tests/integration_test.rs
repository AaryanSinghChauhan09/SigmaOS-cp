use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sigcp-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cp(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_cp"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn copies_file_contents() {
    // Arrange
    let dir = scratch("file");
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::write(&src, b"data").unwrap();

    // Act
    let out = cp(&[src.to_str().unwrap(), dst.to_str().unwrap()]);

    // Assert
    assert!(out.status.success());
    assert_eq!(fs::read(&dst).unwrap(), b"data");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn copies_directory_recursively() {
    // Arrange
    let dir = scratch("dir");
    fs::create_dir_all(dir.join("src/sub")).unwrap();
    fs::write(dir.join("src/f"), b"x").unwrap();
    fs::write(dir.join("src/sub/g"), b"y").unwrap();

    // Act
    let out = cp(&[
        "-r",
        dir.join("src").to_str().unwrap(),
        dir.join("dst").to_str().unwrap(),
    ]);

    // Assert
    assert!(out.status.success());
    assert_eq!(fs::read(dir.join("dst/f")).unwrap(), b"x");
    assert_eq!(fs::read(dir.join("dst/sub/g")).unwrap(), b"y");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn preserves_mode_with_dash_p() {
    // Arrange
    let dir = scratch("mode");
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::write(&src, b"m").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o751)).unwrap();

    // Act
    let out = cp(&["-p", src.to_str().unwrap(), dst.to_str().unwrap()]);

    // Assert
    assert!(out.status.success());
    assert_eq!(
        fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
        0o751
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_source_fails_with_diagnostic() {
    // Arrange
    let dir = scratch("missing");
    let dst = dir.join("dst");
    fs::create_dir_all(&dst).unwrap();

    // Act
    let out = cp(&[dir.join("nope").to_str().unwrap(), dst.to_str().unwrap()]);

    // Assert
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot stat"), "stderr: {stderr}");
    assert!(stderr.contains("nope"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verbose_reports_copy() {
    // Arrange
    let dir = scratch("verbose");
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::write(&src, b"v").unwrap();

    // Act
    let out = cp(&["-v", src.to_str().unwrap(), dst.to_str().unwrap()]);

    // Assert
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("->"), "stdout: {stdout}");
    assert!(stdout.contains("dst"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn symbolic_link_flag_creates_symlink() {
    // Arrange
    let dir = scratch("symlink");
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::write(&src, b"s").unwrap();

    // Act
    let out = cp(&["-s", src.to_str().unwrap(), dst.to_str().unwrap()]);

    // Assert
    assert!(out.status.success());
    assert!(fs::symlink_metadata(&dst).unwrap().file_type().is_symlink());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn update_none_skips_existing() {
    // Arrange
    let dir = scratch("update");
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::write(&src, b"new").unwrap();
    fs::write(&dst, b"old").unwrap();

    // Act
    let out = cp(&[
        "--update=none",
        src.to_str().unwrap(),
        dst.to_str().unwrap(),
    ]);

    // Assert
    assert!(out.status.success());
    assert_eq!(fs::read(&dst).unwrap(), b"old");
    let _ = fs::remove_dir_all(&dir);
}
