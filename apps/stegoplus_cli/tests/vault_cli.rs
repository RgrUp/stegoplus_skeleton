//! Phase 3F-3: CLI vault commands, run as a real binary with synthetic
//! secrets fed through `--passphrase-stdin`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_stegoplus_cli");
const PASS: &str = "synthetic cli vault passphrase";

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "stegoplus-cli-vault-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Dir(p)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cover(dir: &Dir, side: u32) -> PathBuf {
    use image::{DynamicImage, ImageBuffer, Rgba};
    let img = ImageBuffer::from_fn(side, side, |x, y| {
        Rgba([(x % 256) as u8, (y % 256) as u8, ((x ^ y) % 256) as u8, 255])
    });
    let path = dir.path(&format!("cover{side}.png"));
    DynamicImage::ImageRgba8(img).save(&path).unwrap();
    path
}

/// Runs the CLI with `stdin` lines (secrets) and returns its output.
fn run(args: &[&str], paths: &[&Path], stdin: &[&str]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    for p in paths {
        cmd.arg(p);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        // The command may exit before reading its input (e.g. a rejected
        // picture is checked first), so a broken pipe here is expected.
        let mut input = child.stdin.take().unwrap();
        for line in stdin {
            if writeln!(input, "{line}").is_err() {
                break;
            }
        }
    }
    child.wait_with_output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn ok(o: &Output) -> &Output {
    assert!(
        o.status.success(),
        "stdout: {}\nstderr: {}",
        stdout(o),
        stderr(o)
    );
    o
}

/// The id printed by `Saved item <id>.`
fn saved_id(o: &Output) -> String {
    let out = stdout(o);
    out.trim()
        .trim_start_matches("Saved item ")
        .trim_end_matches('.')
        .to_string()
}

fn create_vault(dir: &Dir) -> PathBuf {
    let vault = dir.path("IMG_0001.png");
    let c = cover(dir, 520);
    // --cover is required.
    assert!(!run(
        &["vault", "create", "--passphrase-stdin"],
        &[&vault],
        &[PASS]
    )
    .status
    .success());
    ok(&run(
        &["vault", "create", "--passphrase-stdin", "--cover"],
        &[&c, &vault],
        &[PASS],
    ));
    vault
}

#[test]
fn generate_prints_password_and_passphrase() {
    let pw = stdout(ok(&run(&["generate", "password"], &[], &[])));
    assert_eq!(pw.trim_end().chars().count(), 28);
    let phrase = stdout(ok(&run(&["generate", "passphrase"], &[], &[])));
    assert_eq!(phrase.split_whitespace().count(), 6);
}

#[test]
fn full_workflow_never_prints_secrets_unless_asked() {
    let dir = Dir::new("workflow");
    let vault = create_vault(&dir);

    // Add with a generated password: the password is not printed.
    let added = ok(&run(
        &[
            "vault",
            "add",
            "--passphrase-stdin",
            "--service",
            "Example",
            "--username",
            "user@example.invalid",
            "--url",
            "https://example.invalid",
        ],
        &[&vault],
        &[PASS],
    ))
    .clone();
    let id = saved_id(&added);
    assert!(id.parse::<u64>().is_ok(), "id: {id}");

    // List: summaries only.
    let list = stdout(ok(&run(
        &["vault", "list", "--passphrase-stdin"],
        &[&vault],
        &[PASS],
    )));
    assert!(
        list.contains("Example") && list.contains("user@example.invalid") && list.contains(&id)
    );

    // Get: prints the password on explicit request, with a warning on stderr.
    let got = ok(&run(
        &["vault", "get", "--passphrase-stdin"],
        &[&vault, Path::new(&id)],
        &[PASS],
    ))
    .clone();
    let password = stdout(&got).trim_end().to_string();
    assert_eq!(password.chars().count(), 28);
    assert!(stderr(&got).contains("printing a secret"));
    assert!(
        !list.contains(&password)
            && !stdout(&added).contains(&password)
            && !stderr(&added).contains(&password)
    );

    // Update: user-entered password and notes from stdin; search works.
    ok(&run(
        &[
            "vault",
            "update",
            "--passphrase-stdin",
            "--password-prompt",
            "--notes-prompt",
            "--service",
            "Example Renamed",
        ],
        &[&vault, Path::new(&id)],
        &[PASS, "synthetic-new-password", "synthetic notes"],
    ));
    let got = stdout(ok(&run(
        &["vault", "get", "--passphrase-stdin"],
        &[&vault, Path::new(&id)],
        &[PASS],
    )));
    assert_eq!(got.trim_end(), "synthetic-new-password");
    let notes = stdout(ok(&run(
        &["vault", "get", "--passphrase-stdin", "--field", "notes"],
        &[&vault, Path::new(&id)],
        &[PASS],
    )));
    assert_eq!(notes.trim_end(), "synthetic notes");
    let found = stdout(ok(&run(
        &["vault", "list", "--passphrase-stdin", "--search", "renamed"],
        &[&vault],
        &[PASS],
    )));
    assert!(found.contains("Example Renamed"));
    let none = stdout(ok(&run(
        &["vault", "list", "--passphrase-stdin", "--search", "nomatch"],
        &[&vault],
        &[PASS],
    )));
    assert!(none.contains("(no items)"));

    // Delete needs --yes without a terminal.
    let refused = run(
        &["vault", "delete", "--passphrase-stdin"],
        &[&vault, Path::new(&id)],
        &[PASS],
    );
    assert!(!refused.status.success());
    ok(&run(
        &["vault", "delete", "--passphrase-stdin", "--yes"],
        &[&vault, Path::new(&id)],
        &[PASS],
    ));
    let list = stdout(ok(&run(
        &["vault", "list", "--passphrase-stdin"],
        &[&vault],
        &[PASS],
    )));
    assert!(list.contains("(no items)"));

    // Only the vault, its backup and lock file exist: no plaintext files.
    let names = dir.names();
    assert!(
        names.iter().all(|n| n == "IMG_0001.png"
            || n == "IMG_0001.png.bak"
            || n == ".IMG_0001.png.lock"
            || n.starts_with("cover")),
        "{names:?}"
    );
}

#[test]
fn export_is_byte_for_byte_and_guarded() {
    let dir = Dir::new("export");
    let vault = create_vault(&dir);
    ok(&run(
        &["vault", "add", "--passphrase-stdin", "--service", "Example"],
        &[&vault],
        &[PASS],
    ));
    let copy = dir.path("copy.png");
    ok(&run(
        &["vault", "export", "--passphrase-stdin", "--out"],
        &[&copy, &vault],
        &[PASS],
    ));
    assert_eq!(fs::read(&copy).unwrap(), fs::read(&vault).unwrap());

    // Existing destination needs --force; the vault itself is never replaced.
    let again = run(
        &["vault", "export", "--passphrase-stdin", "--out"],
        &[&copy, &vault],
        &[PASS],
    );
    assert!(!again.status.success() && stderr(&again).contains("--force"));
    ok(&run(
        &["vault", "export", "--passphrase-stdin", "--force", "--out"],
        &[&copy, &vault],
        &[PASS],
    ));
    let onto = run(
        &["vault", "export", "--passphrase-stdin", "--force", "--out"],
        &[&vault, &vault],
        &[PASS],
    );
    assert!(!onto.status.success());

    // The copy opens on its own with the same passphrase.
    let check = stdout(ok(&run(
        &["vault", "check", "--passphrase-stdin"],
        &[&copy],
        &[PASS],
    )));
    assert!(check.contains("latest version") && check.contains("1 item"));
}

#[test]
fn errors_are_clear_and_write_nothing() {
    let dir = Dir::new("errors");
    let vault = create_vault(&dir);
    let before = fs::read(&vault).unwrap();

    let wrong = run(
        &["vault", "list", "--passphrase-stdin"],
        &[&vault],
        &["wrong synthetic"],
    );
    assert!(!wrong.status.success() && stderr(&wrong).contains("could not unlock"));

    let missing = run(
        &["vault", "get", "--passphrase-stdin"],
        &[&vault, Path::new("12345")],
        &[PASS],
    );
    assert!(!missing.status.success() && stderr(&missing).contains("no item"));

    let nothing = run(
        &["vault", "update", "--passphrase-stdin"],
        &[&vault, Path::new("12345")],
        &[PASS],
    );
    assert!(!nothing.status.success());
    assert_eq!(
        fs::read(&vault).unwrap(),
        before,
        "failed commands write nothing"
    );

    // Without a terminal and without --passphrase-stdin there is nothing to prompt on.
    let no_tty = run(&["vault", "list"], &[&vault], &[]);
    assert!(!no_tty.status.success());

    // Create refuses an existing file and a too-small picture.
    let small = cover(&dir, 200);
    let exists = run(
        &["vault", "create", "--passphrase-stdin", "--cover"],
        &[&small, &vault],
        &[PASS],
    );
    assert!(!exists.status.success());
    let new = dir.path("new.png");
    let too_small = run(
        &["vault", "create", "--passphrase-stdin", "--cover"],
        &[&small, &new],
        &[PASS],
    );
    assert!(!too_small.status.success() && stderr(&too_small).contains("too small"));
    assert!(!new.exists());
}

#[test]
fn damaged_vault_opens_from_backup_read_only_and_restores() {
    let dir = Dir::new("restore");
    let vault = create_vault(&dir);
    ok(&run(
        &["vault", "add", "--passphrase-stdin", "--service", "Kept"],
        &[&vault],
        &[PASS],
    ));
    ok(&run(
        &["vault", "add", "--passphrase-stdin", "--service", "Newest"],
        &[&vault],
        &[PASS],
    ));
    fs::write(&vault, b"damaged").unwrap();

    let check = ok(&run(
        &["vault", "check", "--passphrase-stdin"],
        &[&vault],
        &[PASS],
    ))
    .clone();
    assert!(stdout(&check).contains("backup"));
    assert!(stderr(&check).contains("warning"));
    let blocked = run(
        &["vault", "add", "--passphrase-stdin", "--service", "Blocked"],
        &[&vault],
        &[PASS],
    );
    assert!(!blocked.status.success() && stderr(&blocked).contains("vault restore"));
    let blocked_export = run(
        &["vault", "export", "--passphrase-stdin", "--out"],
        &[&dir.path("x.png"), &vault],
        &[PASS],
    );
    assert!(!blocked_export.status.success());

    ok(&run(
        &["vault", "restore", "--passphrase-stdin"],
        &[&vault],
        &[PASS],
    ));
    assert!(dir.names().iter().any(|n| n.contains(".unreadable-")));
    let list = stdout(ok(&run(
        &["vault", "list", "--passphrase-stdin"],
        &[&vault],
        &[PASS],
    )));
    assert!(list.contains("Kept"));
    ok(&run(
        &["vault", "add", "--passphrase-stdin", "--service", "After"],
        &[&vault],
        &[PASS],
    ));
}

#[test]
fn generated_master_passphrase_is_shown_once_on_stderr_and_works() {
    let dir = Dir::new("genpass");
    let c = cover(&dir, 520);
    let vault = dir.path("IMG_0002.png");
    let out = Command::new(BIN)
        .args(["vault", "create", "--generate-passphrase", "--cover"])
        .arg(&c)
        .arg(&vault)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    let phrase = err.lines().nth(1).unwrap().trim().to_string();
    assert_eq!(phrase.split_whitespace().count(), 6);
    assert!(!stdout(&out).contains(&phrase), "not on stdout");
    ok(&run(
        &["vault", "check", "--passphrase-stdin"],
        &[&vault],
        &[&phrase],
    ));
}
