use anyhow::{anyhow, bail, Context, Result};
use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use stegoplus_core::stego::CredentialVaultPayload;
use stegoplus_core::vault::{CredentialSummary, LoadSource};
use stegoplus_core::{CredentialUpdate, PersistError, SessionError, VaultSession};

#[derive(Parser)]
#[command(name = "stegoplus_cli", version, about = "StegoPlus CLI")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Analyze a cover image and report max embedding capacity
    Analyze {
        /// Path to a cover image (e.g., PNG/BMP)
        cover: PathBuf,
    },

    /// Hide a payload inside a cover image
    Hide {
        cover: PathBuf,
        /// Passphrase. Omit it to be prompted without echo (recommended:
        /// command-line arguments can be seen by other users and are kept
        /// in shell history).
        passphrase: Option<String>,
        /// Optional output file
        #[arg(long)]
        out: Option<PathBuf>,
        /// Payload file
        #[arg(long)]
        msg_file: Option<PathBuf>,
    },

    /// Reveal an embedded message from a stego image (refuses password vaults)
    Reveal {
        stego: PathBuf,
        /// Passphrase. Omit it to be prompted without echo.
        passphrase: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Generate a password or a master passphrase (printed to stdout)
    Generate {
        #[arg(value_enum)]
        kind: GenerateKind,
    },

    /// Work with a portable password vault photo (same format as the iPhone
    /// and desktop apps)
    #[command(subcommand)]
    Vault(VaultCmd),
}

#[derive(Clone, Copy, ValueEnum)]
enum GenerateKind {
    /// 28 characters: upper and lower case letters, digits, symbols
    Password,
    /// Six words from the EFF diceware list
    Passphrase,
}

#[derive(Clone, Copy, ValueEnum)]
enum SecretKind {
    Password,
    Notes,
}

/// How the master passphrase (and any other secret) is entered.
#[derive(ClapArgs)]
struct SecretInput {
    /// Read secrets from standard input, one per line, instead of prompting
    /// on the terminal: first the master passphrase, then (if the command
    /// asks for them) the new password and the notes. For scripts; avoid
    /// storing secrets in files or shell history.
    #[arg(long)]
    passphrase_stdin: bool,
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Create a new, empty vault photo from a PNG picture
    Create {
        /// Where to write the new vault photo (must not exist)
        vault: PathBuf,
        /// The PNG picture to hide the vault in (not changed)
        #[arg(long)]
        cover: PathBuf,
        /// Generate a six-word master passphrase and show it once on the
        /// terminal (stderr) instead of asking for one
        #[arg(long)]
        generate_passphrase: bool,
        #[command(flatten)]
        input: SecretInput,
    },
    /// List items (service, username, website); never shows secrets
    List {
        vault: PathBuf,
        /// Only items whose service, username or website contains this text
        #[arg(long)]
        search: Option<String>,
        #[command(flatten)]
        input: SecretInput,
    },
    /// Add an item. A new 28-character password is generated and saved
    /// unless --password-prompt is given; it is not printed.
    Add {
        vault: PathBuf,
        #[arg(long)]
        service: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long)]
        url: Option<String>,
        /// Enter the password yourself (prompted without echo)
        #[arg(long)]
        password_prompt: bool,
        /// Enter notes (prompted without echo; notes may hold secrets)
        #[arg(long)]
        notes_prompt: bool,
        #[command(flatten)]
        input: SecretInput,
    },
    /// Change an item. Only the given fields change.
    Update {
        vault: PathBuf,
        /// Item id (from `vault list`)
        id: u64,
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long, conflicts_with = "clear_url")]
        url: Option<String>,
        #[arg(long)]
        clear_url: bool,
        /// Replace the password with a newly generated one (not printed)
        #[arg(long, conflicts_with = "password_prompt")]
        generate_password: bool,
        /// Replace the password with one you enter (prompted without echo)
        #[arg(long)]
        password_prompt: bool,
        /// Replace the notes (prompted without echo)
        #[arg(long, conflicts_with = "clear_notes")]
        notes_prompt: bool,
        #[arg(long)]
        clear_notes: bool,
        #[command(flatten)]
        input: SecretInput,
    },
    /// Delete an item
    Delete {
        vault: PathBuf,
        id: u64,
        /// Do not ask for confirmation
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        input: SecretInput,
    },
    /// Print one secret (password by default) to stdout, on explicit request
    Get {
        vault: PathBuf,
        id: u64,
        #[arg(long, value_enum, default_value = "password")]
        field: SecretKind,
        #[command(flatten)]
        input: SecretInput,
    },
    /// Copy the saved encrypted vault photo, byte-for-byte, to another file
    Export {
        vault: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Replace `--out` if it exists
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        input: SecretInput,
    },
    /// Unlock and report whether the latest version or the backup opened
    Check {
        vault: PathBuf,
        #[command(flatten)]
        input: SecretInput,
    },
    /// Make the backup current again when the latest version can't be read
    /// (the unreadable file is kept as a .unreadable copy)
    Restore {
        vault: PathBuf,
        #[command(flatten)]
        input: SecretInput,
    },
}

/* ---------------- secret input ---------------- */

/// Reads secrets either from the terminal (no echo) or, with
/// `--passphrase-stdin`, one per line from stdin.
struct Secrets {
    from_stdin: bool,
}

impl Secrets {
    fn new(input: &SecretInput) -> Self {
        Secrets {
            from_stdin: input.passphrase_stdin,
        }
    }

    fn read(&self, prompt: &str) -> Result<Zeroizing<String>> {
        if self.from_stdin {
            let mut line = Zeroizing::new(String::new());
            std::io::stdin()
                .lock()
                .read_line(&mut line)
                .context("could not read standard input")?;
            let trimmed = line.trim_end_matches(['\n', '\r']).to_owned();
            return Ok(Zeroizing::new(trimmed));
        }
        if !std::io::stdin().is_terminal() && !std::io::stderr().is_terminal() {
            bail!("no terminal to prompt on; use --passphrase-stdin to read secrets from standard input");
        }
        Ok(Zeroizing::new(
            rpassword::prompt_password(prompt).context("could not read from the terminal")?,
        ))
    }

    fn master(&self) -> Result<Zeroizing<String>> {
        let p = self.read("Master passphrase: ")?;
        if p.is_empty() {
            bail!("the master passphrase must not be empty");
        }
        Ok(p)
    }

    fn new_master(&self) -> Result<Zeroizing<String>> {
        let p = self.master()?;
        if !self.from_stdin {
            let again = self.read("Confirm master passphrase: ")?;
            if *again != *p {
                bail!("the passphrases do not match");
            }
        }
        Ok(p)
    }

    fn new_password(&self) -> Result<Zeroizing<String>> {
        let p = self.read("New password: ")?;
        if p.is_empty() {
            bail!("the password must not be empty");
        }
        if !self.from_stdin {
            let again = self.read("Confirm new password: ")?;
            if *again != *p {
                bail!("the passwords do not match");
            }
        }
        Ok(p)
    }
}

/* ---------------- helpers ---------------- */

/// User-facing text for vault errors. Never contains vault content.
fn explain(e: SessionError) -> anyhow::Error {
    let text = match &e {
        SessionError::ReadOnlyBackup => {
            "the latest version of this vault could not be read; it was opened from its backup, which is read-only. \
             Run `vault restore` first"
                .to_string()
        }
        SessionError::ExportOntoVault => "the export can't replace the vault file, its backup or lock file".into(),
        SessionError::ExportExists => "the export destination exists; use --force to replace it".into(),
        SessionError::ExportIo(err) => format!("the export could not be written: {err}"),
        SessionError::Persist(p) => return explain_persist(p),
    };
    anyhow!(text)
}

fn explain_persist(e: &PersistError) -> anyhow::Error {
    match e {
        PersistError::Conflict => anyhow!(
            "the vault file was changed by another program or device while this command ran; nothing was written. \
             Run the command again"
        ),
        PersistError::Locked => anyhow!("another program is saving this vault right now; try again in a moment"),
        PersistError::Open(_) | PersistError::ExistingVaultUnreadable(_) => {
            anyhow!("could not unlock: wrong passphrase, or the file is not a vault or is damaged")
        }
        PersistError::NotFound => anyhow!("vault file not found"),
        PersistError::AlreadyExists => anyhow!("a file already exists there; choose a new file name"),
        PersistError::Embed(_) => {
            anyhow!("this picture cannot hold the vault (too large, over 4096 px, or too small); choose another PNG")
        }
        other => anyhow!("{other}"),
    }
}

fn open_vault(path: &Path, secrets: &Secrets) -> Result<VaultSession> {
    let pass = secrets.master()?;
    let session = VaultSession::open(path, pass.as_bytes()).map_err(|e| explain_persist(&e))?;
    if session.source() == LoadSource::Backup {
        eprintln!(
            "warning: the latest version of this vault could not be read; showing the previous saved version (read-only). \
             Run `vault restore` to make it current."
        );
    }
    Ok(session)
}

fn save(session: &mut VaultSession) -> Result<()> {
    session.save().map(|_| ()).map_err(explain)
}

fn print_summaries(list: &[CredentialSummary]) {
    if list.is_empty() {
        println!("(no items)");
        return;
    }
    let mut list: Vec<&CredentialSummary> = list.iter().collect();
    list.sort_by(|a, b| a.service.to_lowercase().cmp(&b.service.to_lowercase()));
    println!(
        "{:<20}  {:<28}  {:<28}  WEBSITE",
        "ID", "SERVICE", "USERNAME"
    );
    for s in list {
        println!(
            "{:<20}  {:<28}  {:<28}  {}",
            s.id,
            s.service,
            s.username,
            s.url.as_deref().unwrap_or("")
        );
    }
}

fn optional(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// Minimum capacity for a new vault's picture (same as iOS and desktop).
const MIN_COVER_CAPACITY_BYTES: u64 = 60_000;

fn read_cover(path: &Path) -> Result<Vec<u8>> {
    let bytes =
        std::fs::read(path).with_context(|| format!("could not read {}", path.display()))?;
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        bail!("the picture must be a PNG file");
    }
    let analysis =
        stegoplus_core::stego::analyze_cover(path).context("could not read the picture")?;
    if (analysis.pixels / 4).saturating_sub(58) < MIN_COVER_CAPACITY_BYTES {
        bail!(
            "this picture is too small to hold a vault; use one of at least about 512 x 512 pixels"
        );
    }
    Ok(bytes)
}

fn passphrase_arg_or_prompt(arg: Option<String>) -> Result<Zeroizing<String>> {
    match arg {
        Some(p) => Ok(Zeroizing::new(p)),
        None => Secrets { from_stdin: false }.master(),
    }
}

/* ---------------- commands ---------------- */

fn run_vault(cmd: VaultCmd) -> Result<()> {
    match cmd {
        VaultCmd::Create {
            vault,
            cover,
            generate_passphrase,
            input,
        } => {
            let secrets = Secrets::new(&input);
            let cover = read_cover(&cover)?;
            let pass = if generate_passphrase {
                Zeroizing::new(stegoplus_core::generate_passphrase_default()?)
            } else {
                secrets.new_master()?
            };
            VaultSession::create(&vault, &cover, pass.as_bytes())
                .map_err(|e| explain_persist(&e))?;
            if generate_passphrase {
                eprintln!("Master passphrase (shown once; write it down, it cannot be recovered):");
                eprintln!("    {}", pass.as_str());
            }
            println!("Created vault photo {}", vault.display());
        }
        VaultCmd::List {
            vault,
            search,
            input,
        } => {
            let session = open_vault(&vault, &Secrets::new(&input))?;
            let list = match search.as_deref().map(str::trim) {
                Some(q) if !q.is_empty() => session.vault().search(q),
                _ => session.vault().list(),
            };
            print_summaries(&list);
        }
        VaultCmd::Add {
            vault,
            service,
            username,
            url,
            password_prompt,
            notes_prompt,
            input,
        } => {
            let secrets = Secrets::new(&input);
            if service.trim().is_empty() {
                bail!("--service must not be empty");
            }
            let mut session = open_vault(&vault, &secrets)?;
            let password = if password_prompt {
                secrets.new_password()?
            } else {
                Zeroizing::new(stegoplus_core::generate_password_default()?)
            };
            let notes = if notes_prompt {
                Some(secrets.read("Notes: ")?)
            } else {
                None
            };
            let id = session
                .vault_mut()
                .add_credential(
                    service.trim(),
                    username.trim(),
                    password.as_str(),
                    url.as_deref().and_then(optional),
                    notes
                        .as_ref()
                        .filter(|n| !n.is_empty())
                        .map(|n| n.as_str().to_owned()),
                )
                .map_err(|e| anyhow!("{e}"))?;
            save(&mut session)?;
            println!("Saved item {id}.");
            if !password_prompt {
                eprintln!(
                    "A new 28-character password was generated and saved. Show it with: stegoplus_cli vault get {} {id}",
                    vault.display()
                );
            }
        }
        VaultCmd::Update {
            vault,
            id,
            service,
            username,
            url,
            clear_url,
            generate_password,
            password_prompt,
            notes_prompt,
            clear_notes,
            input,
        } => {
            let secrets = Secrets::new(&input);
            let mut session = open_vault(&vault, &secrets)?;
            session
                .vault()
                .get(id)
                .map_err(|_| anyhow!("no item with id {id}"))?;
            let mut update = CredentialUpdate::new();
            let mut changed = false;
            if let Some(s) = service {
                if s.trim().is_empty() {
                    bail!("--service must not be empty");
                }
                update = update.service(s.trim());
                changed = true;
            }
            if let Some(u) = username {
                update = update.username(u.trim());
                changed = true;
            }
            if let Some(u) = url {
                update = update.url(optional(&u));
                changed = true;
            } else if clear_url {
                update = update.url(None);
                changed = true;
            }
            if generate_password {
                update = update.password(stegoplus_core::generate_password_default()?);
                changed = true;
            } else if password_prompt {
                update = update.password(secrets.new_password()?.as_str());
                changed = true;
            }
            if notes_prompt {
                let n = secrets.read("Notes: ")?;
                update = update.notes((!n.is_empty()).then(|| n.as_str().to_owned()));
                changed = true;
            } else if clear_notes {
                update = update.notes(None);
                changed = true;
            }
            if !changed {
                bail!("nothing to change; give at least one field option (see --help)");
            }
            session
                .vault_mut()
                .update_credential(id, update)
                .map_err(|e| anyhow!("{e}"))?;
            save(&mut session)?;
            println!("Saved item {id}.");
        }
        VaultCmd::Delete {
            vault,
            id,
            yes,
            input,
        } => {
            let secrets = Secrets::new(&input);
            let mut session = open_vault(&vault, &secrets)?;
            let service = session
                .vault()
                .get(id)
                .map_err(|_| anyhow!("no item with id {id}"))?
                .service()
                .to_owned();
            if !yes {
                if secrets.from_stdin || !std::io::stdin().is_terminal() {
                    bail!("use --yes to delete without a confirmation prompt");
                }
                eprint!("Delete \"{service}\"? Type yes to confirm: ");
                std::io::stderr().flush().ok();
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if answer.trim() != "yes" {
                    bail!("not deleted");
                }
            }
            session
                .vault_mut()
                .delete_credential(id)
                .map_err(|e| anyhow!("{e}"))?;
            save(&mut session)?;
            println!("Deleted item {id}. The previous saved version (backup) keeps it until the next change.");
        }
        VaultCmd::Get {
            vault,
            id,
            field,
            input,
        } => {
            let session = open_vault(&vault, &Secrets::new(&input))?;
            let cred = session
                .vault()
                .get(id)
                .map_err(|_| anyhow!("no item with id {id}"))?;
            let value = Zeroizing::new(match field {
                SecretKind::Password => cred.password().to_owned(),
                SecretKind::Notes => cred.notes().unwrap_or("").to_owned(),
            });
            eprintln!(
                "warning: printing a secret. Terminal scrollback, screen recording, shell redirection and clipboard \
                 tools can keep a copy."
            );
            let mut out = std::io::stdout().lock();
            out.write_all(value.as_bytes())?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
        VaultCmd::Export {
            vault,
            out,
            force,
            input,
        } => {
            let session = open_vault(&vault, &Secrets::new(&input))?;
            session.export_to_file(&out, force).map_err(explain)?;
            println!(
                "Exported {} (byte-for-byte copy of the saved vault photo).",
                out.display()
            );
            eprintln!(
                "This is a separate copy: changes made later to either copy are not added to the other. \
                 Move it as a file; photo apps and messengers may convert or compress pictures, which destroys the vault."
            );
        }
        VaultCmd::Check { vault, input } => {
            let session = open_vault(&vault, &Secrets::new(&input))?;
            let source = match session.source() {
                LoadSource::Primary => "latest version",
                LoadSource::Backup => "backup (previous version; latest is unreadable)",
            };
            println!(
                "OK: opened the {source}; {} item(s).",
                session.vault().len()
            );
        }
        VaultCmd::Restore { vault, input } => {
            let mut session = open_vault(&vault, &Secrets::new(&input))?;
            session.restore_backup().map_err(|e| explain_persist(&e))?;
            println!(
                "Restored the backup as the current version ({} item(s)). The unreadable file was kept as a .unreadable copy.",
                session.vault().len()
            );
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();

    match args.cmd {
        Cmd::Analyze { cover } => {
            let a = stegoplus_core::stego::analyze_cover(&cover)?;
            println!(
                "Pixels: {pixels}\nCapacity: {cap} bytes (using {bpp} LSBs per pixel in R/B)",
                pixels = a.pixels,
                cap = a.capacity_bytes,
                bpp = a.bits_per_pixel_used
            );
            Ok(())
        }

        Cmd::Hide {
            cover,
            passphrase,
            out,
            msg_file,
        } => {
            let out_path = out.unwrap_or_else(|| {
                let mut p = cover.clone();
                // e.g., cover.png -> cover.stego.png
                let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("out");
                p.set_file_name(format!("{stem}.stego.png"));
                p
            });
            let payload =
                msg_file.ok_or_else(|| anyhow!("--msg-file <path> is required for now"))?;
            let passphrase = passphrase_arg_or_prompt(passphrase)?;
            // compress level 6 is a sensible default
            stegoplus_core::stego::hide_file(
                &cover,
                &out_path,
                passphrase.as_bytes(),
                &payload,
                6,
            )?;
            println!("Wrote {}", out_path.display());
            Ok(())
        }

        Cmd::Reveal {
            stego,
            passphrase,
            out,
        } => {
            let out_path = out.unwrap_or_else(|| {
                let mut p = stego.clone();
                p.set_file_name("revealed.bin");
                p
            });
            let passphrase = passphrase_arg_or_prompt(passphrase)?;
            // Decrypted and checked in memory first: a credential vault is
            // refused before any output file is created.
            if let Err(e) =
                stegoplus_core::stego::reveal_file(&stego, passphrase.as_bytes(), &out_path)
            {
                if e.downcast_ref::<CredentialVaultPayload>().is_some() {
                    bail!(
                        "{} is a StegoPlus password vault, not a hidden message. Nothing was revealed or written. \
                         Use `stegoplus_cli vault ...` to work with it.",
                        stego.display()
                    );
                }
                return Err(e);
            }
            println!("Revealed → {}", out_path.display());
            Ok(())
        }

        Cmd::Generate { kind } => {
            let value = Zeroizing::new(match kind {
                GenerateKind::Password => stegoplus_core::generate_password_default()?,
                GenerateKind::Passphrase => stegoplus_core::generate_passphrase_default()?,
            });
            println!("{}", value.as_str());
            Ok(())
        }

        Cmd::Vault(cmd) => run_vault(cmd),
    }
}
