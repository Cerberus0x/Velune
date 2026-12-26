//! Safe credential loading for `apate-cli` (`Zeroizing` everywhere, zero silent trimming).

use std::env;
use std::fs::File;
use std::io::{self, IsTerminal, Read};
#[cfg(unix)]
use std::io::Write;
use std::path::PathBuf;

use apate_core::{ApateError, UnlockCredential};
use zeroize::Zeroizing;

#[derive(Debug, Default, Clone)]
pub struct CredentialArgs {
    pub passphrase_file: Option<PathBuf>,
    pub passphrase_env: Option<String>,
    pub passphrase_fd: Option<u32>,
    pub passphrase_stdin: bool,
    pub recovery_key_file: Option<PathBuf>,
    pub recovery_key_env: Option<String>,
}

impl CredentialArgs {
    fn count_specified(&self) -> usize {
        let mut n = 0;
        if self.passphrase_file.is_some() {
            n += 1;
        }
        if self.passphrase_env.is_some() {
            n += 1;
        }
        if self.passphrase_fd.is_some() {
            n += 1;
        }
        if self.passphrase_stdin {
            n += 1;
        }
        if self.recovery_key_file.is_some() {
            n += 1;
        }
        if self.recovery_key_env.is_some() {
            n += 1;
        }
        n
    }

    /// Returns true if the caller explicitly passed at least one credential flag.
    pub fn is_specified(&self) -> bool {
        self.count_specified() > 0
    }

    /// Loads either a passphrase or recovery key credential for unlock/verify/ls/export/read-at.
    pub fn load_unlock_credential(&self) -> Result<UnlockCredential, ApateError> {
        if self.count_specified() > 1 {
            return Err(ApateError::invalid_argument(
                "multiple_credential_sources",
                "specify at most one credential input source",
            ));
        }

        if let Some(ref path) = self.recovery_key_file {
            let bytes = read_file_bytes_limited(path, 2048)?;
            // Validate UTF-8 in-place on borrowed slice to avoid creating any unzeroized copy on error.
            let s_str = std::str::from_utf8(&bytes).map_err(|_| {
                ApateError::auth_failed(
                    "recovery_key_invalid_utf8",
                    "recovery key file is not valid UTF-8",
                )
            })?;
            let mut s = Zeroizing::new(String::with_capacity(s_str.len()));
            s.push_str(s_str);
            return Ok(UnlockCredential::RecoveryKey(s));
        }

        if let Some(ref var) = self.recovery_key_env {
            let val = env::var(var).map_err(|_| {
                ApateError::invalid_argument(
                    "recovery_key_env_missing",
                    "specified recovery key environment variable is not set or invalid UTF-8",
                )
            })?;
            return Ok(UnlockCredential::RecoveryKey(Zeroizing::new(val)));
        }

        let pw = self.load_passphrase_bytes()?;
        Ok(UnlockCredential::Passphrase(pw))
    }

    /// Loads raw UTF-8 passphrase bytes (for `create` or `unlock`) with NO silent whitespace trimming
    /// and NO Unicode normalization (`SPEC.md §4.2`).
    pub fn load_passphrase_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ApateError> {
        if self.recovery_key_file.is_some() || self.recovery_key_env.is_some() {
            return Err(ApateError::invalid_argument(
                "recovery_key_not_allowed_for_create",
                "create requires a passphrase, not an external recovery key input",
            ));
        }
        if self.count_specified() > 1 {
            return Err(ApateError::invalid_argument(
                "multiple_passphrase_sources",
                "specify at most one passphrase input source",
            ));
        }

        if let Some(ref path) = self.passphrase_file {
            // Read exact raw UTF-8 bytes without trimming or normalizing!
            let bytes = read_file_bytes_limited(path, apate_core::constants::MAX_PASSPHRASE_BYTES + 1)?;
            if std::str::from_utf8(&bytes).is_err() {
                return Err(ApateError::invalid_argument(
                    "passphrase_invalid_utf8",
                    "passphrase file does not contain valid UTF-8",
                ));
            }
            return Ok(bytes);
        }

        if let Some(ref var) = self.passphrase_env {
            let val = env::var(var).map_err(|_| {
                ApateError::invalid_argument(
                    "passphrase_env_missing",
                    "specified passphrase environment variable is not set or invalid UTF-8",
                )
            })?;
            return Ok(Zeroizing::new(val.into_bytes()));
        }

        if let Some(fd) = self.passphrase_fd {
            #[cfg(unix)]
            {
                let fd_path = PathBuf::from(format!("/dev/fd/{fd}"));
                let bytes = read_file_bytes_limited(
                    &fd_path,
                    apate_core::constants::MAX_PASSPHRASE_BYTES + 1,
                )?;
                if std::str::from_utf8(&bytes).is_err() {
                    return Err(ApateError::invalid_argument(
                        "passphrase_invalid_utf8",
                        "passphrase fd stream does not contain valid UTF-8",
                    ));
                }
                return Ok(bytes);
            }
            #[cfg(not(unix))]
            {
                let _ = fd;
                return Err(ApateError::unsupported(
                    "passphrase_fd_unsupported",
                    "--passphrase-fd is only supported on Unix platforms",
                ));
            }
        }

        if self.passphrase_stdin {
            // P1-06-SEC-04: explicit raw-byte stdin entry MUST NOT read from an interactive TTY
            // where line discipline would echo credentials in plaintext.
            if io::stdin().is_terminal() {
                return Err(ApateError::invalid_argument(
                    "passphrase_stdin_is_tty",
                    "--passphrase-stdin cannot read from a terminal (TTY); use a pipe/file or omit the flag for a no-echo interactive prompt",
                ));
            }
            let max_cap = apate_core::constants::MAX_PASSPHRASE_BYTES + 2;
            let mut raw = Zeroizing::new(Vec::with_capacity(max_cap));
            io::stdin()
                .take(max_cap as u64)
                .read_to_end(&mut raw)
                .map_err(|e| ApateError::from_io_error(&e, "passphrase_stdin_read_failed"))?;
            if std::str::from_utf8(&raw).is_err() {
                return Err(ApateError::invalid_argument(
                    "passphrase_invalid_utf8",
                    "passphrase stdin stream does not contain valid UTF-8",
                ));
            }
            return Ok(raw);
        }

        // Interactive TTY prompt fallback (no-echo when TTY).
        if io::stdin().is_terminal() {
            prompt_tty_passphrase()
        } else {
            Err(ApateError::invalid_argument(
                "missing_credential_source",
                "no credential provided; use --passphrase-file, --passphrase-env, --passphrase-fd, --recovery-key-file, or --recovery-key-env",
            ))
        }
    }
}

fn read_file_bytes_limited(path: &PathBuf, max_read: usize) -> Result<Zeroizing<Vec<u8>>, ApateError> {
    let f = File::open(path)
        .map_err(|e| ApateError::from_io_error(&e, "credential_file_open_failed"))?;
    // P1-06-SEC-04: refuse ALL explicit raw-byte credential handles connected to a TTY
    // (`--passphrase-file /dev/fd/0`, `--passphrase-fd 0`, `--recovery-key-file /dev/fd/0`, `/dev/tty`)
    // BEFORE reading a single byte so terminal line discipline can never echo credentials!
    if f.is_terminal() {
        return Err(ApateError::invalid_argument(
            "credential_source_is_tty",
            "explicit credential input handle is connected to a terminal (TTY); use a regular file, pipe, or interactive prompt",
        ));
    }
    let cap = max_read.saturating_add(1).min(8192);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    f.take((max_read + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| ApateError::from_io_error(&e, "credential_file_read_failed"))?;
    Ok(buf)
}

#[cfg(unix)]
struct TtyModeGuard {
    saved_mode: String,
    echo_was_disabled_by_us: bool,
}

#[cfg(unix)]
impl Drop for TtyModeGuard {
    fn drop(&mut self) {
        use std::process::{Command, Stdio};
        // Restore the EXACT original terminal settings saved via `stty -g` on every return path
        // (never blindly enabling `echo` if echo was initially disabled!).
        let _ = Command::new("stty")
            .arg(&self.saved_mode)
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if self.echo_was_disabled_by_us {
            let _ = writeln!(io::stderr());
        }
    }
}

fn prompt_tty_passphrase() -> Result<Zeroizing<Vec<u8>>, ApateError> {
    #[cfg(not(unix))]
    {
        Err(ApateError::unsupported(
            "tty_no_echo_unsupported",
            "interactive no-echo TTY prompt is unsupported on this platform; use --passphrase-file or --passphrase-env",
        ))
    }

    #[cfg(unix)]
    {
        use std::process::{Command, Stdio};

        // 1. Save exact initial terminal state via `stty -g` BEFORE prompting or reading (`P1-06-SEC-04`).
        let save_out = Command::new("stty")
            .arg("-g")
            .stdin(Stdio::inherit())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| {
                ApateError::io(
                    "tty_stty_unavailable",
                    "unable to query TTY state via stty; refusing to read passphrase interactively",
                )
            })?;
        if !save_out.status.success() {
            return Err(ApateError::io(
                "tty_stty_save_failed",
                "stty failed to query TTY state; refusing to read passphrase interactively",
            ));
        }
        let saved_mode = String::from_utf8(save_out.stdout)
            .map_err(|_| {
                ApateError::io(
                    "tty_stty_invalid_state",
                    "stty returned non-UTF-8 terminal state",
                )
            })?
            .trim()
            .to_owned();
        if saved_mode.is_empty() {
            return Err(ApateError::io(
                "tty_stty_empty_state",
                "stty returned empty terminal state; refusing to read passphrase interactively",
            ));
        }

        // RAII guard ensures exact original terminal mode is restored on EVERY exit path.
        let mut guard = TtyModeGuard {
            saved_mode,
            echo_was_disabled_by_us: false,
        };

        // 2. Disable echo via `stty -echo` and REQUIRE exit status 0 before displaying prompt or reading!
        let disable_status = Command::new("stty")
            .arg("-echo")
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| {
                ApateError::io(
                    "tty_disable_echo_failed",
                    "unable to disable TTY echo; refusing to read passphrase interactively",
                )
            })?;
        if !disable_status.success() {
            return Err(ApateError::io(
                "tty_disable_echo_failed",
                "failed to disable TTY echo; refusing to read passphrase interactively",
            ));
        }
        guard.echo_was_disabled_by_us = true;

        // 3. Prompt and read ONLY after echo is confirmed disabled.
        let _ = write!(io::stderr(), "Enter passphrase: ");
        let _ = io::stderr().flush();

        let mut line = Zeroizing::new(String::new());
        let read_res = io::stdin().read_line(&mut line);

        // Explicitly restore saved terminal state before returning or propagating error.
        drop(guard);

        let bytes_read = read_res
            .map_err(|e| ApateError::from_io_error(&e, "tty_passphrase_read_failed"))?;
        if bytes_read == 0 {
            return Err(ApateError::cancelled("tty_passphrase_eof"));
        }

        // Strip ONLY the terminal Enter newline (`\n` or `\r\n`), NEVER leading/trailing spaces!
        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }
        Ok(Zeroizing::new(line.as_bytes().to_vec()))
    }
}
