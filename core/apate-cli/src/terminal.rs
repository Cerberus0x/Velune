//! Terminal feedback is independent of machine output. Never echo arguments or paths.
use apate_core::{ApateError, ApateErrorCode::*, ProgressEvent, ProgressSink};
use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

pub fn guidance(err: &ApateError) -> &'static str {
    match err.reason {
        "unknown_subcommand" => "Choose a command from velune --help.",
        "unknown_option" => "Check the options in velune --help.",
        "missing_out_dir" => "Choose a new folder with --out-dir.",
        "missing_out" => "Choose a new file with --out.",
        "missing_input" | "missing_in" => "Choose a file to open.",
        "missing_credential_source" => "Use an interactive terminal or provide a credential file.",
        "mp4_write_disabled" => "Use velune wrap to add your video cover.",
        "jpeg_cover" => "For a motion or HDR photo, try --jpeg-still to use only the main image. Otherwise choose another JPG.",
        "still_requires_jpeg" => "Choose a JPG cover or remove --jpeg-still.",
        "missing_cover" => "Choose a photo, video or PDF with --cover.",
        _ => match err.code {
            Unsupported => "Check that this version supports the file and operation.",
            Corrupt | WriteUnverified => {
                "Keep the original. Check a separate copy before using it."
            }
            AuthFailed => "Check your password or recovery key. If needed, try the original file.",
            OutOfBounds => "Check the file size and the range you selected.",
            Cancelled => "Stopped. Check the destination before starting again.",
            ResourceLimit => "Try a smaller selection or a device with more available resources.",
            Io => "Check that the file is available and the destination has enough space.",
            StructureOnlyV1 => "Open this file with the legacy reader.",
            ReauthRequired | SessionLocked => {
                "Open the file again with your password or recovery key."
            }
            LocalCopyRequired => "Save the original on this device and try again.",
            SourceChanged => "Wait for the file to finish saving, then try again.",
            NoApatePayload => "Choose the original file sent through your drive or messaging app.",
            SameSourceTarget | InvalidPath => "Choose a new name or an empty local folder.",
            InvalidArgument => "Check the command and its options with velune --help.",
        },
    }
}

pub struct Feedback {
    action: &'static str,
    last: Option<Instant>,
    visible: bool,
}

impl Feedback {
    pub fn new(action: &'static str, json: bool) -> Self {
        Self {
            action,
            last: (!json && io::stderr().is_terminal()).then(Instant::now),
            visible: false,
        }
    }

    fn finish(&mut self) {
        if self.visible {
            let _ = writeln!(io::stderr());
            self.visible = false;
        }
    }
}

impl ProgressSink for Feedback {
    fn on_progress(&mut self, event: ProgressEvent) {
        let Some(last) = self.last else { return };
        if event.bytes_total == 0 || last.elapsed() < Duration::from_millis(350) {
            return;
        }
        self.last = Some(Instant::now());
        let _ = write!(
            io::stderr(),
            "\r{}  {} / {} bytes     ",
            self.action,
            event.bytes_done,
            event.bytes_total
        );
        self.visible = true;
    }
}

impl Drop for Feedback {
    fn drop(&mut self) {
        self.finish();
    }
}
