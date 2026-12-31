//! Wakes the displays when a client authenticates, ahead of its capture.
//!
//! With the Mac locked and its displays asleep, ScreenCaptureKit lists no
//! displays at all and display reconfigurations fail with CGError 1014, so a
//! session can't start. Waking them when the client authenticates gives them
//! time to come up before the capture starts; the capture start also wakes
//! and waits (`virtual_display::wake_displays_and_wait`). Waking is what a
//! local keypress does: it never unlocks the Mac.
//!
//! `caffeinate` keeps them awake afterwards: by default for macrdp's whole life
//! ([`prevent_sleep`]), with `--awake-while-connected` for as long as a client
//! is connected ([`CaffeinateHook`]), and with `--allow-sleep` not at all.

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use ironrdp_server::{ConnectionHandler, ConnectionInfo, PostConnectionAction, ServerError};

/// Prevent macOS from going to sleep, dimming/sleeping the display, idle-
/// locking, or spinning down disks. `caffeinate -w PID` exits by itself when
/// macrdp does, so there's nothing to clean up on shutdown.
pub fn prevent_sleep() -> Option<Child> {
    let pid = std::process::id().to_string();
    let res = Command::new("/usr/bin/caffeinate")
        .args(["-dimsu", "-w", &pid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    match res {
        Ok(child) => {
            tracing::info!(caffeinate_pid = child.id(), "preventing sleep / auto-lock");
            Some(child)
        }
        Err(e) => {
            tracing::warn!("could not spawn caffeinate to prevent sleep: {e}");
            None
        }
    }
}

/// `--awake-while-connected`: runs `caffeinate` from a client's sign-in until
/// it leaves.
#[derive(Default)]
pub struct CaffeinateHook(Option<Child>);

impl CaffeinateHook {
    fn hold(&mut self) {
        if self.0.is_none() {
            self.0 = prevent_sleep();
        }
    }

    fn release(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
            tracing::info!("the client left; the Mac may sleep again");
        }
    }
}

impl ConnectionHandler for CaffeinateHook {
    fn on_authenticated(&mut self, success: bool, _reason: Option<&str>) {
        if success {
            self.hold();
        }
    }

    /// Again, for a client that took over: it authenticated before the one it
    /// replaced was reported gone.
    fn on_connection_info(&mut self, _info: &ConnectionInfo) {
        self.hold();
    }

    fn on_disconnected(
        &mut self,
        _peer: SocketAddr,
        _duration: Duration,
        _error: Option<&ServerError>,
    ) -> PostConnectionAction {
        self.release();
        PostConnectionAction::Continue
    }
}

/// Wakes the displays when a client authenticates.
pub struct AwakeHook;

impl ConnectionHandler for AwakeHook {
    fn on_authenticated(&mut self, success: bool, _reason: Option<&str>) {
        if success && crate::virtual_display::any_display_asleep() {
            tracing::info!("a client authenticated while the displays sleep; waking them");
            crate::virtual_display::wake_display();
        }
    }
}
