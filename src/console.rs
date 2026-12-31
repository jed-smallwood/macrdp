//! Whether this account's desktop is the one on the Mac's own screen.
//!
//! With fast user switching, macrdp can run in an account that isn't in front.
//! `CGEventPost(kCGHIDEventTap)` enters where hardware events do, on the way to
//! the account in front. Input for a background account has to be posted into
//! macrdp's own login session (`kCGSessionEventTap`), or it could reach
//! somebody else's desktop.

/// The owner of `/dev/console`: the account in front, or root at the login window.
fn console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/dev/console")
        .ok()
        .map(|meta| meta.uid())
}

/// An unknown owner counts as somebody else.
fn is_front(console: Option<u32>, me: u32) -> bool {
    console == Some(me)
}

/// Whether macrdp's account is the one in front. Asked anew for every event:
/// it's one `stat`, and a remembered answer could send a key to the next account.
pub fn in_front() -> bool {
    is_front(console_uid(), unsafe { libc::getuid() })
}

/// Where to post an event so that it reaches macrdp's own account.
#[cfg(target_os = "macos")]
pub fn event_tap() -> core_graphics::event::CGEventTapLocation {
    use core_graphics::event::CGEventTapLocation;
    use std::sync::atomic::{AtomicBool, Ordering};

    static BEHIND: AtomicBool = AtomicBool::new(false);
    let front = in_front();
    if BEHIND.swap(!front, Ordering::Relaxed) == front {
        if front {
            tracing::info!("this account is on the Mac's screen again: posting input as hardware");
        } else {
            tracing::info!(
                "another account is on the Mac's screen: posting input to this login session only"
            );
        }
    }
    if front {
        CGEventTapLocation::HID
    } else {
        CGEventTapLocation::Session
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_account_in_front_posts_as_hardware() {
        assert!(is_front(Some(502), 502));
        assert!(!is_front(Some(501), 502), "somebody else is in front");
        assert!(!is_front(Some(0), 502), "the login window");
        assert!(!is_front(None, 502), "unknown");
    }
}
