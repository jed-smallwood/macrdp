//! Whether the system itself listens on Screen Sharing's port.
//!
//! Any program can listen on a port above 1023 that is free, and macrdp is
//! about to send the account's password there. While Screen Sharing is on,
//! launchd (pid 1) holds the port, and during a session and some seconds after
//! it, `screensharingd` too. Both run as root, which another account's program
//! can't.

use std::net::SocketAddr;

use anyhow::{ensure, Context, Result};

pub fn check(address: SocketAddr) -> Result<()> {
    let out = std::process::Command::new("/usr/sbin/netstat")
        .args(["-anv", "-p", "tcp"])
        .output()
        .context("invoke netstat(1)")?;
    ensure!(out.status.success(), "netstat(1) failed");
    check_list(
        &String::from_utf8_lossy(&out.stdout),
        address.port(),
        runs_as_root,
    )
}

fn runs_as_root(pid: u32) -> bool {
    pid == 1
        || std::process::Command::new("/bin/ps")
            .args(["-o", "uid=", "-p", &pid.to_string()])
            .output()
            .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).trim() == "0")
}

/// Every listener on the port must be the system's: one on `127.0.0.1` only
/// would take the connection from one on all addresses.
fn check_list(list: &str, port: u16, is_system: impl Fn(u32) -> bool) -> Result<()> {
    let mut lines = list.lines();
    let header: Vec<&str> = lines
        .find(|line| line.starts_with("Proto"))
        .context("netstat(1) printed no table")?
        .split_whitespace()
        .collect();
    let at = header
        .iter()
        .position(|name| matches!(*name, "pid" | "process:pid"))
        .context("netstat(1) printed no process ids")?;
    // "Local Address" and "Foreign Address" are one column each.
    let (columns, at) = (header.len() - 2, at.checked_sub(2).context("odd table")?);
    let suffix = format!(".{port}");
    let mut found = false;
    for line in lines {
        let row: Vec<&str> = line.split_whitespace().collect();
        if !row.get(3).is_some_and(|local| local.ends_with(&suffix)) || !row.contains(&"LISTEN") {
            continue;
        }
        // A row that doesn't line up (a process name with a space in it, say)
        // can't be read safely, and isn't the system's. Newer versions write
        // `name:pid`.
        let pid = (row.len() == columns)
            .then(|| row[at].rsplit(':').next()?.parse().ok())
            .flatten();
        ensure!(
            pid.is_some_and(&is_system),
            "a program other than macOS itself listens on port {port}, so the password isn't sent there"
        );
        found = true;
    }
    ensure!(
        found,
        "nothing listens on port {port}; turn on Screen Sharing in System Settings > General > Sharing"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // From macOS 14.8.
    const HEAD: &str = "Active Internet connections (including servers)\n\
        Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat  shiwat    pid   epid state  options           gencnt    flags   flags1 usscnt rtncnt fltrs\n";
    const SYSTEM: &str = "tcp4       0      0  *.5900                 *.*                    LISTEN       131072  131072      1      0 00180 00000006 00000000000000a4 00000000 00000900      1      0 000001\n";

    /// launchd, and screensharingd.
    fn system(pid: u32) -> bool {
        matches!(pid, 1 | 75099)
    }

    fn check_rows(rows: &str) -> Result<()> {
        check_list(&format!("{HEAD}{rows}"), 5900, system)
    }

    #[test]
    fn launchd_is_trusted() {
        check_rows(SYSTEM).unwrap();
        let newer = HEAD.replace(" pid ", " process:pid ")
            + &SYSTEM.replace("     1      0 00180", " launchd:1 0 00180");
        check_list(&newer, 5900, system).unwrap();
    }

    #[test]
    fn so_is_screen_sharing_during_a_session() {
        let daemon = SYSTEM.replace("     1      0 00180", " 75099      0 00180");
        check_rows(&format!("{SYSTEM}{daemon}")).unwrap();
        assert!(runs_as_root(1));
        let me = std::process::id();
        assert_eq!(runs_as_root(me), unsafe { libc::getuid() } == 0);
        assert!(!runs_as_root(u32::MAX), "nobody");
    }

    #[test]
    fn anybody_else_is_not() {
        let other = SYSTEM.replace("     1      0 00180", "   777      0 00180");
        assert!(check_rows(&other).is_err());
        let beside = other.replace("*.5900", "127.0.0.1.5900");
        assert!(check_rows(&format!("{SYSTEM}{beside}")).is_err());
        let named = SYSTEM.replace("     1      0 00180", " launchd:1 x:777 0 00180");
        assert!(check_rows(&named).is_err());
    }

    #[test]
    fn nobody_is_reported() {
        let e = check_rows(&SYSTEM.replace("5900", "15900")).unwrap_err();
        assert!(e.to_string().contains("nothing listens"), "{e}");
        assert!(check_list("", 5900, system).is_err());
    }
}
