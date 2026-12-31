//! Whether the system itself listens on Screen Sharing's port.
//!
//! Any program can listen on a port above 1023 that is free, and macrdp is
//! about to send the account's password there. launchd (pid 1) holds the port
//! while Screen Sharing is on.

use std::net::SocketAddr;

use anyhow::{ensure, Context, Result};

pub fn check(address: SocketAddr) -> Result<()> {
    let out = std::process::Command::new("/usr/sbin/netstat")
        .args(["-anv", "-p", "tcp"])
        .output()
        .context("invoke netstat(1)")?;
    ensure!(out.status.success(), "netstat(1) failed");
    check_list(&String::from_utf8_lossy(&out.stdout), address.port())
}

/// Every listener on the port must be launchd: one on `127.0.0.1` only would
/// take the connection from one on all addresses.
fn check_list(list: &str, port: u16) -> Result<()> {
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
        // can't be read safely, and isn't launchd's.
        ensure!(
            row.len() == columns && matches!(row[at], "1" | "launchd:1"),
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

    fn check_rows(rows: &str) -> Result<()> {
        check_list(&format!("{HEAD}{rows}"), 5900)
    }

    #[test]
    fn launchd_is_trusted() {
        check_rows(SYSTEM).unwrap();
        let newer = HEAD.replace(" pid ", " process:pid ")
            + &SYSTEM.replace("     1      0 00180", " launchd:1 0 00180");
        check_list(&newer, 5900).unwrap();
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
        assert!(check_list("", 5900).is_err());
    }
}
