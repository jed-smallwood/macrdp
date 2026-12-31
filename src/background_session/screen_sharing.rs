//! A Screen Sharing (RFB) connection that is signed in and otherwise idle.
//!
//! It never sends input and throws the pictures away.

use std::io::{BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};

use super::sign_in;

const APPLE_ACCOUNT: u8 = 30;
const RAW: i32 = 0;
const ZRLE: i32 = 16;
const DESKTOP_SIZE: i32 = -223;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest silence. Generous: a busy Mac can take a long time to log in.
const SILENCE: Duration = Duration::from_secs(60);
/// Longest name or reason read.
const MAX_TEXT: u32 = 64 * 1024;
/// Most data for one area.
const MAX_DATA: u64 = 256 * 1024 * 1024;

/// Screen Sharing said no to the user name or password.
#[derive(Debug, thiserror::Error)]
#[error("Screen Sharing refused the sign-in: {0}")]
pub struct Refused(String);

#[cfg(test)]
impl Refused {
    pub fn for_test() -> Self {
        Self("no".into())
    }
}

/// How much of the picture to ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Picture {
    /// One pixel each `every`: next to no work for the Mac.
    Pixel { every: Duration },
    /// Every change, as a viewer does.
    Full,
}

/// An open connection. Dropping it disconnects.
pub struct Connection {
    stream: TcpStream,
    alive: Arc<AtomicBool>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

impl Connection {
    /// Signs in and waits for the first picture, which shows that the login
    /// session has a display to draw on.
    pub fn open(address: SocketAddr, user: &str, password: &str, picture: Picture) -> Result<Self> {
        let mut stream = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)
            .with_context(|| format!("no answer at {address}; is Screen Sharing on?"))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(SILENCE))?;
        stream.set_write_timeout(Some(SILENCE))?;
        let mut input = BufReader::with_capacity(64 * 1024, stream.try_clone()?);
        let mut size = hello(&mut input, &mut stream, user, password)?;
        ask(&mut stream, size, picture, false)?;
        while !message(&mut input, &mut size)? {}

        let alive = Arc::new(AtomicBool::new(true));
        let this = Self {
            stream: stream.try_clone()?,
            alive: alive.clone(),
        };
        std::thread::Builder::new()
            .name("background-session".into())
            .spawn(move || {
                let ended = drain(&mut input, &mut stream, size, picture);
                if let Err(e) = ended {
                    tracing::debug!("the Screen Sharing connection ended: {e:#}");
                }
                alive.store(false, Ordering::Release);
            })?;
        Ok(this)
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
}

fn read<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_u8(input: &mut impl Read) -> Result<u8> {
    Ok(read::<1>(input)?[0])
}

fn read_u16(input: &mut impl Read) -> Result<u16> {
    Ok(u16::from_be_bytes(read(input)?))
}

fn read_u32(input: &mut impl Read) -> Result<u32> {
    Ok(u32::from_be_bytes(read(input)?))
}

fn skip(input: &mut impl Read, bytes: u64) -> Result<()> {
    ensure!(bytes <= MAX_DATA, "it sent too much at once");
    let skipped = std::io::copy(&mut input.take(bytes), &mut std::io::sink())?;
    ensure!(skipped == bytes, "it hung up");
    Ok(())
}

fn text(input: &mut impl Read) -> Result<String> {
    let len = read_u32(input)?;
    ensure!(len <= MAX_TEXT, "it sent too long a text");
    let mut bytes = vec![0; len as usize];
    input.read_exact(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Signs in; the screen's size.
fn hello(
    input: &mut impl Read,
    output: &mut impl Write,
    user: &str,
    password: &str,
) -> Result<(u16, u16)> {
    let version: [u8; 12] = read(input)?;
    ensure!(
        version.starts_with(b"RFB 003."),
        "that isn't Screen Sharing"
    );
    output.write_all(b"RFB 003.008\n")?;
    let mut kinds = vec![0; read_u8(input)? as usize];
    if kinds.is_empty() {
        bail!(
            "Screen Sharing turned the connection away: {}",
            text(input)?
        );
    }
    input.read_exact(&mut kinds)?;
    // Only ever with the account: any other kind wouldn't pick its session.
    ensure!(
        kinds.contains(&APPLE_ACCOUNT),
        "Screen Sharing doesn't offer to sign in with a Mac account (it offers {kinds:?})"
    );
    output.write_all(&[APPLE_ACCOUNT])?;
    let generator = read_u16(input)?;
    let len = read_u16(input)? as usize;
    ensure!(
        len <= sign_in::MAX_NUMBER,
        "Screen Sharing offered unusable numbers to sign in with"
    );
    let (mut prime, mut public) = (vec![0; len], vec![0; len]);
    input.read_exact(&mut prime)?;
    input.read_exact(&mut public)?;
    let offer = sign_in::Offer {
        generator,
        prime,
        public,
    };
    output.write_all(&sign_in::answer(&offer, user, password)?)?;
    if read_u32(input)? != 0 {
        let why = text(input).unwrap_or_default();
        return Err(Refused(why).into());
    }

    // Shared: whoever else is watching stays connected.
    output.write_all(&[1])?;
    let size = (read_u16(input)?, read_u16(input)?);
    skip(input, 16)?; // the pixel format, which nothing here reads
    text(input)?; // the Mac's name
    let encodings = [ZRLE, RAW, DESKTOP_SIZE];
    // 32 bits a pixel, so that the length of a raw area is known.
    let mut setup = vec![
        0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
    ];
    setup.extend([2, 0]);
    setup.extend((encodings.len() as u16).to_be_bytes());
    for encoding in encodings {
        setup.extend(encoding.to_be_bytes());
    }
    output.write_all(&setup)?;
    Ok(size)
}

fn ask(
    output: &mut impl Write,
    size: (u16, u16),
    picture: Picture,
    changes_only: bool,
) -> Result<()> {
    // The one pixel is always asked for anew: its answer comes at once, which
    // shows that the connection is alive.
    let (width, height, changes_only) = match picture {
        Picture::Pixel { .. } => (1, 1, false),
        Picture::Full => (size.0, size.1, changes_only),
    };
    let mut request = vec![3, changes_only as u8, 0, 0, 0, 0];
    request.extend(width.to_be_bytes());
    request.extend(height.to_be_bytes());
    output.write_all(&request)?;
    Ok(())
}

/// Reads one message; whether it was a picture.
fn message(input: &mut impl Read, size: &mut (u16, u16)) -> Result<bool> {
    match read_u8(input)? {
        0 => {
            read_u8(input)?;
            for _ in 0..read_u16(input)? {
                let [_, _, width, height] = [
                    read_u16(input)?,
                    read_u16(input)?,
                    read_u16(input)?,
                    read_u16(input)?,
                ];
                match i32::from_be_bytes(read(input)?) {
                    RAW => skip(input, u64::from(width) * u64::from(height) * 4)?,
                    ZRLE => {
                        let len = read_u32(input)?;
                        skip(input, len.into())?;
                    }
                    DESKTOP_SIZE => *size = (width, height),
                    other => bail!("it drew in an unknown way, {other}"),
                }
            }
            return Ok(true);
        }
        // A palette, which isn't used.
        1 => {
            skip(input, 3)?;
            let colours = read_u16(input)?;
            skip(input, u64::from(colours) * 6)?;
        }
        // A beep.
        2 => {}
        // What was copied on the Mac. macrdp's own clipboard handles that.
        3 => {
            skip(input, 3)?;
            let len = read_u32(input)?;
            skip(input, len.into())?;
        }
        other => bail!("it sent an unknown message, {other}"),
    }
    Ok(false)
}

fn drain(
    input: &mut impl Read,
    output: &mut TcpStream,
    mut size: (u16, u16),
    picture: Picture,
) -> Result<()> {
    if picture == Picture::Full {
        // An unchanging screen is silent for as long as it doesn't change.
        output.set_read_timeout(None)?;
    }
    loop {
        if let Picture::Pixel { every } = picture {
            std::thread::sleep(every);
        }
        let before = size;
        ask(output, size, picture, true)?;
        while !message(input, &mut size)? {}
        if size != before {
            tracing::debug!(?size, "the login session's display changed its size");
        }
    }
}
