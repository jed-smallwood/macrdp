//! `--background-session`: serve this account's desktop while another account
//! is on the Mac's screen.
//!
//! With fast user switching, a login session that isn't on the screen has no
//! live display: ScreenCaptureKit only repeats its last picture. macOS gives
//! such a session a display of its own while somebody is connected to it
//! through Screen Sharing. So, while an RDP client is connected and another
//! account is in front, macrdp keeps a Screen Sharing connection to this same
//! Mac open, signed in as its own account. The pictures and the input still go
//! through macrdp's own capture and input paths; the connection only keeps the
//! session's display alive.
//!
//! It needs Screen Sharing turned on. The password goes to 127.0.0.1 only,
//! and only if macOS itself holds the port ([`port_owner`]).

mod port_owner;
mod screen_sharing;
mod sign_in;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use ironrdp_server::{ConnectionHandler, ConnectionInfo, PostConnectionAction, ServerError};
use zeroize::Zeroizing;

use screen_sharing::{Connection, Picture, Refused};

/// How often to look which account is in front.
const LOOK: Duration = Duration::from_secs(1);
/// How long the connection outlives the client, for one that reconnects or
/// takes over from another.
const LINGER: Duration = Duration::from_secs(5);
/// How long the display must have been up before a capture of it can be relied
/// on. One started 0.1 s after the first picture stayed black or kept
/// repeating the last picture (macOS 14.8), while the data still flowed. A
/// capture that began before one of these is started again at it; the second
/// is for a Mac too busy to be done by the first.
const SETTLED: [Duration; 2] = [Duration::from_millis(1500), Duration::from_secs(5)];
/// Waits between attempts; the last one repeats.
const RETRY: [Duration; 4] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(60),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Client {
    #[default]
    None,
    Connected,
    LeftAt(Instant),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Link {
    /// Not needed, or about to be opened.
    #[default]
    Closed,
    /// Since when.
    Open(Instant),
    /// The last attempt failed.
    Failed,
}

#[derive(Default)]
struct State {
    client: Client,
    /// Counts clients, so that a refused password is tried once for each.
    arrivals: u64,
    link: Link,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn arrived(&self) {
        let mut state = self.lock();
        if state.client != Client::Connected {
            state.client = Client::Connected;
            state.arrivals += 1;
            // Whoever waits should wait for the new attempt.
            if state.link == Link::Failed {
                state.link = Link::Closed;
            }
        }
        self.changed.notify_all();
    }

    fn left(&self) {
        self.lock().client = Client::LeftAt(Instant::now());
        self.changed.notify_all();
    }

    fn set_link(&self, link: Link) {
        self.lock().link = link;
        self.changed.notify_all();
    }

    /// Waits until the display has been up for `settled`, or the attempt has
    /// failed.
    fn wait(&self, timeout: Duration, settled: Duration, in_front: impl Fn() -> bool) {
        let end = Instant::now() + timeout;
        let mut state = self.lock();
        while state.client == Client::Connected && !in_front() {
            let now = Instant::now();
            let left = match state.link {
                Link::Closed => end.saturating_duration_since(now),
                Link::Open(since) => match (since + settled).saturating_duration_since(now) {
                    Duration::ZERO => return,
                    left => left,
                },
                Link::Failed => return,
            };
            if left.is_zero() {
                tracing::warn!("this account's display isn't ready yet; starting anyway");
                return;
            }
            state = self
                .changed
                .wait_timeout(state, left.min(LOOK))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// Whether a capture that began at `started` has to begin again, with the
/// display up since `open`.
fn began_too_early(started: Instant, open: Instant, now: Instant) -> bool {
    SETTLED
        .iter()
        .any(|settled| started < open + *settled && open + *settled <= now)
}

/// Something being made in a task of its own. The capture loop's futures are
/// dropped many times a second, whenever the server has something else to do,
/// so work that takes longer than that would never end inside them.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub struct Making<T>(tokio::sync::oneshot::Receiver<Result<T>>);

impl<T: Send + 'static> Making<T> {
    pub fn start(work: impl std::future::Future<Output = Result<T>> + Send + 'static) -> Self {
        let (done, result) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            // Nobody may be waiting any more; then what was made is dropped.
            let _ = done.send(work.await);
        });
        Self(result)
    }

    /// The result, once.
    pub fn take(&mut self) -> Option<Result<T>> {
        use tokio::sync::oneshot::error::TryRecvError;
        match self.0.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Closed) => Some(Err(anyhow::anyhow!("the task ended early"))),
        }
    }
}

/// What the supervisor asks of the world; replaced in tests.
struct World<C> {
    in_front: Box<dyn Fn() -> bool + Send>,
    open: Box<dyn Fn() -> Result<C> + Send>,
    is_alive: fn(&C) -> bool,
    linger: Duration,
    retry: &'static [Duration],
}

/// Keeps the connection open for as long as it is needed.
fn supervise<C>(shared: &Shared, world: &World<C>) {
    let mut connection: Option<C> = None;
    let mut failures = 0;
    let mut not_before = Instant::now();
    // The client whose attempt was refused.
    let mut refused_for = None;
    let mut seen = 0;
    loop {
        let (client, arrivals) = {
            let state = shared.lock();
            (state.client, state.arrivals)
        };
        if arrivals != seen {
            seen = arrivals;
            failures = 0;
            not_before = Instant::now();
        }
        let wanted = match client {
            Client::None => false,
            Client::Connected => true,
            Client::LeftAt(at) => connection.is_some() && at.elapsed() < world.linger,
        };
        let needed = wanted && !(world.in_front)();

        if connection.as_ref().is_some_and(|c| !(world.is_alive)(c)) {
            tracing::warn!("the background session's Screen Sharing connection was closed");
            connection = None;
            shared.set_link(Link::Closed);
        }
        if !needed && connection.take().is_some() {
            tracing::info!("the background session's Screen Sharing connection isn't needed any more; closed it");
            shared.set_link(Link::Closed);
        }
        if needed
            && connection.is_none()
            && refused_for != Some(arrivals)
            && Instant::now() >= not_before
        {
            let started = Instant::now();
            match (world.open)() {
                Ok(open) => {
                    tracing::info!(
                        ms = started.elapsed().as_millis() as u64,
                        "another account is on the Mac's screen; keeping this one's display alive through Screen Sharing"
                    );
                    connection = Some(open);
                    failures = 0;
                    shared.set_link(Link::Open(Instant::now()));
                }
                Err(e) => {
                    let refused = e.is::<Refused>();
                    if refused {
                        // Trying again could lock the account.
                        refused_for = Some(arrivals);
                    }
                    let pause = world.retry[failures.min(world.retry.len() - 1)];
                    failures += 1;
                    not_before = Instant::now() + pause;
                    tracing::warn!(
                        retry = !refused,
                        "couldn't keep this account's display alive through Screen Sharing, so the picture may stand still: {e:#}"
                    );
                    shared.set_link(Link::Failed);
                }
            }
            // The client may have left in the meantime.
            continue;
        }

        let state = shared.lock();
        if state.client == client && state.arrivals == arrivals {
            // Nothing to look after without a client.
            if client == Client::None || (connection.is_none() && !wanted) {
                drop(shared.changed.wait(state));
            } else {
                drop(shared.changed.wait_timeout(state, LOOK.min(world.linger)));
            }
        }
    }
}

static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();

/// Starts the supervisor; the hook tells it about clients.
pub fn start(user: String, password: Arc<Zeroizing<String>>) -> Result<BackgroundSessionHook> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 5900));
    // Asking for the whole picture costs the Mac a second encoder. Kept as a
    // way out should one pixel turn out not to be enough on some macOS.
    let picture = if crate::config_bool::env("MACRDP_BACKGROUND_SESSION_FULL_PICTURE", false) {
        Picture::Full
    } else {
        Picture::Pixel {
            every: Duration::from_secs(1),
        }
    };
    let world = World {
        in_front: Box::new(crate::console::in_front),
        open: Box::new(move || {
            port_owner::check(address)?;
            Connection::open(address, &user, &password, picture)
        }),
        is_alive: Connection::is_alive,
        linger: LINGER,
        retry: &RETRY,
    };
    let shared = SHARED.get_or_init(Arc::default).clone();
    let hook = BackgroundSessionHook(shared.clone());
    std::thread::Builder::new()
        .name("background-session-supervisor".into())
        .spawn(move || supervise(&shared, &world))?;
    Ok(hook)
}

/// Before capture starts: waits for the display, if one is on its way. Returns
/// at once without `--background-session`, or with this account in front.
pub fn wait_until_ready(timeout: Duration) {
    if let Some(shared) = SHARED.get() {
        shared.wait(timeout, SETTLED[0], crate::console::in_front);
    }
}

/// Whether a capture that began at `started` may be stuck on a picture from
/// before this account's display was up, and has to be started again.
#[cfg(target_os = "macos")]
pub fn capture_is_stale(started: Instant) -> bool {
    SHARED.get().is_some_and(|shared| match shared.lock().link {
        Link::Open(since) => began_too_early(started, since, Instant::now()),
        _ => false,
    })
}

/// Tells the supervisor about clients that signed in, and that left.
pub struct BackgroundSessionHook(Arc<Shared>);

impl ConnectionHandler for BackgroundSessionHook {
    /// Ahead of the capture. Never for a client that didn't authenticate.
    fn on_authenticated(&mut self, success: bool, _reason: Option<&str>) {
        if success {
            self.0.arrived();
        }
    }

    /// Again, for a client that took over: it authenticated before the one it
    /// replaced was reported gone.
    fn on_connection_info(&mut self, _info: &ConnectionInfo) {
        self.0.arrived();
    }

    fn on_disconnected(
        &mut self,
        _peer: SocketAddr,
        _duration: Duration,
        _error: Option<&ServerError>,
    ) -> PostConnectionAction {
        self.0.left();
        PostConnectionAction::Continue
    }
}

#[cfg(test)]
mod tests;
