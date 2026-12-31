use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::sign_in::PretendMac;
use super::*;

const QUICK: Picture = Picture::Pixel {
    every: Duration::from_millis(10),
};

fn until(what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < end, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Screen Sharing's side up to the sign-in; what was sent to sign in with.
fn serve_sign_in(stream: &mut TcpStream, accept: bool) -> (String, String) {
    let mac = PretendMac::new();
    stream.write_all(b"RFB 003.889\n").unwrap();
    stream.read_exact(&mut [0; 12]).unwrap();
    stream.write_all(&[2, 30, 33]).unwrap();
    let mut kind = [0];
    stream.read_exact(&mut kind).unwrap();
    assert_eq!(kind, [30]);
    let mut offer = mac.offer.generator.to_be_bytes().to_vec();
    offer.extend(128u16.to_be_bytes());
    offer.extend(&mac.offer.prime);
    offer.extend(&mac.offer.public);
    stream.write_all(&offer).unwrap();
    let mut answer = [0; 256];
    stream.read_exact(&mut answer).unwrap();
    if accept {
        stream.write_all(&[0; 4]).unwrap();
    } else {
        stream.write_all(b"\0\0\0\x01\0\0\0\x02no").unwrap();
    }
    mac.read(&answer)
}

#[test]
fn signs_in_keeps_asking_and_hangs_up() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let who = serve_sign_in(&mut stream, true);
        stream.read_exact(&mut [0; 1]).unwrap();
        let mut init = vec![0, 40, 0, 30];
        init.extend([0; 16]);
        init.extend(b"\0\0\0\x03Mac");
        stream.write_all(&init).unwrap();
        stream.read_exact(&mut [0; 20 + 4 + 12]).unwrap();
        let mut request = [0; 10];
        while stream.read_exact(&mut request).is_ok() {
            assert_eq!(request, [3, 0, 0, 0, 0, 0, 0, 1, 0, 1], "one pixel");
            // A beep, something copied, then a picture: a new size, a packed
            // area and a plain one.
            let mut reply = vec![2, 3, 0, 0, 0, 0, 0, 0, 2, b'h', b'i'];
            reply.extend([0, 0, 0, 3]);
            reply.extend([0, 0, 0, 0, 0, 50, 0, 60]);
            reply.extend((-223i32).to_be_bytes());
            reply.extend([0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 16, 0, 0, 0, 3, 7, 7, 7]);
            reply.extend([0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 9, 9, 9, 9]);
            if stream.write_all(&reply).is_err() {
                break;
            }
            count.fetch_add(1, Ordering::SeqCst);
        }
        who
    });
    let connection = Connection::open(address, "me", "secret", QUICK).unwrap();
    until("several requests", || asked.load(Ordering::SeqCst) > 3);
    assert!(connection.is_alive());
    drop(connection);
    assert_eq!(server.join().unwrap(), ("me".into(), "secret".into()));
}

#[test]
fn a_refusal_is_told_apart() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server =
        std::thread::spawn(move || serve_sign_in(&mut listener.accept().unwrap().0, false));
    let e = Connection::open(address, "me", "wrong", QUICK)
        .err()
        .unwrap();
    assert!(e.is::<Refused>(), "{e:#}");
    server.join().unwrap();
}

#[test]
fn notices_when_the_mac_hangs_up() {
    let (end, ended) = std::sync::mpsc::channel::<()>();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        serve_sign_in(&mut stream, true);
        let mut rest = vec![0, 1, 0, 1];
        rest.extend([0; 20]);
        rest.extend([0; 4]); // a picture without areas
        stream.write_all(&rest).unwrap();
        ended.recv().ok();
    });
    let connection = Connection::open(address, "me", "secret", QUICK).unwrap();
    assert!(connection.is_alive());
    end.send(()).unwrap();
    until("the end is noticed", || !connection.is_alive());
}

/// A pretend connection that counts itself.
struct Counted(Arc<Counts>);

#[derive(Default)]
struct Counts {
    tries: AtomicUsize,
    open: AtomicUsize,
    front: AtomicBool,
    fail: AtomicBool,
    refuse: AtomicBool,
    dead: AtomicBool,
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

fn supervised() -> (Arc<Shared>, Arc<Counts>) {
    let counts = Arc::new(Counts::default());
    let (front, tries) = (counts.clone(), counts.clone());
    let world = World {
        in_front: Box::new(move || front.front.load(Ordering::SeqCst)),
        open: Box::new(move || {
            tries.tries.fetch_add(1, Ordering::SeqCst);
            if tries.refuse.load(Ordering::SeqCst) {
                return Err(Refused::for_test().into());
            }
            anyhow::ensure!(!tries.fail.load(Ordering::SeqCst), "no");
            tries.dead.store(false, Ordering::SeqCst);
            tries.open.fetch_add(1, Ordering::SeqCst);
            Ok(Counted(tries.clone()))
        }),
        is_alive: |c: &Counted| !c.0.dead.load(Ordering::SeqCst),
        linger: Duration::from_millis(100),
        retry: const { &[Duration::from_millis(20)] },
    };
    let shared = Arc::new(Shared::default());
    let theirs = shared.clone();
    std::thread::spawn(move || supervise(&theirs, &world));
    (shared, counts)
}

fn open(counts: &Counts) -> usize {
    counts.open.load(Ordering::SeqCst)
}

#[test]
fn is_open_only_for_a_client_behind_another_account() {
    let (shared, counts) = supervised();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        counts.tries.load(Ordering::SeqCst),
        0,
        "nobody is connected"
    );

    shared.arrived();
    shared.wait(Duration::from_secs(5), Duration::ZERO, || false);
    assert_eq!(open(&counts), 1);

    // A take-over: the old client is reported gone after the new one signed in.
    shared.left();
    shared.arrived();
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!((open(&counts), counts.tries.load(Ordering::SeqCst)), (1, 1));

    counts.front.store(true, Ordering::SeqCst);
    until("closed in front", || open(&counts) == 0);
    counts.front.store(false, Ordering::SeqCst);
    until("opened again behind", || open(&counts) == 1);

    shared.left();
    until("closed after the client", || open(&counts) == 0);
}

#[test]
fn opens_again_after_an_end_or_a_failure() {
    let (shared, counts) = supervised();
    counts.fail.store(true, Ordering::SeqCst);
    shared.arrived();
    until("several tries", || counts.tries.load(Ordering::SeqCst) > 2);
    counts.fail.store(false, Ordering::SeqCst);
    until("open", || open(&counts) == 1);
    let tries = counts.tries.load(Ordering::SeqCst);
    counts.dead.store(true, Ordering::SeqCst);
    until("open again", || {
        counts.tries.load(Ordering::SeqCst) == tries + 1 && open(&counts) == 1
    });
}

#[test]
fn a_refused_password_is_tried_once_for_each_client() {
    let (shared, counts) = supervised();
    counts.refuse.store(true, Ordering::SeqCst);
    shared.arrived();
    // Doesn't hold up the capture either.
    shared.wait(Duration::from_secs(5), Duration::ZERO, || false);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(counts.tries.load(Ordering::SeqCst), 1);
    shared.left();
    shared.arrived();
    until("the next client", || {
        counts.tries.load(Ordering::SeqCst) == 2
    });
}

#[test]
fn capture_does_not_wait_without_need() {
    let shared = Shared::default();
    let started = Instant::now();
    shared.wait(Duration::from_secs(5), Duration::ZERO, || false);
    shared.arrived();
    shared.wait(Duration::from_secs(5), Duration::ZERO, || true);
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn capture_waits_for_the_display_to_settle() {
    let shared = Shared::default();
    shared.arrived();
    let started = Instant::now();
    shared.set_link(Link::Open(started));
    let settled = Duration::from_millis(200);
    shared.wait(Duration::from_secs(5), settled, || false);
    assert!((settled..Duration::from_secs(2)).contains(&started.elapsed()));
}

#[test]
fn an_early_capture_begins_again_at_each_mark() {
    let open = Instant::now() + Duration::from_secs(100);
    let at = |ms: i64| match u64::try_from(ms) {
        Ok(ms) => open + Duration::from_millis(ms),
        Err(_) => open - Duration::from_millis(ms.unsigned_abs()),
    };
    for (started, now, again) in [
        (-9000, 1000, false),
        (-9000, 1500, true),
        (100, 1600, true),
        (1600, 4900, false),
        (1600, 5000, true),
        (5100, 90_000, false),
    ] {
        assert_eq!(
            began_too_early(at(started), open, at(now)),
            again,
            "{started} {now}"
        );
    }
}

#[tokio::test]
async fn what_is_being_made_survives_dropped_futures() {
    struct Made(Arc<AtomicUsize>);
    impl Drop for Made {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let dropped = Arc::new(AtomicUsize::new(0));
    let make = |ms| {
        let made = Made(dropped.clone());
        Making::start(async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(made)
        })
    };
    let mut making = make(100);
    assert!(making.take().is_none());
    let mut rounds = 0;
    let made = loop {
        // A round of the server's loop, cut short.
        let round = tokio::time::sleep(Duration::from_secs(60));
        let _ = tokio::time::timeout(Duration::from_millis(5), round).await;
        rounds += 1;
        if let Some(made) = making.take() {
            break made.unwrap();
        }
    };
    assert!(rounds > 1);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    drop(made);

    // The client leaves before it's done, or before it's taken.
    drop(make(20));
    let unread = make(0);
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(unread);
    assert_eq!(dropped.load(Ordering::SeqCst), 3);

    let mut failing = Making::<()>::start(async { anyhow::bail!("no") });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(failing.take().unwrap().is_err());
}
