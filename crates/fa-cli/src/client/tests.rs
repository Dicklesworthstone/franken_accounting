//! Real socket regressions for fa-y9ug. The peer's watchdog also bounds a
//! broken client, so removing the request deadline fails instead of hanging
//! the test process forever. Every peer is joined before the test returns.

use super::*;
use crate::wire::{Op, PREFIX_BYTES, encode};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream as StdStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WATCHDOG: Duration = Duration::from_secs(3);
/// The deadline for a peer that receives the request and then stalls. It
/// also covers the connection, so it must outlast connecting on a loaded test
/// worker (100 ms did not) while staying well inside the peer's watchdog.
const STALLED_PEER_MS: u64 = 1_000;

fn socket() -> (PathBuf, UnixListener) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        // RCH's retained TMPDIR can exceed sockaddr_un's path limit before
        // this suffix is added. Only these Unix socket fixtures need a short
        // root; the request/response and watchdog assertions stay unchanged.
        let dir = PathBuf::from("/tmp").join(format!("fa-client-{}-{n}", std::process::id()));
        if std::fs::create_dir(&dir).is_ok() {
            let path = dir.join("fad.sock");
            let listener = UnixListener::bind(&path).expect("listen");
            return (path, listener);
        }
        assert!(n < 1_000, "cannot create socket directory");
    }
}

fn daemon(timeout_ms: u64) -> Daemon {
    let mut daemon = crate::verbs::registry().expect("registry").daemon.clone();
    daemon.request_timeout_ms = timeout_ms;
    daemon
}

fn request() -> Request {
    Request {
        op: Op::Run,
        argv: vec!["post".into(), "--intent".into(), "-".into()],
        cwd: None,
        stdin: Some(b"{\"idempotency_key\":\"original-key\"}".to_vec()),
        token: None,
        work_witness: false,
        files: None,
    }
}

fn accept(listener: &UnixListener) -> StdStream {
    listener.set_nonblocking(true).expect("accept bound");
    let expires = Instant::now() + WATCHDOG;
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < expires, "client never connected");
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("accept client: {error}"),
        }
    };
    stream.set_nonblocking(false).expect("blocking peer");
    stream.set_read_timeout(Some(WATCHDOG)).expect("read bound");
    stream
        .set_write_timeout(Some(WATCHDOG))
        .expect("write bound");
    stream
}

fn receive(stream: &mut StdStream, daemon: &Daemon) -> Request {
    let mut prefix = [0; PREFIX_BYTES];
    stream.read_exact(&mut prefix).expect("request prefix");
    let len = crate::wire::announced(prefix, daemon.max_frame_bytes).expect("request size");
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).expect("request payload");
    Request::from_json(&canonical(&bytes).expect("canonical"), daemon.protocol).expect("request")
}

#[test]
fn a_responding_peer_preserves_the_complete_response() {
    let (path, listener) = socket();
    let daemon = daemon(2_000);
    let request = request();
    let response = Response {
        op: request.op,
        exit: 6,
        stdout: "{\"event\":\"error\"}\n".into(),
        stderr: "a conflict, unchanged by the transport\n".into(),
    };
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut stream = accept(&listener);
            assert_eq!(receive(&mut stream, &daemon), request);
            let frame = encode(
                response.to_json(daemon.protocol).render().as_bytes(),
                daemon.max_frame_bytes,
            )
            .unwrap();
            stream.write_all(&frame).expect("respond");
        });
        let actual = call(&path, &request, &daemon).expect("response before deadline");
        assert_eq!(actual, response);
        peer.join().expect("joined peer");
    });
}

#[test]
fn a_peer_that_accepts_a_write_but_never_replies_times_out_without_resending() {
    let (path, listener) = socket();
    let daemon = daemon(STALLED_PEER_MS);
    let request = request();
    let (release, released) = mpsc::channel();
    std::thread::scope(|scope| {
        let peer_daemon = &daemon;
        let peer_request = &request;
        let peer = scope.spawn(move || {
            let mut stream = accept(&listener);
            assert_eq!(&receive(&mut stream, peer_daemon), peer_request);
            // The complete request reached the daemon: timeout must not imply
            // rollback or resend it under another idempotency key.
            let _ = released.recv_timeout(WATCHDOG);
            listener.set_nonblocking(true).unwrap();
            assert!(matches!(
                listener.accept(),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
        });
        let error = call(&path, &request, &daemon).expect_err("silent peer");
        let _ = release.send(());
        peer.join().expect("joined peer");
        assert!(
            matches!(
                error,
                ClientError::Timeout {
                    timeout_ms: STALLED_PEER_MS,
                    phase: Phase::ReceivingResponse
                }
            ),
            "{error}"
        );
        let (message, fix) = error.explained(Asked::Write, Path::new("/books/co"));
        let fix = fix.expect("a next step");
        assert!(message.contains("may already have committed"), "{message}");
        assert!(message.contains("unchanged request"), "{message}");
        assert!(message.contains("original key"), "{message}");
        assert!(fix.contains("unchanged request"), "{fix}");
        assert!(fix.contains("original key"), "{fix}");
        assert!(fix.contains("`fad status --book /books/co`"), "{fix}");
    });
}

/// Only a write can have an outcome to look up. Whoever asked for anything
/// else is not sent looking for one, and every answer names a next step.
#[test]
fn a_timed_out_read_is_not_told_that_it_may_have_committed() {
    let timeout = |phase| ClientError::Timeout {
        timeout_ms: 300_000,
        phase,
    };
    let spaced = Path::new("/books/my co");
    let reads = [Asked::Read, Asked::WholeBook];
    let others = [Asked::Status, Asked::Stop];
    for phase in [Phase::SendingRequest, Phase::ReceivingResponse] {
        for asked in reads.into_iter().chain(others) {
            let (message, fix) = timeout(phase).explained(asked, spaced);
            let fix = fix.unwrap_or_else(|| panic!("{asked:?} has no next step: {message}"));
            for text in [&message, &fix] {
                assert!(!text.contains("committed"), "{asked:?}: {text}");
                assert!(!text.contains("original key"), "{asked:?}: {text}");
            }
            assert!(message.contains("within 300000 ms"), "{asked:?}: {message}");
            assert_eq!(
                message.contains("it posted nothing"),
                reads.contains(&asked),
                "{asked:?}: {message}"
            );
            assert!(fix.contains("--book '/books/my co'"), "{asked:?}: {fix}");
        }
    }

    // A request that never left did nothing, whatever it asked for.
    for asked in reads.into_iter().chain(others).chain([Asked::Write]) {
        let (message, fix) = timeout(Phase::Connecting).explained(asked, spaced);
        assert!(message.contains("nothing was done"), "{asked:?}: {message}");
        assert!(!message.contains("committed"), "{asked:?}: {message}");
        assert!(fix.is_some(), "{asked:?}: {message}");
    }

    // An answer that broke off says no more about a write than none at all.
    let broken = ClientError::Frame(FrameError::Truncated {
        got: 0,
        expected: PREFIX_BYTES,
    });
    let (message, fix) = broken.explained(Asked::Write, spaced);
    assert!(message.contains("may already have committed"), "{message}");
    assert!(fix.is_some(), "{message}");
    let (message, _) = broken.explained(Asked::Read, spaced);
    assert!(!message.contains("committed"), "{message}");
}

/// Instead of the whole-book check that found no time to finish, its own
/// checks: the first one ready to run, and none of them left out.
#[test]
fn a_timed_out_whole_book_check_names_its_checks_one_by_one() {
    let error = ClientError::Timeout {
        timeout_ms: 300_000,
        phase: Phase::ReceivingResponse,
    };
    let (_, fix) = error.explained(Asked::WholeBook, Path::new("/books/co"));
    let fix = fix.expect("a next step");
    let reg = crate::verbs::registry().expect("registry");
    let first = crate::refusal_object::commands_in(reg, &fix)
        .into_iter()
        .next()
        .expect("a command to run");
    assert_eq!(
        first,
        ["verify", "projections", "--book", "/books/co", "--json"],
        "{fix}"
    );
    let verify = reg.verb("verify").expect("verify");
    for target in &verify.subcommands {
        // `close` and `export` take a year or an artifact of their own, and
        // `book` is the check that did not finish.
        let own = matches!(target.as_str(), "close" | "export" | "book");
        let named = fix
            .split(|c: char| !(c.is_ascii_lowercase() || c == '-'))
            .any(|word| word == target);
        assert!(named || own, "{target} is missing: {fix}");
    }
    assert!(!fix.contains("verify book"), "{fix}");
    assert!(
        fix.contains("`fa verify registers --functional --fiscal-year <year>`"),
        "{fix}"
    );
}

#[test]
fn a_partial_response_does_not_disable_the_absolute_deadline() {
    for prefix_only in [true, false] {
        let (path, listener) = socket();
        let daemon = daemon(STALLED_PEER_MS);
        let request = request();
        let (release, released) = mpsc::channel();
        std::thread::scope(|scope| {
            let peer_daemon = &daemon;
            let peer_request = &request;
            let peer = scope.spawn(move || {
                let mut stream = accept(&listener);
                assert_eq!(&receive(&mut stream, peer_daemon), peer_request);
                if prefix_only {
                    stream.write_all(&[0, 0]).unwrap();
                } else {
                    stream.write_all(&64u32.to_be_bytes()).unwrap();
                    stream.write_all(b"{\"event\":").unwrap();
                }
                let _ = released.recv_timeout(WATCHDOG);
            });
            let result = call(&path, &request, &daemon);
            let _ = release.send(());
            peer.join().expect("joined peer");
            assert!(
                matches!(
                    result,
                    Err(ClientError::Timeout {
                        phase: Phase::ReceivingResponse,
                        ..
                    })
                ),
                "prefix_only={prefix_only}: {result:?}"
            );
        });
    }
}

#[test]
fn a_peer_that_never_reads_the_request_cannot_block_the_sender_forever() {
    let (path, listener) = socket();
    let daemon = daemon(300);
    let mut request = request();
    // The worker's default send buffer can be 16 MiB: the old 4 MiB stdin
    // encoded to only 8 MiB and could finish sending without a peer read.
    // A 32 MiB hex payload forces backpressure while staying below the
    // registered 64 MiB frame bound. Keep the same deadline and exact phase.
    request.stdin = Some(vec![b'x'; 16 * 1024 * 1024]);
    assert!(32 * 1024 * 1024 + 1024 < daemon.max_frame_bytes);
    let (release, released) = mpsc::channel();
    std::thread::scope(|scope| {
        let peer = scope.spawn(move || {
            let _stream = accept(&listener);
            let _ = released.recv_timeout(WATCHDOG);
        });
        let result = call(&path, &request, &daemon);
        let _ = release.send(());
        peer.join().expect("joined peer");
        assert!(
            matches!(
                result,
                Err(ClientError::Timeout {
                    phase: Phase::SendingRequest,
                    ..
                })
            ),
            "{result:?}"
        );
    });
}

#[test]
fn disconnected_and_truncated_peers_keep_their_original_error_class() {
    let (path, listener) = socket();
    let daemon = daemon(2_000);
    let request = request();
    let result = call(&path.with_file_name("missing.sock"), &request, &daemon);
    assert!(matches!(result, Err(ClientError::Connect(_))), "{result:?}");
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut stream = accept(&listener);
            assert_eq!(receive(&mut stream, &daemon), request);
            stream.write_all(&[0, 0]).unwrap();
        });
        let result = call(&path, &request, &daemon);
        peer.join().expect("joined peer");
        assert!(
            matches!(
                result,
                Err(ClientError::Frame(FrameError::Truncated {
                    got: 2,
                    expected: PREFIX_BYTES
                }))
            ),
            "{result:?}"
        );
    });
}

#[test]
fn request_deadlines_reject_invalid_durations_and_release_timer_registrations() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    for timeout_ms in [0, u64::MAX] {
        assert!(matches!(
            Deadline::new(&cx, timeout_ms),
            Err(ClientError::Runtime(_))
        ));
    }
    let driver = cx.timer_driver().unwrap();
    let before = driver.pending_count();
    let mut deadline = Deadline::new(&cx, 60_000).unwrap();
    let mut task = Context::from_waker(std::task::Waker::noop());
    assert!(Pin::new(&mut deadline).poll(&mut task).is_pending());
    assert_eq!(driver.pending_count(), before + 1);
    drop(deadline);
    assert_eq!(driver.pending_count(), before);
}

#[test]
fn a_ready_result_cannot_hide_a_deadline_reached_during_its_poll() {
    use asupersync::time::{TimerDriver, VirtualClock};
    use std::sync::Arc;

    for nanos in [0, 999_999, 1_000_000, 1_000_001] {
        for success in [false, true] {
            for completed_phase in [
                Phase::Connecting,
                Phase::SendingRequest,
                Phase::ReceivingResponse,
            ] {
                let clock = Arc::new(VirtualClock::new());
                let driver =
                    TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(clock.clone())));
                let mut deadline = Deadline {
                    driver: driver.clone(),
                    at: Time::from_nanos(1_000_000),
                    handle: None,
                };
                let phase = Cell::new(Phase::Connecting);
                let mut operation = pin!(poll_fn(|_| {
                    phase.set(completed_phase);
                    clock.advance(nanos);
                    Poll::Ready(if success {
                        Ok(())
                    } else {
                        Err(ClientError::Frame(FrameError::Truncated {
                            got: 0,
                            expected: PREFIX_BYTES,
                        }))
                    })
                }));
                let mut task = Context::from_waker(std::task::Waker::noop());
                let result = deadline.poll_operation(&phase, 1, operation.as_mut(), &mut task);
                if nanos >= 1_000_000 {
                    assert!(
                        matches!(result, Poll::Ready(Err(ClientError::Timeout { timeout_ms: 1, phase })) if phase == completed_phase),
                        "{result:?}"
                    );
                } else if success {
                    assert!(matches!(result, Poll::Ready(Ok(()))), "{result:?}");
                } else {
                    assert!(
                        matches!(
                            result,
                            Poll::Ready(Err(ClientError::Frame(FrameError::Truncated {
                                got: 0,
                                expected: PREFIX_BYTES
                            })))
                        ),
                        "{result:?}"
                    );
                }
                drop(deadline);
                assert_eq!(driver.pending_count(), 0);
            }
        }
    }
}

#[test]
fn an_expired_deadline_does_not_poll_the_operation() {
    use asupersync::time::{TimerDriver, VirtualClock};
    use std::sync::Arc;

    let clock = Arc::new(VirtualClock::new());
    let driver = TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(clock.clone())));
    let mut deadline = Deadline {
        driver: driver.clone(),
        at: Time::from_nanos(1_000_000),
        handle: None,
    };
    clock.advance(1_000_000);
    let phase = Cell::new(Phase::Connecting);
    let polled = Cell::new(false);
    let mut operation = pin!(poll_fn(|_| {
        polled.set(true);
        Poll::Ready(Ok(()))
    }));
    let mut task = Context::from_waker(std::task::Waker::noop());
    let result = deadline.poll_operation(&phase, 1, operation.as_mut(), &mut task);
    assert!(
        matches!(
            result,
            Poll::Ready(Err(ClientError::Timeout {
                timeout_ms: 1,
                phase: Phase::Connecting
            }))
        ),
        "{result:?}"
    );
    assert!(!polled.get());
    drop(deadline);
    assert_eq!(driver.pending_count(), 0);
}
