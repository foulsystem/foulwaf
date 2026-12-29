// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `crowdsec` source: what it makes of the events of its thread; and a LAPI in this process, for the tests of a
//! running agent (D28).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use foulwaf_crowdsec::{Answer, Failure};
use metrics::with_local_recorder;
use tracing_subscriber::fmt::format::FmtSpan;

use super::*;
use crate::testlog::{Log, ask_every_subscriber};
use crate::testmetrics::Recorded;

/// What the LAPI does with a pull.
pub(crate) enum Reply {
    Answer(String),
    /// Waits to be told, then does as [`Answer`](Self::Answer).
    Gated(Receiver<()>, String),
}

/// A LAPI that gives each pull the next reply, and refuses the connection once it has none left.
pub(crate) struct Server {
    pub(crate) url: String,
    /// The head of each request.
    pub(crate) requests: Receiver<String>,
}

impl Server {
    pub(crate) fn start(replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (heard, requests) = mpsc::channel();
        thread::spawn(move || {
            for reply in replies {
                let (stream, _) = listener.accept().unwrap();
                // A client that leaves early is what some tests are about.
                let _ = serve(stream, reply, &heard);
            }
        });
        Self { url, requests }
    }
}

fn serve(mut stream: TcpStream, reply: Reply, heard: &Sender<String>) -> io::Result<()> {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        request.extend(byte);
    }
    let _ = heard.send(String::from_utf8(request).unwrap());
    let body = match reply {
        Reply::Answer(body) => body,
        Reply::Gated(gate, body) => {
            let _ = gate.recv();
            body
        }
    };
    let length = body.len();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}"
    )
}

/// The body whose bans are `(id, value, time left)`, and whose deletions are `deleted`.
pub(crate) fn body(new: &[(u64, &str, &str)], deleted: &[u64]) -> String {
    let new: Vec<_> = new
        .iter()
        .map(|(id, value, left)| {
            format!(
                r#"{{"id":{id},"type":"ban","scope":"Range","value":"{value}","duration":"{left}","origin":"cscli"}}"#
            )
        })
        .collect();
    let deleted: Vec<_> = deleted
        .iter()
        .map(|id| format!(r#"{{"id":{id}}}"#))
        .collect();
    format!(
        r#"{{"new":[{}],"deleted":[{}]}}"#,
        new.join(","),
        deleted.join(",")
    )
}

fn lapi(url: &str) -> Lapi {
    let source = Source::new(url.to_owned(), Some("key".to_owned()), None, None).unwrap();
    let read = |_: &Path| Ok(b"s3cret".to_vec());
    source
        .load(MinPrefix::default(), Path::new("/"), &read)
        .unwrap()
}

/// The metrics and the logs name a source by its URL as written.
#[test]
fn a_url_spelled_otherwise_is_another_source() {
    assert!(lapi("http://lapi").is_same(&lapi("http://lapi")));
    assert!(!lapi("http://lapi").is_same(&lapi("http://lapi/")));
}

/// The listener of a source of the list `l`, and the bans it fills.
fn listener() -> (Listener, Arc<Bans>) {
    let lapi = lapi("http://lapi");
    let listener = Listener::new(&"l".into(), &lapi, &Arc::default());
    (listener, lapi.bans)
}

fn pull(kind: Kind) -> Pull {
    Pull {
        kind,
        bytes: 100,
        took: Duration::from_millis(3),
    }
}

/// Records and logs what `listener` does with a startup pull that gives `body`, as the thread tells it.
fn answered(listener: &mut Listener, store: &mut Store, kind: Kind, body: &str, failures: u32) {
    listener.hear(Event::Pulling);
    let answer = Answer::read(body.as_bytes(), MinPrefix::default()).unwrap();
    let changes = match kind {
        Kind::Startup => store.replace(answer, Instant::now()),
        Kind::Delta => store.apply(answer, Instant::now()).unwrap(),
    };
    if changes != Changes::default() {
        listener.hear(Event::Changed {
            changes,
            bans: store,
        });
    }
    let ignored = [(("captcha".into(), "Ip".into()), 2)].into();
    listener.hear(Event::Pulled {
        pull: pull(kind),
        ignored: &ignored,
        bans: store,
        failures,
    });
}

#[test]
fn each_event_is_recorded_under_its_name_and_labels() {
    let (mut listener, bans) = listener();
    let mut store = Store::default();
    let recorded = Recorded::default();
    let failed = |pull| Event::Failed {
        pull,
        failure: Failure::Status(403),
        failures: 4,
        retry_in: Duration::from_secs(10),
    };
    let status = || {
        (
            bans.synced.load(Ordering::Relaxed),
            bans.failures.load(Ordering::Relaxed),
            bans.last_success.load(Ordering::Relaxed) > 1_700_000_000,
        )
    };
    with_local_recorder(&recorded, || {
        listener.hear(Event::Pulling);
        listener.hear(failed(Some(pull(Kind::Startup))));
        assert_eq!(status(), (false, 4, false));
        let two = body(&[(1, "192.0.2.1", "4h"), (2, "192.0.2.0/30", "4h")], &[]);
        answered(&mut listener, &mut store, Kind::Startup, &two, 4);
        assert_eq!(status(), (true, 0, true));
        answered(&mut listener, &mut store, Kind::Delta, &body(&[], &[1]), 0);
        // The end of bans between two pulls panicked: no fetch.
        listener.hear(failed(None));
        assert_eq!(status(), (false, 4, true));
        listener.hear(Event::Changed {
            changes: Changes {
                expired: 1,
                ..Changes::default()
            },
            bans: &store,
        });
    });
    assert!(bans.contains("192.0.2.3".parse().unwrap()));
    assert_eq!(bans.origins(), [(SharedString::from("cscli"), 1)].into());
    let recorded: Vec<_> = recorded
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|(series, value)| format!("{series} {value}"))
        .collect();
    assert_eq!(
        recorded,
        [
            "foulwaf_crowdsec_changes_total{list=l,change=deleted} 1",
            "foulwaf_crowdsec_changes_total{list=l,change=expired} 1",
            "foulwaf_crowdsec_changes_total{list=l,change=new} 2",
            "foulwaf_crowdsec_ignored_total{list=l,type=captcha,scope=Ip} 4",
            "foulwaf_crowdsec_startup_pulls_total{list=l} 2",
            "foulwaf_list_build_seconds{list=l} 3",
            "foulwaf_list_fetch_bytes_total{list=l,source=http://lapi} 300",
            "foulwaf_list_fetch_seconds{list=l,source=http://lapi} 3",
            "foulwaf_list_fetch_total{list=l,source=http://lapi,result=ok} 2",
            "foulwaf_list_fetch_total{list=l,source=http://lapi,result=status} 1",
        ]
    );
}

/// A pull of the source as it was may end after the reload that changes it, and before the first pull of the new one.
#[test]
fn the_first_pull_alone_takes_back_what_an_older_one_said() {
    let (mut listener, bans) = listener();
    for still_synced in [false, true] {
        bans.synced.store(true, Ordering::Relaxed);
        listener.hear(Event::Pulling);
        assert_eq!(bans.synced.load(Ordering::Relaxed), still_synced);
    }
}

/// The lines of `log` that hold `what`.
fn lines(log: &Log, what: &str) -> Vec<String> {
    let text = log.text();
    let found = text.lines().filter(|line| line.contains(what));
    found.map(str::to_owned).collect()
}

#[test]
fn a_pull_is_a_span_and_its_line_says_how_it_ended() {
    ask_every_subscriber();
    let log = Log::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_span_events(FmtSpan::CLOSE)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let (mut listener, _) = listener();
        let mut store = Store::default();
        listener.hear(Event::Pulling);
        listener.hear(Event::Failed {
            pull: Some(pull(Kind::Startup)),
            failure: Failure::Status(403),
            failures: 3,
            retry_in: Duration::from_secs(10),
        });
        let one = body(&[(1, "192.0.2.1", "4h")], &[]);
        answered(&mut listener, &mut store, Kind::Startup, &one, 3);
        answered(&mut listener, &mut store, Kind::Delta, &body(&[], &[]), 0);
        answered(&mut listener, &mut store, Kind::Delta, &body(&[], &[1]), 0);
        // Of no pull.
        listener.hear(Event::Changed {
            changes: Changes::default(),
            bans: &store,
        });
    });
    let only = |what: &str| {
        let found = lines(&log, what);
        assert_eq!(found.len(), 1, "{what}: {}", log.text());
        found.concat()
    };
    let failed = only("WARN");
    for part in [
        "cannot pull the bans of a list",
        "list=l source=http://lapi",
        "reason=the LAPI answered with status 403",
        "failures=3 retry_in=10s",
    ] {
        assert!(failed.contains(part), "{failed}");
    }
    assert!(only("pulled again").contains(" INFO "));
    let startup = only("all the bans of a list were pulled");
    assert!(
        startup.contains(" INFO ") && startup.contains("bans=1 ignored=2 bytes=100 took=3ms"),
        "{startup}"
    );
    let changed = only("the bans of a list changed");
    assert!(
        changed.contains("DEBUG") && changed.contains("deleted: 1"),
        "{changed}"
    );
    let closed = lines(&log, "close");
    let fetches = closed.iter().filter(|line| !line.contains("list_build"));
    assert_eq!(fetches.count(), 4, "{closed:?}");
    let builds: Vec<_> = lines(&log, "list_build");
    assert_eq!(builds.len(), 2, "{builds:?}");
    assert!(builds.iter().all(|line| line.contains("list_fetch{")));
    let error = "error=the LAPI answered with status 403";
    assert!(closed[0].contains(error) && !closed[1].contains(error));
}

#[test]
fn a_label_keeps_32_values() {
    let (mut listener, bans) = listener();
    let new: Vec<_> = (0..40)
        .map(|n| {
            format!(
                r#"{{"id":{n},"type":"ban","scope":"Ip","value":"192.0.2.{n}","duration":"4h","origin":"o{n}"}}"#
            )
        })
        .collect();
    let many = format!(r#"{{"new":[{}]}}"#, new.join(","));
    let mut store = Store::default();
    let answer = Answer::read(many.as_bytes(), MinPrefix::default()).unwrap();
    let changes = store.replace(answer, Instant::now());
    let event = |store| Event::Changed {
        changes,
        bans: store,
    };
    listener.hear(event(&store));
    let origins = bans.origins();
    assert_eq!((origins.len(), origins["other"]), (33, 8));
    assert_eq!(origins.values().sum::<u32>(), 40);
    // Those that were seen first keep their label.
    listener.hear(event(&store));
    assert_eq!(bans.origins(), origins);

    let recorded = Recorded::default();
    let ignored = (0..40)
        .map(|n| ((format!("t{n:02}").into(), format!("s{n:02}").into()), 1))
        .collect();
    with_local_recorder(&recorded, || {
        listener.hear(Event::Pulled {
            pull: pull(Kind::Delta),
            ignored: &ignored,
            bans: &store,
            failures: 0,
        });
    });
    let ignored = |kind: &str, scope: &str| {
        recorded.get(&format!(
            "foulwaf_crowdsec_ignored_total{{list=l,type={kind},scope={scope}}}"
        ))
    };
    assert_eq!(ignored("t31", "s31"), Some(1.0));
    assert_eq!(ignored("t32", "s32"), None);
    assert_eq!(ignored("other", "other"), Some(8.0));
}
