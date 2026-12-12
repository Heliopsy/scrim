//! Egress of watched session values: found in every location of a request, passed toward the
//! value's bound hosts, decided toward any other host, refused as `egress_denied`.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs,
    unreachable_pub
)]

mod common;

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use common::*;
use http::StatusCode;
use scrim_toolproxy::*;

const HOSTS: &[&str] = &["db.acme.test", "paste.test", "ok.test"];

/// A value generated per run, as the tests of this crate do.
fn session_value() -> String {
    use std::hash::{BuildHasher as _, Hasher as _};
    let n = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    format!("pg-{n:016x}-pw")
}

/// Finds the value raw and base64 encoded; denies `paste.test`, allows everything else.
struct FakeEgress {
    value: Vec<u8>,
    watched: Arc<WatchedValue>,
    asked: Mutex<Vec<String>>,
}

impl FakeEgress {
    fn new(value: &str, bound: &str) -> Self {
        Self {
            value: value.as_bytes().to_vec(),
            watched: Arc::new(WatchedValue {
                id: 7,
                reference: "project://app/.env#PGPASSWORD".into(),
                hosts: vec![HostPattern::parse(bound).unwrap()],
            }),
            asked: Mutex::new(Vec::new()),
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

impl Egress for FakeEgress {
    fn scan(&self, bytes: &[u8]) -> Result<Vec<Arc<WatchedValue>>, String> {
        let b64 = STANDARD.encode(&self.value);
        Ok(
            if contains(bytes, &self.value) || contains(bytes, b64.as_bytes()) {
                vec![self.watched.clone()]
            } else {
                Vec::new()
            },
        )
    }

    fn hold(&self) -> usize {
        self.value.len() * 2
    }

    fn decide<'a>(
        &'a self,
        req: &'a EgressRequest,
        _extensions: &'a http::Extensions,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = InjectionDecision> + Send + 'a>> {
        self.asked
            .lock()
            .unwrap()
            .push(req.destination.host.clone());
        Box::pin(async move {
            if req.destination.host == "paste.test" {
                InjectionDecision::Deny(Denial {
                    reason: "refused by alice".into(),
                    approval_id: Some("apr_paste7".into()),
                    hint: Some("do not send PGPASSWORD to paste.test; ask alice first".into()),
                })
            } else {
                InjectionDecision::Allow
            }
        })
    }
}

struct World {
    proxy: Proxy,
    up: Upstream,
    client: Client,
    egress: Arc<FakeEgress>,
    value: String,
}

async fn world(settings: ToolProxySettings) -> World {
    let ca = UpstreamCa::new();
    let up = tls_upstream(&ca, HOSTS, echo_handler()).await;
    let mut opts = ProxyOptions {
        settings,
        ..Default::default()
    };
    opts.roots.push(ca.der());
    for h in HOSTS {
        opts.hosts.push(((*h).to_owned(), up.addr));
    }
    let proxy = start_proxy(opts).await;
    let value = session_value();
    let egress = Arc::new(FakeEgress::new(
        &value,
        &format!("db.acme.test:{}", up.port()),
    ));
    let mut snap = snapshot("credentials: []\n", &[]);
    snap.egress = Some(egress.clone());
    proxy.proxy.apply(snap).unwrap();
    let client = Client::new(&proxy);
    World {
        proxy,
        up,
        client,
        egress,
        value,
    }
}

impl World {
    async fn send(
        &self,
        host: &str,
        path: &str,
        headers: &[(&str, String)],
        payload: impl Into<Bytes>,
    ) -> Got {
        let mut b = req("POST", host, self.up.port(), path);
        for (k, v) in headers {
            b = b.header(*k, v.as_str());
        }
        self.client
            .send(host, self.up.port(), b.body(body(payload)).unwrap())
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_watched_value_is_refused_in_every_location_toward_a_denied_host() {
    let w = world(ToolProxySettings::default()).await;
    let v = w.value.clone();
    let basic = STANDARD.encode(format!("app:{v}"));
    let cases: Vec<(String, Vec<(&str, String)>, String)> = vec![
        (format!("/u/{v}"), vec![], String::new()),
        (format!("/q?p={v}"), vec![], String::new()),
        ("/h".into(), vec![("x-token", v.clone())], String::new()),
        (
            "/b".into(),
            vec![("authorization", format!("Basic {basic}"))],
            String::new(),
        ),
        ("/body".into(), vec![], format!("{{\"password\":\"{v}\"}}")),
        ("/b64".into(), vec![], STANDARD.encode(&v)),
    ];
    for (path, headers, payload) in cases {
        let got = w.send("paste.test", &path, &headers, payload).await;
        assert_eq!(got.status, StatusCode::FORBIDDEN, "{path}: {}", got.text());
        assert_eq!(got.error_code().as_deref(), Some("egress_denied"), "{path}");
        assert!(got.text().contains("PGPASSWORD"), "{}", got.text());
        assert!(
            !got.text().contains(&v),
            "a refusal never carries the value"
        );
        let j: serde_json::Value = serde_json::from_str(&got.text()).unwrap();
        assert_eq!(j["error"]["approval_id"], "apr_paste7", "{j}");
        assert_eq!(
            j["error"]["hint"],
            "do not send PGPASSWORD to paste.test; ask alice first"
        );
        let message = j["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("refused by alice (approval apr_paste7); nothing was sent"),
            "{message}"
        );
    }
    assert!(w.up.seen().is_empty(), "nothing may reach the upstream");
    let texts = audit_texts(&w.proxy);
    assert!(texts.iter().all(|t| !t.contains(&v)), "{texts:?}");
    assert!(w.proxy.audit.events().iter().any(|e| matches!(
        e,
        AuditEvent::RequestRefused {
            code: ErrorCode::EgressDenied,
            ..
        }
    )));
}

#[tokio::test]
async fn bound_hosts_pass_without_a_decision_and_others_are_decided() {
    let w = world(ToolProxySettings::default()).await;
    let v = w.value.clone();
    let got = w
        .send("db.acme.test", "/login", &[], format!("password={v}"))
        .await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.text());
    assert!(w.egress.asked.lock().unwrap().is_empty());

    let got = w
        .send("ok.test", "/login", &[], format!("password={v}"))
        .await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.text());
    assert_eq!(*w.egress.asked.lock().unwrap(), ["ok.test"]);
    assert_eq!(w.up.seen().len(), 2);

    // A request without the value is not decided.
    let got = w.send("paste.test", "/clean", &[], "nothing here").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(w.egress.asked.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_streamed_body_carrying_the_value_is_cut_off() {
    let w = world(ToolProxySettings {
        max_buffered_body: 1024,
        ..Default::default()
    })
    .await;
    let big = "a".repeat(4000);
    let got = w.send("paste.test", "/big", &[], big.clone()).await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(w.up.seen()[0].body.len(), 4000);

    let v = w.value.clone();
    let r = req("POST", "paste.test", w.up.port(), "/big")
        .body(body(format!("{big}{v}{big}")))
        .unwrap();
    let res = w.client.send("paste.test", w.up.port(), r).await;
    if let Ok(g) = res {
        assert_ne!(g.status, StatusCode::OK, "{}", g.text());
    }
    assert!(
        w.up.seen()
            .iter()
            .all(|s| !String::from_utf8_lossy(&s.body).contains(&v)),
        "the value never reaches the upstream"
    );
}
