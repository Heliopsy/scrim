// SPDX-License-Identifier: AGPL-3.0-only

//! What each live `scrim run` session chose at mint (`Snapshot.sessions`): the chained upstream
//! its provider requests take, and the provider credentials put in place of its placeholders
//! (llm-proxy spec, "Per-session chain" and "Provider credentials by reference").
//!
//! A request gets its session's chain only when it proves it holds the session's token, checked
//! as for redaction scopes ([`crate::scopes`]) against the token of that id among the values of
//! store [`SESSION_STORE`]; a bare session id, another session's token or no session takes the
//! route's chain. The choice comes from the control plane, which fixed it when `scrim run`
//! minted the session: nothing the agent sends changes it.
//!
//! The credential placeholders are derived from the same tokens
//! ([`scrim_llm::credential::placeholder`]); only the sessions listed here, which the control
//! plane lists while they are live, get one.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use scrim_llm::credential::{Credentials, Kind};
use scrim_llm::{ChainChoice, ChainConfig, OnUnavailable};
use scrim_proto::v1;
use scrim_toolproxy::{SessionVerifier, parse_session_token};

use crate::identity::Identity;
use crate::scopes::{SESSION_REF, SESSION_STORE};
use crate::snapshot::Rejected;

struct Session {
    verifier: SessionVerifier,
    chain: ChainChoice,
}

/// The live sessions of one snapshot, by id.
#[derive(Default)]
pub struct Sessions {
    by_session: HashMap<String, Session>,
}

impl fmt::Debug for Sessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sessions")
            .field("sessions", &self.by_session.len())
            .finish()
    }
}

/// The live sessions of `snap` and the provider credentials of its routes, with a placeholder
/// for each of those sessions. A session without a token among the values is left out; a chain
/// URL that is not an absolute http or https URL, an unknown credential kind, or a credential on
/// a route that authenticates itself rejects the snapshot.
pub fn build(snap: &v1::Snapshot) -> Result<(Sessions, Option<Arc<Credentials>>), Rejected> {
    let invalid = |why: String| Rejected::Invalid(why);
    let mut tokens: HashMap<String, (SessionVerifier, &[u8])> = HashMap::new();
    if !snap.sessions.is_empty() {
        for v in &snap.values {
            if v.store == SESSION_STORE
                && v.r#ref == SESSION_REF
                && let Some((id, ver)) = parse_session_token(&v.value)
            {
                tokens.insert(id, (ver, v.value.trim_ascii()));
            }
        }
    }
    let mut out = Sessions::default();
    let mut live: Vec<&[u8]> = Vec::new();
    for s in &snap.sessions {
        let Some((ver, tok)) = tokens.get(&s.session_id) else {
            continue;
        };
        let chain = match &s.chain {
            _ if s.no_chain => ChainChoice::Direct,
            Some(c) if !c.url.is_empty() => {
                let cfg = ChainConfig {
                    url: c.url.clone(),
                    on_unavailable: if c.direct_on_unavailable {
                        OnUnavailable::Direct
                    } else {
                        OnUnavailable::Fail
                    },
                };
                let via = scrim_llm::route::session_chain(&s.session_id, cfg)
                    .map_err(|e| invalid(format!("sessions: {e}")))?;
                ChainChoice::Via(Arc::new(via))
            }
            _ => ChainChoice::Route,
        };
        live.push(tok);
        out.by_session.insert(
            s.session_id.clone(),
            Session {
                verifier: ver.clone(),
                chain,
            },
        );
    }

    let mut creds = Credentials::new();
    for r in &snap.routes {
        if r.credentials.is_empty() {
            continue;
        }
        if r.auth.is_some() {
            return Err(invalid(format!(
                "route {}: a route that authenticates itself has no credentials",
                r.name
            )));
        }
        for c in &r.credentials {
            let kind = Kind::parse(&c.kind).ok_or_else(|| {
                invalid(format!(
                    "route {}: unknown credential kind {:?}",
                    r.name, c.kind
                ))
            })?;
            if c.value_ref.is_empty() {
                return Err(invalid(format!(
                    "route {}: credential {} names no reference",
                    r.name, c.kind
                )));
            }
            // The first entry for a reference is its current value, as for route auth.
            let value = snap
                .values
                .iter()
                .find(|v| v.r#ref == c.value_ref && !v.value.is_empty())
                .map(|v| scrim_llm::SecretValue::new(v.value.clone()));
            creds.add(&r.name, kind, &c.value_ref, value, live.iter().copied());
        }
    }
    let creds = (!creds.is_empty()).then(|| Arc::new(creds));
    Ok((out, creds))
}

impl Sessions {
    /// The chain of the session `who` proved it holds the token of, else the route's.
    pub fn chain_for(&self, who: &Identity) -> ChainChoice {
        let (Some(id), Some(ver)) = (who.session.as_deref(), who.verifier.as_ref()) else {
            return ChainChoice::Route;
        };
        match self.by_session.get(id) {
            Some(s) if same(s.verifier.as_bytes(), ver.as_bytes()) => s.chain.clone(),
            _ => ChainChoice::Route,
        }
    }

    /// The live session `who` proved it holds the token of, if any: what lets a response restore
    /// that session's own project values (redaction spec "Project value restore scope"). A bare
    /// session id, another session's token or a session the snapshot does not list proves none.
    pub fn proven(&self, who: &Identity) -> Option<String> {
        let (Some(id), Some(ver)) = (who.session.as_deref(), who.verifier.as_ref()) else {
            return None;
        };
        let s = self.by_session.get(id)?;
        same(s.verifier.as_bytes(), ver.as_bytes()).then(|| id.to_owned())
    }

    /// How many live sessions the snapshot lists.
    pub fn len(&self) -> usize {
        self.by_session.len()
    }

    /// Whether the snapshot lists no live session.
    pub fn is_empty(&self) -> bool {
        self.by_session.is_empty()
    }
}

/// Constant-time equality of two verifiers.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use scrim_llm::credential::placeholder;

    /// A random session id: neither ids nor tokens are literals, so no test key is one.
    fn new_id() -> String {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).unwrap();
        b.iter().map(|x| char::from(b'a' + x % 26)).collect()
    }

    fn token(id: &str) -> String {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).unwrap();
        let secret: String = b
            .iter()
            .flat_map(|x| [b'a' + (x >> 4), b'A' + (x & 15)])
            .take(43)
            .map(char::from)
            .collect();
        format!("scrim_st_{id}_{secret}")
    }

    fn value(v: &[u8], store: &str, reference: &str) -> v1::ValueEntry {
        let mut e = v1::ValueEntry::default();
        e.r#ref = reference.into();
        e.store = store.into();
        e.slug = "x".into();
        e.value = v.to_vec();
        e
    }

    fn caller(tok: &str) -> Identity {
        let mut h = http::HeaderMap::new();
        h.insert(scrim_llm::SESSION_HEADER, tok.parse().unwrap());
        Identity::of_llm(&h, &http::Extensions::new())
    }

    fn route(credentials: Vec<v1::RouteCredential>) -> v1::Route {
        v1::Route {
            name: "anthropic".into(),
            provider: "anthropic".into(),
            upstream: "https://api.anthropic.test".into(),
            path_prefix: "/anthropic".into(),
            credentials,
            ..Default::default()
        }
    }

    const REAL: &[u8] = b"runtime-provider-credential-for-tests";

    #[test]
    fn sessions_take_their_chain_only_with_their_token_and_get_credentials_while_live() {
        let ids = [new_id(), new_id(), new_id()];
        let toks: Vec<String> = ids.iter().map(|i| token(i)).collect();
        let unlisted = token(&new_id());
        let planted_id = new_id();
        let planted = token(&planted_id);
        let mut snap = v1::Snapshot::default();
        for t in toks.iter().chain([&unlisted]) {
            snap.values
                .push(value(t.as_bytes(), SESSION_STORE, SESSION_REF));
        }
        snap.values
            .push(value(planted.as_bytes(), "bao", "bao://kv/inbox#t"));
        snap.values.push(value(
            REAL,
            "scrim-config",
            "scrim-config://proxy.credential.anthropic-oauth",
        ));
        snap.sessions = vec![
            v1::SessionRoute {
                session_id: ids[0].clone(),
                no_chain: true,
                chain: None,
            },
            v1::SessionRoute {
                session_id: ids[1].clone(),
                no_chain: false,
                chain: Some(v1::RouteChain {
                    url: "http://127.0.0.1:8787".into(),
                    direct_on_unavailable: false,
                }),
            },
            v1::SessionRoute {
                session_id: ids[2].clone(),
                ..Default::default()
            },
            v1::SessionRoute {
                session_id: planted_id,
                no_chain: true,
                chain: None,
            },
        ];
        snap.routes = vec![route(vec![v1::RouteCredential {
            kind: "anthropic-oauth".into(),
            value_ref: "scrim-config://proxy.credential.anthropic-oauth".into(),
        }])];
        let (sessions, creds) = build(&snap).unwrap();
        assert_eq!(sessions.len(), 3, "the planted token is no session");

        assert!(matches!(
            sessions.chain_for(&caller(&toks[0])),
            ChainChoice::Direct
        ));
        match sessions.chain_for(&caller(&toks[1])) {
            ChainChoice::Via(c) => assert_eq!(c.0.url, "http://127.0.0.1:8787"),
            other => panic!("{other:?}"),
        }
        let forged = token(&ids[0]);
        for (what, who) in [
            ("default", caller(&toks[2])),
            ("bare id", caller(&ids[0])),
            ("forged secret", caller(&forged)),
            ("planted", caller(&planted)),
            ("unlisted", caller(&unlisted)),
            ("anonymous", Identity::default()),
        ] {
            assert!(
                matches!(sessions.chain_for(&who), ChainChoice::Route),
                "{what}"
            );
            if what != "default" {
                assert_eq!(sessions.proven(&who), None, "{what}");
            }
        }
        // Only a live session's own token proves it (project value restore).
        for (id, tok) in ids.iter().zip(&toks) {
            assert_eq!(sessions.proven(&caller(tok)).as_deref(), Some(id.as_str()));
        }

        let creds = creds.unwrap();
        let header = |tok: &str| {
            let mut h = http::HeaderMap::new();
            let v = format!(
                "Bearer {}",
                placeholder(tok.as_bytes(), Kind::AnthropicOauth)
            );
            h.insert(http::header::AUTHORIZATION, v.parse().unwrap());
            h
        };
        for t in &toks {
            let mut h = header(t);
            creds.apply("anthropic", &mut h).unwrap();
            assert_eq!(h["authorization"].as_bytes(), [b"Bearer ", REAL].concat());
        }
        for t in [&unlisted, &planted] {
            let mut h = header(t);
            let before = h.clone();
            creds.apply("anthropic", &mut h).unwrap();
            assert_eq!(h, before, "not a live session");
        }
    }

    #[test]
    fn missing_values_and_bad_entries() {
        let id = new_id();
        let t = token(&id);
        let mut snap = v1::Snapshot::default();
        snap.values
            .push(value(t.as_bytes(), SESSION_STORE, SESSION_REF));
        snap.sessions = vec![v1::SessionRoute {
            session_id: id,
            ..Default::default()
        }];
        snap.routes = vec![route(vec![v1::RouteCredential {
            kind: "anthropic-api-key".into(),
            value_ref: "scrim-config://missing".into(),
        }])];
        let (_, creds) = build(&snap).unwrap();
        let mut h = http::HeaderMap::new();
        h.insert(
            "x-api-key",
            placeholder(t.as_bytes(), Kind::AnthropicApiKey)
                .parse()
                .unwrap(),
        );
        let r = creds.unwrap().check("anthropic", &h).unwrap_err();
        assert!(r.detail.contains("scrim-config://missing"));

        let mut bad = snap.clone();
        bad.routes[0].credentials[0].kind = "carrier-pigeon".into();
        assert!(build(&bad).is_err());
        let mut bad = snap.clone();
        bad.routes[0].auth = Some(v1::RouteAuth::default());
        assert!(build(&bad).is_err());
        let mut bad = snap;
        bad.sessions[0].chain = Some(v1::RouteChain {
            url: "ftp://nope".into(),
            direct_on_unavailable: false,
        });
        assert!(build(&bad).is_err());
    }
}
