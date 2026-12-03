// SPDX-License-Identifier: AGPL-3.0-only

//! Provider credentials scrim holds for agents (llm-proxy spec, "Provider credentials by
//! reference").
//!
//! An agent started by `scrim run` gets a placeholder in place of its provider key: a string of
//! the key's shape derived from its session token ([`placeholder`]), so it reveals nothing about
//! the token and works only while the session is live. When a request on a route carries a live
//! session's placeholder for one of the route's credentials, in that credential's header, the
//! proxy sends the credential's value there instead, on the copy of the request that leaves for
//! the route's upstream or chain. Every other value of the header, the agent's own key included,
//! passes through unchanged.
//!
//! The value is never in the agent's environment or files, and it is in the redaction set like
//! every value of the snapshot, so a model that sees it in a body gets a placeholder.

use std::collections::{HashMap, HashSet};
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::audit::RefusalReason;
use crate::engine::SecretValue;
use crate::error::Refusal;

/// What a credential is, which fixes its placeholder's shape and the header it travels in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// An Anthropic API key, sent as `x-api-key`.
    AnthropicApiKey,
    /// A Claude OAuth token (`claude setup-token`), sent as `Authorization: Bearer`.
    AnthropicOauth,
    /// An `OpenAI` API key, sent as `Authorization: Bearer`.
    OpenaiApiKey,
    /// A Gemini API key, sent as `x-goog-api-key`.
    GeminiApiKey,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 4] = [
        Self::AnthropicApiKey,
        Self::AnthropicOauth,
        Self::OpenaiApiKey,
        Self::GeminiApiKey,
    ];

    /// The kind called `name` in the snapshot.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == name)
    }

    /// The kind's name in the snapshot.
    pub fn name(self) -> &'static str {
        match self {
            Self::AnthropicApiKey => "anthropic-api-key",
            Self::AnthropicOauth => "anthropic-oauth",
            Self::OpenaiApiKey => "openai-api-key",
            Self::GeminiApiKey => "gemini-api-key",
        }
    }

    /// The header the credential travels in.
    pub fn header(self) -> HeaderName {
        match self {
            Self::AnthropicApiKey => HeaderName::from_static("x-api-key"),
            Self::AnthropicOauth | Self::OpenaiApiKey => header::AUTHORIZATION,
            Self::GeminiApiKey => HeaderName::from_static("x-goog-api-key"),
        }
    }

    /// Text before the value in the header.
    pub fn prefix(self) -> &'static str {
        match self {
            Self::AnthropicOauth | Self::OpenaiApiKey => "Bearer ",
            Self::AnthropicApiKey | Self::GeminiApiKey => "",
        }
    }

    /// The placeholder's prefix, body length and suffix: the shape of the provider's keys, so a
    /// client that checks the format accepts it.
    fn shape(self) -> (&'static str, usize, &'static str) {
        match self {
            Self::AnthropicApiKey => ("sk-ant-api03-", 93, "AA"),
            Self::AnthropicOauth => ("sk-ant-oat01-", 93, "AA"),
            Self::OpenaiApiKey => ("sk-proj-", 156, ""),
            Self::GeminiApiKey => ("AIza", 35, ""),
        }
    }
}

/// The domain separator of [`placeholder_body`]. The control plane's `scrim run` derives the same
/// bytes (`internal/run`, `CredentialPlaceholder`).
const LABEL: &[u8] = b"scrim credential placeholder v1\0";

/// The first `len` characters of the URL-safe base64 of HMAC-SHA256 blocks keyed by the session
/// token over the label, the kind's name and the block number.
pub fn placeholder_body(token: &[u8], kind: &str, len: usize) -> String {
    let mut out = String::with_capacity(len + 43);
    let mut block = 0u8;
    while out.len() < len {
        // HMAC accepts a key of any length.
        let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(token) else {
            break;
        };
        mac.update(LABEL);
        mac.update(kind.as_bytes());
        mac.update(&[0, block]);
        URL_SAFE_NO_PAD.encode_string(mac.finalize().into_bytes(), &mut out);
        block = block.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// The placeholder the session whose token is `token` holds for a credential of `kind`.
pub fn placeholder(token: &[u8], kind: Kind) -> String {
    let (pre, len, post) = kind.shape();
    let mut s = String::with_capacity(pre.len() + len + post.len());
    s.push_str(pre);
    s.push_str(&placeholder_body(token, kind.name(), len));
    s.push_str(post);
    s
}

/// One credential of a route.
struct Credential {
    kind: Kind,
    reference: String,
    value: Option<SecretValue>,
    /// The header values that carry a live session's placeholder (prefix included).
    placeholders: HashSet<Vec<u8>>,
}

/// The credentials of every route, with the placeholders of the live sessions. Never printed
/// with values.
#[derive(Default)]
pub struct Credentials {
    by_route: HashMap<String, Vec<Credential>>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut m = f.debug_map();
        for (route, cs) in &self.by_route {
            let kinds: Vec<&str> = cs.iter().map(|c| c.kind.name()).collect();
            m.entry(route, &kinds);
        }
        m.finish()
    }
}

impl Credentials {
    /// No credentials.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a credential of `kind` to `route`, with its value (`None` when the snapshot does
    /// not hold it) and the session tokens whose placeholders it replaces.
    pub fn add<'t>(
        &mut self,
        route: &str,
        kind: Kind,
        reference: &str,
        value: Option<SecretValue>,
        tokens: impl IntoIterator<Item = &'t [u8]>,
    ) {
        let placeholders = tokens
            .into_iter()
            .map(|t| {
                let mut v = kind.prefix().as_bytes().to_vec();
                v.extend_from_slice(placeholder(t, kind).as_bytes());
                v
            })
            .collect();
        self.by_route
            .entry(route.to_owned())
            .or_default()
            .push(Credential {
                kind,
                reference: reference.to_owned(),
                value,
                placeholders,
            });
    }

    /// Whether no route has a credential.
    pub fn is_empty(&self) -> bool {
        self.by_route.is_empty()
    }

    /// The credentials of `route` whose placeholder `headers` carry.
    fn matching<'a>(
        &'a self,
        route: &str,
        headers: &'a HeaderMap,
    ) -> impl Iterator<Item = &'a Credential> + 'a {
        self.by_route.get(route).into_iter().flatten().filter(|c| {
            headers
                .get(c.kind.header())
                .is_some_and(|v| c.placeholders.contains(v.as_bytes()))
        })
    }

    /// Refuses with `credential_unavailable`, naming the reference, a request that carries the
    /// placeholder of a credential whose value the snapshot does not hold. Run before the body
    /// is read, so nothing is forwarded.
    pub fn check(&self, route: &str, headers: &HeaderMap) -> Result<(), Refusal> {
        match self.matching(route, headers).find(|c| c.value.is_none()) {
            Some(c) => Err(Refusal::new(
                RefusalReason::CredentialUnavailable,
                format!("no value for {}", c.reference),
            )),
            None => Ok(()),
        }
    }

    /// Puts the value of every credential of `route` whose placeholder `headers` carry in its
    /// header, in place of the placeholder. Other values pass through unchanged.
    pub fn apply(&self, route: &str, headers: &mut HeaderMap) -> Result<(), Refusal> {
        let mut out: Vec<(HeaderName, HeaderValue)> = Vec::new();
        for c in self.matching(route, headers) {
            let Some(value) = &c.value else {
                return Err(Refusal::new(
                    RefusalReason::CredentialUnavailable,
                    format!("no value for {}", c.reference),
                ));
            };
            let prefix = c.kind.prefix().as_bytes();
            let mut v = Zeroizing::new(Vec::with_capacity(prefix.len() + value.expose().len()));
            v.extend_from_slice(prefix);
            v.extend_from_slice(value.expose());
            let mut hv = HeaderValue::from_bytes(&v).map_err(|_| {
                Refusal::new(
                    RefusalReason::CredentialUnavailable,
                    format!("the value of {} is not a valid header value", c.reference),
                )
            })?;
            hv.set_sensitive(true);
            out.push((c.kind.header(), hv));
        }
        for (name, hv) in out {
            headers.insert(name, hv);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A session token, random per call: test keys are never literals.
    fn token() -> Vec<u8> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).unwrap();
        format!("scrim_st_{}", URL_SAFE_NO_PAD.encode(b)).into_bytes()
    }

    /// The session token of the cross-language test vector: the hex SHA-256 of a fixed label,
    /// derived the same way by `internal/providercred`.
    fn vector_token() -> Vec<u8> {
        use sha2::Digest as _;
        let sum = Sha256::digest(b"scrim credential placeholder test vector");
        let mut hex = String::with_capacity(64);
        for b in sum {
            std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}")).unwrap();
        }
        hex.into_bytes()
    }

    #[test]
    fn placeholders_have_the_key_shape_and_differ_by_session_and_kind() {
        let (a, b) = (token(), token());
        for k in Kind::ALL {
            let (pre, len, post) = k.shape();
            let p = placeholder(&a, k);
            assert!(p.starts_with(pre) && p.ends_with(post), "{p}");
            assert_eq!(p.len(), pre.len() + len + post.len());
            assert!(
                p[pre.len()..]
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            );
            assert_eq!(p, placeholder(&a, k), "deterministic");
            assert_ne!(p, placeholder(&b, k), "per session");
            assert!(!p.contains("scrim_st_"), "the token does not show");
        }
        assert_ne!(
            placeholder_body(&a, "anthropic-api-key", 20),
            placeholder_body(&a, "anthropic-oauth", 20)
        );
    }

    /// The same bytes `internal/run` derives (`TestCredentialPlaceholderMatchesDataPlane` there).
    #[test]
    fn body_matches_the_control_plane() {
        assert_eq!(
            placeholder_body(&vector_token(), "anthropic-oauth", 50),
            "Shn9OlbOkgyx7JDS2PNwMVBrTDMDUpCuwA4WvHZD_DMTlkJpun"
        );
    }

    fn creds(value: Option<&[u8]>, t: &[u8]) -> Credentials {
        let mut c = Credentials::new();
        c.add(
            "anthropic",
            Kind::AnthropicOauth,
            "store:ref",
            value.map(|v| SecretValue::new(v.to_vec())),
            [t],
        );
        c.add(
            "anthropic",
            Kind::AnthropicApiKey,
            "store:key",
            value.map(|v| SecretValue::new(v.to_vec())),
            [t],
        );
        c
    }

    #[test]
    fn placeholder_is_replaced_other_values_pass() {
        let t = token();
        let c = creds(Some(b"real-value-1234"), &t);
        let ph = placeholder(&t, Kind::AnthropicOauth);
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {ph}").parse().unwrap(),
        );
        c.check("anthropic", &h).unwrap();
        c.apply("anthropic", &mut h).unwrap();
        assert_eq!(h[header::AUTHORIZATION], "Bearer real-value-1234");
        assert!(h[header::AUTHORIZATION].is_sensitive());

        // Another session's placeholder, the agent's own key, another route, another header:
        // unchanged.
        for (route, name, v) in [
            (
                "anthropic",
                "authorization",
                format!("Bearer {}", placeholder(&token(), Kind::AnthropicOauth)),
            ),
            ("anthropic", "authorization", "Bearer own-key".to_owned()),
            ("openai", "authorization", format!("Bearer {ph}")),
            ("anthropic", "x-api-key", ph.clone()),
            ("anthropic", "authorization", ph.clone()),
        ] {
            let mut h = HeaderMap::new();
            h.insert(HeaderName::from_static(name), v.parse().unwrap());
            c.apply(route, &mut h).unwrap();
            assert_eq!(h[name], v.as_str(), "{route} {name}");
        }

        let mut h = HeaderMap::new();
        let key = placeholder(&t, Kind::AnthropicApiKey);
        h.insert("x-api-key", key.parse().unwrap());
        c.apply("anthropic", &mut h).unwrap();
        assert_eq!(h["x-api-key"], "real-value-1234");
    }

    #[test]
    fn missing_value_refuses_naming_the_reference() {
        let t = token();
        let c = creds(None, &t);
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {}", placeholder(&t, Kind::AnthropicOauth))
                .parse()
                .unwrap(),
        );
        let r = c.check("anthropic", &h).unwrap_err();
        assert_eq!(r.reason, RefusalReason::CredentialUnavailable);
        assert!(r.detail.contains("store:ref"));
        assert!(c.apply("anthropic", &mut h).is_err());
        // Without the placeholder nothing is refused.
        let mut own = HeaderMap::new();
        own.insert(header::AUTHORIZATION, "Bearer own".parse().unwrap());
        c.check("anthropic", &own).unwrap();
        assert!(!format!("{c:?}").contains("real"));
    }
}
