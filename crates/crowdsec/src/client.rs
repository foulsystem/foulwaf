// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The pulls of the LAPI's stream (D232, D254): one GET, whose body is read as it comes.
//!
//! No output of this module holds the API key, a byte of the body, or the text of an error of `ureq`, which quotes URLs.

use std::io::{self, Read};
use std::time::Duration;

use foulwaf_address::MinPrefix;
use ureq::http::{HeaderValue, StatusCode, Uri};
use ureq::{Agent, Timeout};

use crate::{Answer, Error, Full};

#[cfg(test)]
pub(crate) mod tests;

/// What a pull may take (D254).
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// To resolve the name, then to connect.
    connect: Duration,
    /// For the first byte of the headers, then between two reads.
    read: Duration,
    /// The whole pull.
    total: Duration,
    /// The bytes of the body.
    bytes: u64,
}

const LIMITS: Limits = Limits {
    connect: Duration::from_secs(10),
    read: Duration::from_mins(1),
    total: Duration::from_mins(5),
    bytes: 512 << 20,
};

/// What a pull asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Every decision, with `startup=true`.
    Startup,
    /// What changed since the pull before.
    Delta,
}

/// What a pull gave.
#[derive(Debug)]
pub(crate) struct Pulled {
    /// The bytes of the body that were read.
    pub(crate) bytes: u64,
    /// The answer, once it was read whole.
    pub(crate) answer: Result<Answer, Failure>,
}

/// Why a pull failed.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The status is not 200.
    #[error("the LAPI answered with status {0}")]
    Status(u16),
    /// No answer came, or not to its end.
    #[error("{0}")]
    Transport(&'static str),
    /// The connection failed.
    #[error("{0}")]
    Io(io::ErrorKind),
    /// The body is no answer.
    #[error(transparent)]
    Answer(Error),
    /// The body has more bytes than this.
    #[error("the answer is over {0} bytes")]
    TooLarge(u64),
    /// The store has no room for the bans of a delta.
    #[error(transparent)]
    Full(#[from] Full),
    /// The pull panicked, or the store did, which can also be between two pulls.
    #[error("a pull or the store of the bans panicked")]
    Panic,
}

impl Failure {
    /// The `result` of `list_fetch_total` (D235, D243).
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::Transport(_) | Self::Io(_) => "transport",
            Self::Answer(Error::TooMany(_)) | Self::TooLarge(_) | Self::Full(_) => "too_large",
            Self::Answer(_) => "parse",
            Self::Panic => "panic",
        }
    }
}

impl From<ureq::Error> for Failure {
    fn from(error: ureq::Error) -> Self {
        Self::Transport(match error {
            ureq::Error::Timeout(Timeout::Resolve | Timeout::Connect) => {
                "the connection took too long"
            }
            ureq::Error::Timeout(Timeout::PerRead) => "the LAPI went silent",
            ureq::Error::Timeout(_) => "the answer took too long",
            ureq::Error::HostNotFound => "host not found",
            ureq::Error::Io(error) if is_lookup(&error) => "the lookup of the host name failed",
            ureq::Error::Io(error) => return Self::Io(error.kind()),
            _ => "the HTTP exchange failed",
        })
    }
}

/// Whether `error` is that of a failed lookup of a name: std gives it no kind of its own, only this text.
fn is_lookup(error: &io::Error) -> bool {
    error
        .to_string()
        .starts_with("failed to lookup address information")
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        match error {
            Error::Read(error) => ureq::Error::from(error).into(),
            error => Self::Answer(error),
        }
    }
}

/// The bytes of the longest key. A longer one is another file, and would fail each pull without a word of the key.
const MAX_KEY: usize = 1024;

/// Why a [`Client`] cannot be made. None quotes the URL or the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unusable {
    /// The URL has another scheme than `http`, or none.
    #[error(
        "the URL of the LAPI does not start with `http://`: expected http://host[:port][/path], as there is no TLS"
    )]
    NotHttp,
    /// The URL has more than a host, a port and a path, or is no URL.
    #[error(
        "the URL of the LAPI is not valid: expected http://host[:port][/path], in ASCII, with no user, query or fragment"
    )]
    Url,
    /// The path ends in `/v1`, which each request adds.
    #[error("the URL of the LAPI ends in `/v1`: leave it out, expected http://host[:port][/path]")]
    Version,
    /// The key is empty, is over [`MAX_KEY`], or has a character that no header takes.
    #[error(
        "the API key is empty, is over {MAX_KEY} bytes or has a character that no header takes: expected the key alone"
    )]
    Key,
}

/// Checks the URL of a LAPI, as [`Client::new`] does.
///
/// # Errors
///
/// Returns [`Unusable`] when no request can be made with `url`.
pub fn check_url(url: &str) -> Result<(), Unusable> {
    stream(url).map(|_| ())
}

/// The client of one LAPI. Its `Debug` hides the key.
#[derive(Clone, Debug)]
pub struct Client {
    agent: Agent,
    /// The URL of the stream, up to its last parameter.
    stream: String,
    key: HeaderValue,
    min_prefix: MinPrefix,
    max_bytes: u64,
}

impl Client {
    /// The client of the LAPI at `url`, `http://host[:port][/path]`, for a list that takes no range broader than
    /// `min_prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`Unusable`] when no request can be made with `url` and `key`.
    pub fn new(url: &str, key: &str, min_prefix: MinPrefix) -> Result<Self, Unusable> {
        Self::within(url, key, min_prefix, LIMITS)
    }

    fn within(
        url: &str,
        key: &str,
        min_prefix: MinPrefix,
        limits: Limits,
    ) -> Result<Self, Unusable> {
        let stream = stream(url)?;
        let mut key = HeaderValue::from_str(key).map_err(|_| Unusable::Key)?;
        if key.is_empty() || key.len() > MAX_KEY {
            return Err(Unusable::Key);
        }
        key.set_sensitive(true);
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            // `ureq` reads the proxy of the environment otherwise, and the runtime reads no environment variable (D29).
            .proxy(None)
            // A LAPI that restarts between two pulls would fail the next one on the old connection.
            .max_idle_connections(0)
            .user_agent(concat!("foulwaf/", env!("CARGO_PKG_VERSION")))
            .timeout_resolve(Some(limits.connect))
            .timeout_connect(Some(limits.connect))
            .timeout_per_read(Some(limits.read))
            .timeout_global(Some(limits.total))
            .build()
            .into();
        Ok(Self {
            agent,
            stream,
            key,
            min_prefix,
            max_bytes: limits.bytes,
        })
    }

    /// Whether both pull the same URL with the same key: the LAPI then gives each change to one of them alone (D254). The
    /// case of the host, the port 80 and the last slashes make no difference; two names of one host do.
    #[must_use]
    pub fn shares_cursor(&self, other: &Self) -> bool {
        self.stream == other.stream && self.key == other.key
    }

    pub(crate) fn pull(&self, kind: Kind) -> Pulled {
        let mut bytes = 0;
        let answer = self.read(kind, &mut bytes);
        Pulled { bytes, answer }
    }

    fn read(&self, kind: Kind, bytes: &mut u64) -> Result<Answer, Failure> {
        let startup = match kind {
            Kind::Startup => "&startup=true",
            Kind::Delta => "",
        };
        let mut response = self
            .agent
            .get(format!("{}{startup}", self.stream))
            .header("X-Api-Key", &self.key)
            .call()?;
        if response.status() != StatusCode::OK {
            return Err(Failure::Status(response.status().as_u16()));
        }
        let most = self.max_bytes.saturating_add(1);
        let mut body = response.body_mut().as_reader().take(most);
        let answer = Answer::read(&mut body, self.min_prefix);
        *bytes = most.saturating_sub(body.limit());
        if body.limit() == 0 {
            return Err(Failure::TooLarge(self.max_bytes));
        }
        Ok(answer?)
    }
}

/// The URL of the stream of the LAPI at `url`, up to its last parameter.
fn stream(url: &str) -> Result<String, Unusable> {
    // Before the parse, which takes `lapi:8080` for a host and a port, and refuses `lapi:8080/path`.
    if !url
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
    {
        return Err(Unusable::NotHttp);
    }
    let uri = Uri::try_from(url).map_err(|_| Unusable::Url)?;
    let authority = uri.authority().ok_or(Unusable::Url)?;
    // Userinfo is in the authority and not in the host, and `Uri` ignores a port that is none and drops a fragment.
    let host = authority.host();
    let plain = match authority.port_u16() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    if host.is_empty() || authority.as_str() != plain || url.contains(['?', '#']) || !url.is_ascii()
    {
        return Err(Unusable::Url);
    }
    // One spelling of each, for `Client::shares_cursor`.
    let authority = plain.to_ascii_lowercase();
    let authority = authority.strip_suffix(":80").unwrap_or(&authority);
    let path = uri.path().trim_end_matches('/');
    if path.ends_with("/v1") {
        return Err(Unusable::Version);
    }
    Ok(format!(
        "http://{authority}{path}/v1/decisions/stream?dedup=false"
    ))
}
