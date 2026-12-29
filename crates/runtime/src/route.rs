// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Routes: the conditions on a request that choose its application (D77, D239).
//!
//! A route is parsed once, at load, into typed matchers: what a request meets holds no text to interpret and no name
//! to look up. A condition that is absent is an empty list here, and an empty list in the file is refused, so the two
//! never mean different things.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU16;

use foulwaf_address::Cidr;
use serde::de::value::{MapAccessDeserializer, SeqAccessDeserializer};
use serde::de::{self, IntoDeserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::config::{Application, present};
use crate::geo::{self, Client, Geo, GeoMatch, RawCondition, RawNumber};
use crate::list::{self, AddressSet, List, UnknownList};
use crate::request::Request;

#[cfg(test)]
pub(crate) mod tests;

/// A route as written: the `application` it names is not yet looked up.
#[derive(Debug, Deserialize)]
#[serde(try_from = "RawRoute")]
pub(crate) struct Written {
    name: String,
    application: String,
    /// `client_list`, whose names are not yet looked up either.
    client_list: Vec<String>,
    /// The other conditions.
    conditions: Conditions,
}

/// A route: the application it chooses for the requests its `match` holds for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// `name`: unique and not empty; it labels the audit record and the metrics.
    pub name: String,
    /// `application`, as its index in `Config::applications`, which a load keeps in the order of the config.
    pub(crate) application: usize,
    conditions: Conditions,
}

/// Why a route is refused, with the route at fault.
#[derive(Debug, thiserror::Error)]
#[error("route {route:?}: {fault}")]
pub(crate) struct Error {
    route: String,
    fault: Fault,
}

#[derive(Debug, thiserror::Error)]
enum Fault {
    #[error("empty `name`")]
    EmptyName,
    #[error("no `application`")]
    MissingApplication,
    #[error("no `match`; write `match: {{}}` for every request")]
    MissingMatch,
    #[error("defined twice")]
    Duplicate,
    #[error("application {0:?} is not among `applications`")]
    UnknownApplication(String),
    #[error(transparent)]
    UnknownList(#[from] UnknownList),
    #[error(transparent)]
    Geo(#[from] geo::Fault),
    #[error(
        "an empty `match` holds for every request, so no route can follow it: only the last may have one"
    )]
    NotLast,
    #[error("`{0}` is an empty list")]
    EmptyList(&'static str),
    #[error("`{0}` is empty")]
    EmptyValue(&'static str),
    #[error("`header` takes a `name` and one of `present: true`, `exact` or `regex`")]
    Header,
    #[error("{condition}: invalid regex {pattern:?}: {reason}")]
    Regex {
        condition: &'static str,
        pattern: String,
        reason: String,
    },
    #[error(
        "`host` pattern {0:?} is not a host as it is compared: lowercase ASCII, without port, trailing dot or wildcard"
    )]
    HostPattern(String),
    #[error(
        "`path` {0:?} has a `?`, which ends the path of a request: write what follows as `query`"
    )]
    PathPattern(String),
    #[error(
        "`host` suffix {0:?} has a leading dot; write `example.com` for `example.com` and its subdomains"
    )]
    LeadingDot(String),
    #[error("{0:?} is not an address or a range, as `192.0.2.0/24` or `2001:db8::/32`")]
    Address(String),
    #[error("`server_port` {0} is not a port from 1 to 65535")]
    Port(u64),
}

/// The conditions of a `match`, all of which must hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Conditions {
    host: Vec<Text>,
    path: Vec<Text>,
    query: Vec<Pattern>,
    method: Vec<Box<[u8]>>,
    proto: Vec<Box<[u8]>>,
    header: Vec<Header>,
    client: Vec<Cidr>,
    server: Vec<Cidr>,
    server_port: Vec<NonZeroU16>,
    /// The places of the lists in `Config::lists`, which a load keeps in the order of the config.
    client_list: Vec<usize>,
    /// `country` and `asn`.
    geo: GeoMatch,
}

impl Conditions {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The cheap conditions come first. `country` and `asn` come last: the lookup costs more than any other condition but
    /// a slow regex, and a condition that does not hold spares it to a request that nothing else has looked up.
    fn holds(&self, request: &Request, lists: &[AddressSet], client: &Client<'_>) -> bool {
        any_of(&self.method, |method| **method == *request.method)
            && any_of(&self.proto, |proto| **proto == *request.proto)
            && any_of(&self.server_port, |port| {
                port.get() == request.server.port()
            })
            && any_of(&self.client, |range| {
                range.contains(request.connection.client_addr)
            })
            && any_of(&self.server, |range| range.contains(request.server.ip()))
            && (self.client_list.is_empty()
                || list::first_holding(&self.client_list, lists, request.connection.client_addr)
                    .is_some())
            && self.target_holds(&request.uri)
            && any_of(&self.header, |header| header.holds(&request.headers))
            && self.host_holds(&request.headers)
            && self.geo.all_hold(client)
    }

    /// The path and the query, as sent: the target cut at its first `?`.
    fn target_holds(&self, target: &[u8]) -> bool {
        if self.path.is_empty() && self.query.is_empty() {
            return true;
        }
        let (path, query) = match target.iter().position(|&byte| byte == b'?') {
            Some(at) => (&target[..at], &target[at + 1..]),
            None => (target, &[][..]),
        };
        any_of(&self.path, |text| text.holds(path))
            && any_of(&self.query, |pattern| pattern.0.is_match(query))
    }

    fn host_holds(&self, headers: &[(Vec<u8>, Vec<u8>)]) -> bool {
        self.host.is_empty()
            || host(headers).is_some_and(|host| self.host.iter().any(|text| text.holds(&host)))
    }
}

/// An absent condition (an empty list) holds; a given one holds when one of its items does.
fn any_of<T>(items: &[T], holds: impl FnMut(&T) -> bool) -> bool {
    items.is_empty() || items.iter().any(holds)
}

impl Route {
    /// Whether every condition of the `match` holds for `request`, which `client` sent; `lists` are those of the route's
    /// config.
    pub(crate) fn matches(
        &self,
        request: &Request,
        lists: &[AddressSet],
        client: &Client<'_>,
    ) -> bool {
        self.conditions.holds(request, lists, client)
    }
}

/// The routes of a config, in order, with what they must satisfy together and with the rest of it: names, applications,
/// lists, databases and order. Run once, at load.
pub(crate) fn resolve(
    written: Vec<Written>,
    applications: &[Application],
    lists: &[List],
    geo: &Geo,
) -> Result<Vec<Route>, Error> {
    let count = written.len();
    let mut names = HashSet::new();
    let mut routes = Vec::with_capacity(count);
    for (position, route) in written.into_iter().enumerate() {
        let fail = |fault| Error {
            route: route.name.clone(),
            fault,
        };
        if !names.insert(route.name.clone()) {
            return Err(fail(Fault::Duplicate));
        }
        let Some(application) = applications
            .iter()
            .position(|application| application.name == route.application)
        else {
            return Err(fail(Fault::UnknownApplication(route.application.clone())));
        };
        let conditions = Conditions {
            client_list: list::find(&route.client_list, lists)
                .map_err(|unknown| fail(unknown.into()))?,
            ..route.conditions
        };
        conditions
            .geo
            .check(geo)
            .map_err(|fault| fail(fault.into()))?;
        if conditions.is_empty() && position + 1 < count {
            return Err(fail(Fault::NotLast));
        }
        routes.push(Route {
            name: route.name,
            application,
            conditions,
        });
    }
    Ok(routes)
}

// ---------------------------------------------------------------------------------------------------------------
// The matchers.

/// A regex over bytes; two are equal when they were written alike.
#[derive(Clone, Debug)]
struct Pattern(regex::bytes::Regex);

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for Pattern {}

impl Pattern {
    fn new(condition: &'static str, pattern: &str) -> Result<Self, Fault> {
        regex::bytes::Regex::new(pattern)
            .map(Self)
            .map_err(|error| Fault::Regex {
                condition,
                pattern: pattern.to_owned(),
                reason: error
                    .to_string()
                    .lines()
                    .last()
                    .unwrap_or_default()
                    .trim_start_matches("error: ")
                    .to_owned(),
            })
    }
}

/// A test on a host or a path.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Text {
    Exact(Box<[u8]>),
    Prefix(Box<[u8]>),
    /// Ends at a label: `example.com` and `a.example.com`, not `badexample.com`.
    Suffix(Box<[u8]>),
    Regex(Pattern),
}

impl Text {
    fn holds(&self, value: &[u8]) -> bool {
        match self {
            Self::Exact(wanted) => **wanted == *value,
            Self::Prefix(wanted) => value.starts_with(wanted),
            Self::Suffix(wanted) => value
                .strip_suffix(&**wanted)
                .is_some_and(|head| head.is_empty() || head.ends_with(b".")),
            Self::Regex(pattern) => pattern.0.is_match(value),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Header {
    name: Box<[u8]>,
    test: HeaderTest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HeaderTest {
    Present,
    Exact(Box<[u8]>),
    Regex(Pattern),
}

impl Header {
    /// Whether a header of that name is there and, for `exact` and `regex`, one of its values holds.
    fn holds(&self, headers: &[(Vec<u8>, Vec<u8>)]) -> bool {
        headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case(&self.name)
                && match &self.test {
                    HeaderTest::Present => true,
                    HeaderTest::Exact(wanted) => **wanted == **value,
                    HeaderTest::Regex(pattern) => pattern.0.is_match(value),
                }
        })
    }
}

/// The host of a request: lowercase, without port or trailing dot (`[::1]:8080` is `[::1]`). `None` when there is
/// no `Host` header, when one is no host, or when several name different hosts: no route is chosen on a host the
/// proxy and the engine could read differently. HAProxy refuses such a request over HTTP/1 (h1.c, v3.5.0, 1156-1176)
/// and sends one host on over HTTP/2 (h2.c, v3.5.0, 450-465).
fn host(headers: &[(Vec<u8>, Vec<u8>)]) -> Option<Cow<'_, [u8]>> {
    let mut hosts = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"host"))
        .map(|(_, value)| normalise(value));
    let first = hosts.next()??;
    hosts
        .all(|next| next.as_ref() == Some(&first))
        .then_some(first)
}

fn normalise(value: &[u8]) -> Option<Cow<'_, [u8]>> {
    let value = value.trim_ascii();
    let host = if value.first()? == &b'[' {
        let (host, port) = value.split_at(value.iter().position(|&byte| byte == b']')? + 1);
        (host.len() > 2 && is_port(port)).then_some(host)?
    } else {
        let (host, port) = value.split_at(
            value
                .iter()
                .position(|&byte| byte == b':')
                .unwrap_or(value.len()),
        );
        let host = host.strip_suffix(b".").unwrap_or(host);
        (!host.is_empty() && is_port(port)).then_some(host)?
    };
    Some(if host.iter().any(u8::is_ascii_uppercase) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    })
}

/// What follows a host: nothing, or a colon and digits (possibly none).
fn is_port(rest: &[u8]) -> bool {
    match rest {
        [] => true,
        [b':', digits @ ..] => digits.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The file: what is written, then what it means.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoute {
    name: String,
    application: Option<String>,
    r#match: Option<RawMatch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    #[serde(default, deserialize_with = "present")]
    host: Option<Many<RawHost>>,
    #[serde(default, deserialize_with = "present")]
    path: Option<Many<RawPath>>,
    #[serde(default, deserialize_with = "present")]
    query: Option<Many<RawQuery>>,
    #[serde(default, deserialize_with = "present")]
    method: Option<Many<String>>,
    #[serde(default, deserialize_with = "present")]
    proto: Option<Many<String>>,
    #[serde(default, deserialize_with = "present")]
    header: Option<Many<RawHeader>>,
    #[serde(default, deserialize_with = "present")]
    client: Option<Many<String>>,
    #[serde(default, deserialize_with = "present")]
    server: Option<Many<String>>,
    #[serde(default, deserialize_with = "present")]
    server_port: Option<Many<u64>>,
    #[serde(default, deserialize_with = "present")]
    client_list: Option<Many<String>>,
    #[serde(default, deserialize_with = "geo::written")]
    country: Option<RawCondition<String>>,
    #[serde(default, deserialize_with = "geo::written")]
    asn: Option<RawCondition<RawNumber>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawHost {
    Exact(String),
    Suffix(String),
    Regex(String),
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawPath {
    Exact(String),
    Prefix(String),
    Regex(String),
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawQuery {
    Regex(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHeader {
    name: String,
    present: Option<bool>,
    exact: Option<String>,
    regex: Option<String>,
}

/// One item or a list of them: a list is read as given, one item as a list of one, `null` as an empty list.
#[derive(Debug)]
pub(crate) struct Many<T>(pub(crate) Vec<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Many<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ManyVisitor(PhantomData))
    }
}

struct ManyVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ManyVisitor<T> {
    type Value = Many<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an item or a list of items")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Many<T>, A::Error> {
        Vec::deserialize(SeqAccessDeserializer::new(seq)).map(Many)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Many<T>, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map)).map(|item| Many(vec![item]))
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Many<T>, E> {
        T::deserialize(text.into_deserializer()).map(|item| Many(vec![item]))
    }

    fn visit_u64<E: de::Error>(self, number: u64) -> Result<Many<T>, E> {
        T::deserialize(number.into_deserializer()).map(|item| Many(vec![item]))
    }

    fn visit_i64<E: de::Error>(self, number: i64) -> Result<Many<T>, E> {
        T::deserialize(number.into_deserializer()).map(|item| Many(vec![item]))
    }

    fn visit_f64<E: de::Error>(self, number: f64) -> Result<Many<T>, E> {
        T::deserialize(number.into_deserializer()).map(|item| Many(vec![item]))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Many<T>, E> {
        Ok(Many(Vec::new()))
    }
}

impl TryFrom<RawRoute> for Written {
    type Error = Error;

    fn try_from(raw: RawRoute) -> Result<Self, Error> {
        let fail = |fault| Error {
            route: raw.name.clone(),
            fault,
        };
        if raw.name.is_empty() {
            return Err(fail(Fault::EmptyName));
        }
        let application = raw
            .application
            .clone()
            .ok_or_else(|| fail(Fault::MissingApplication))?;
        let Some(conditions) = &raw.r#match else {
            return Err(fail(Fault::MissingMatch));
        };
        let client_list = list("client_list", conditions.client_list.as_ref(), |name| {
            Ok(name.clone())
        })
        .map_err(fail)?;
        let conditions = Conditions::try_from(conditions).map_err(fail)?;
        Ok(Self {
            name: raw.name,
            application,
            client_list,
            conditions,
        })
    }
}

impl TryFrom<&RawMatch> for Conditions {
    type Error = Fault;

    fn try_from(raw: &RawMatch) -> Result<Self, Fault> {
        Ok(Self {
            host: list("host", raw.host.as_ref(), |item| match item {
                RawHost::Exact(text) => host_pattern(text).map(Text::Exact),
                RawHost::Suffix(text) => match text.strip_prefix('.') {
                    Some(_) => Err(Fault::LeadingDot(text.clone())),
                    None => host_pattern(text).map(Text::Suffix),
                },
                RawHost::Regex(text) => Pattern::new("host", text).map(Text::Regex),
            })?,
            path: list("path", raw.path.as_ref(), |item| match item {
                RawPath::Exact(text) => path_pattern(text).map(Text::Exact),
                RawPath::Prefix(text) => path_pattern(text).map(Text::Prefix),
                RawPath::Regex(text) => Pattern::new("path", text).map(Text::Regex),
            })?,
            query: list("query", raw.query.as_ref(), |RawQuery::Regex(text)| {
                Pattern::new("query", text)
            })?,
            method: list("method", raw.method.as_ref(), |text| {
                not_empty("method", text)
            })?,
            proto: list("proto", raw.proto.as_ref(), |text| not_empty("proto", text))?,
            header: list("header", raw.header.as_ref(), |item| Header::try_from(item))?,
            client: list("client", raw.client.as_ref(), |text| range(text))?,
            server: list("server", raw.server.as_ref(), |text| range(text))?,
            server_port: list("server_port", raw.server_port.as_ref(), |&port| {
                u16::try_from(port)
                    .ok()
                    .and_then(NonZeroU16::new)
                    .ok_or(Fault::Port(port))
            })?,
            // Looked up by `resolve`, which has the lists.
            client_list: Vec::new(),
            geo: GeoMatch::parse(raw.country.as_ref(), raw.asn.as_ref())?,
        })
    }
}

/// The items of a condition that is given, converted; none when it is absent; a fault when it is empty.
fn list<T, U>(
    condition: &'static str,
    given: Option<&Many<T>>,
    convert: impl FnMut(&T) -> Result<U, Fault>,
) -> Result<Vec<U>, Fault> {
    match given {
        None => Ok(Vec::new()),
        Some(Many(items)) if items.is_empty() => Err(Fault::EmptyList(condition)),
        Some(Many(items)) => items.iter().map(convert).collect(),
    }
}

fn not_empty(condition: &'static str, text: &str) -> Result<Box<[u8]>, Fault> {
    if text.is_empty() {
        Err(Fault::EmptyValue(condition))
    } else {
        Ok(text.as_bytes().into())
    }
}

fn range(text: &str) -> Result<Cidr, Fault> {
    Cidr::parse(text).ok_or_else(|| Fault::Address(text.to_owned()))
}

/// A path to compare with: a `?` would never be in the path of a request.
fn path_pattern(text: &str) -> Result<Box<[u8]>, Fault> {
    if text.contains('?') {
        return Err(Fault::PathPattern(text.to_owned()));
    }
    not_empty("path", text)
}

/// A host to compare with, written as hosts are compared: it must be its own normalisation, of the bytes of a name or
/// a bracketed address.
fn host_pattern(text: &str) -> Result<Box<[u8]>, Fault> {
    let pattern = not_empty("host", text)?;
    let written_as_compared = normalise(&pattern).is_some_and(|host| *host == *pattern)
        && pattern
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._[:]".contains(byte));
    if written_as_compared {
        Ok(pattern)
    } else {
        Err(Fault::HostPattern(text.to_owned()))
    }
}

impl TryFrom<&RawHeader> for Header {
    type Error = Fault;

    fn try_from(raw: &RawHeader) -> Result<Self, Fault> {
        let name = not_empty("header name", &raw.name)?;
        let test = match (raw.present, &raw.exact, &raw.regex) {
            (Some(true), None, None) => HeaderTest::Present,
            (None, Some(exact), None) => HeaderTest::Exact(exact.as_bytes().into()),
            (None, None, Some(regex)) => HeaderTest::Regex(Pattern::new("header", regex)?),
            _ => return Err(Fault::Header),
        };
        Ok(Self { name, test })
    }
}
