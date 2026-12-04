//! Address lookup by key handle, through a directory of signed address statements.
//!
//! An endpoint's id is the handle of its typed public key, which pkarr cannot name or
//! sign for (see [`iroh_dns::address_statement`]). This lookup replaces it: the endpoint
//! signs an [`AddressStatement`] with its own identity and puts it to a directory over
//! HTTP; a peer that knows only the endpoint id and the directory's URL gets the
//! statements held for that id and checks them itself. The directory is a store-and-serve
//! service with no key: it can withhold a statement or serve an older valid one, but it
//! cannot make one up.
//!
//! The HTTP interface is two routes under the directory URL:
//!
//! - `PUT <url>/<endpoint id, lowercase hex>` with one statement as the body;
//! - `GET <url>/<endpoint id, lowercase hex>` answering the statements held, framed by
//!   [`encode_response`].
//!
//! The lookup remembers the newest `issued_at` it has accepted per endpoint and refuses
//! anything older afterwards. That protects a returning reader; a cold one has only
//! expiry (see [`select`]).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use iroh_base::{EndpointId, Identity};
use iroh_dns::{
    address_statement::{AddressStatement, decode_response, select},
    endpoint_info::{AddrFilter, EndpointData},
};
use n0_future::{
    boxed::BoxStream,
    task::{self, AbortOnDropHandle},
    time::{self, Duration, Instant},
};
use n0_watcher::{Disconnected, Watchable, Watcher as _};
use tracing::{Instrument, debug, info_span, warn};
use url::Url;

use crate::{
    Endpoint,
    address_lookup::{
        AddressLookup, AddressLookupBuilder, AddressLookupBuilderError,
        Error as AddressLookupError, Item as AddressLookupItem,
    },
    dns::DnsResolver,
    util::reqwest_client_builder,
};

const PROVENANCE: &str = "handle-directory";

/// How long a published statement is valid by default: 15 minutes.
pub const DEFAULT_STATEMENT_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// How often an unchanged statement is published again by default: 5 minutes, a third
/// of [`DEFAULT_STATEMENT_LIFETIME`].
pub const DEFAULT_REPUBLISH_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Why talking to a handle directory failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum HandleDirectoryError {
    /// The directory URL cannot take a path segment.
    BadUrl,
    /// The HTTP request failed.
    Http(reqwest::Error),
    /// The directory answered with an error status.
    Status(http::StatusCode),
    /// The response body is not framed statements.
    BadResponse,
    /// No usable statement: see [`iroh_dns::address_statement::SelectError`].
    Select(iroh_dns::address_statement::SelectError),
    /// The statement could not be signed.
    Sign(iroh_dns::address_statement::SignStatementError),
}

impl std::fmt::Display for HandleDirectoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadUrl => write!(f, "handle directory URL cannot take a path segment"),
            Self::Http(err) => write!(f, "handle directory request failed: {err}"),
            Self::Status(status) => write!(f, "handle directory answered {status}"),
            Self::BadResponse => write!(f, "handle directory response is not framed statements"),
            Self::Select(err) => err.fmt(f),
            Self::Sign(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for HandleDirectoryError {}

/// Microseconds since the Unix epoch, by this host's clock.
fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// An HTTP client for one handle directory.
#[derive(Debug, Clone)]
pub struct HandleDirectoryClient {
    http: reqwest::Client,
    url: Url,
}

impl HandleDirectoryClient {
    /// A client for the directory at `url`.
    pub fn new(url: Url, tls_config: rustls::ClientConfig, dns_resolver: DnsResolver) -> Self {
        let http = reqwest_client_builder(tls_config, dns_resolver)
            .build()
            .expect("failed to create reqwest client");
        Self { http, url }
    }

    fn url_for(&self, endpoint_id: EndpointId) -> Result<Url, HandleDirectoryError> {
        let mut url = self.url.clone();
        url.path_segments_mut()
            .map_err(|_| HandleDirectoryError::BadUrl)?
            .pop_if_empty()
            .push(&endpoint_id.to_string());
        Ok(url)
    }

    /// Puts one statement under its endpoint id.
    pub async fn put(&self, statement: &AddressStatement) -> Result<(), HandleDirectoryError> {
        let response = self
            .http
            .put(self.url_for(statement.endpoint_id())?)
            .body(statement.as_bytes().to_vec())
            .send()
            .await
            .map_err(HandleDirectoryError::Http)?;
        if !response.status().is_success() {
            return Err(HandleDirectoryError::Status(response.status()));
        }
        Ok(())
    }

    /// The raw statements the directory holds for `endpoint_id`, unchecked.
    pub async fn get(&self, endpoint_id: EndpointId) -> Result<Vec<Vec<u8>>, HandleDirectoryError> {
        let response = self
            .http
            .get(self.url_for(endpoint_id)?)
            .send()
            .await
            .map_err(HandleDirectoryError::Http)?;
        if response.status() == http::StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if !response.status().is_success() {
            return Err(HandleDirectoryError::Status(response.status()));
        }
        let body = response.bytes().await.map_err(HandleDirectoryError::Http)?;
        let statements = decode_response(&body).ok_or(HandleDirectoryError::BadResponse)?;
        Ok(statements.into_iter().map(<[u8]>::to_vec).collect())
    }
}

/// Builder for [`HandleDirectory`]. Implements [`AddressLookupBuilder`].
#[derive(Debug)]
pub struct HandleDirectoryBuilder {
    url: Url,
    publish: bool,
    lifetime: Duration,
    republish_interval: Duration,
    filter: AddrFilter,
    dns_resolver: Option<DnsResolver>,
}

impl HandleDirectoryBuilder {
    /// Whether to publish this endpoint's own statement. On by default.
    pub fn publish(mut self, publish: bool) -> Self {
        self.publish = publish;
        self
    }

    /// How long each published statement is valid. Default
    /// [`DEFAULT_STATEMENT_LIFETIME`]; at most
    /// [`iroh_dns::address_statement::MAX_STATEMENT_LIFETIME`].
    pub fn lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// How often an unchanged statement is published again. Default
    /// [`DEFAULT_REPUBLISH_INTERVAL`].
    pub fn republish_interval(mut self, interval: Duration) -> Self {
        self.republish_interval = interval;
        self
    }

    /// Which addresses to publish. Default: all of them.
    pub fn addr_filter(mut self, filter: AddrFilter) -> Self {
        self.filter = filter;
        self
    }

    /// The DNS resolver used to reach the directory. Default: the endpoint's.
    pub fn dns_resolver(mut self, dns_resolver: DnsResolver) -> Self {
        self.dns_resolver = Some(dns_resolver);
        self
    }

    /// Builds the lookup. `identity` signs published statements; with `None`, or with
    /// publishing off, the lookup only resolves.
    pub fn build(
        self,
        identity: Option<Identity>,
        tls_config: rustls::ClientConfig,
    ) -> HandleDirectory {
        let client =
            HandleDirectoryClient::new(self.url, tls_config, self.dns_resolver.unwrap_or_default());
        let watchable: Watchable<Option<EndpointData>> = Watchable::default();
        let publisher = match identity.filter(|_| self.publish) {
            Some(identity) => {
                let service = PublisherService {
                    identity,
                    client: client.clone(),
                    watcher: watchable.watch(),
                    lifetime: self.lifetime,
                    republish_interval: self.republish_interval,
                };
                let handle = task::spawn(
                    service
                        .run()
                        .instrument(info_span!("handle_directory_publish")),
                );
                Some(Arc::new(AbortOnDropHandle::new(handle)))
            }
            None => None,
        };
        HandleDirectory {
            client,
            watchable,
            filter: self.filter,
            high_water: Default::default(),
            _publisher: publisher,
        }
    }
}

impl AddressLookupBuilder for HandleDirectoryBuilder {
    fn into_address_lookup(
        mut self,
        endpoint: &Endpoint,
    ) -> Result<impl AddressLookup, AddressLookupBuilderError> {
        if self.dns_resolver.is_none() {
            self.dns_resolver = Some(endpoint.dns_resolver()?.clone());
        }
        let tls_config = endpoint.tls_config().clone();
        Ok(self.build(Some(endpoint.identity().clone()), tls_config))
    }
}

/// Publishes this endpoint's signed address statement to a handle directory, and
/// resolves other endpoints' ids through it.
#[derive(derive_more::Debug, Clone)]
pub struct HandleDirectory {
    client: HandleDirectoryClient,
    watchable: Watchable<Option<EndpointData>>,
    filter: AddrFilter,
    #[debug(skip)]
    high_water: Arc<Mutex<HashMap<EndpointId, u64>>>,
    #[debug(skip)]
    _publisher: Option<Arc<AbortOnDropHandle<()>>>,
}

impl HandleDirectory {
    /// A builder for the directory at `url`.
    pub fn builder(url: Url) -> HandleDirectoryBuilder {
        HandleDirectoryBuilder {
            url,
            publish: true,
            lifetime: DEFAULT_STATEMENT_LIFETIME,
            republish_interval: DEFAULT_REPUBLISH_INTERVAL,
            filter: AddrFilter::unfiltered(),
            dns_resolver: None,
        }
    }

    /// The newest `issued_at` accepted for `endpoint_id` so far, if any.
    pub fn high_water(&self, endpoint_id: EndpointId) -> Option<u64> {
        self.high_water
            .lock()
            .expect("poisoned")
            .get(&endpoint_id)
            .copied()
    }

    /// Fetches and checks the statements for `endpoint_id`, and raises its high-water
    /// mark to the one chosen.
    pub async fn lookup(
        &self,
        endpoint_id: EndpointId,
    ) -> Result<AddressStatement, HandleDirectoryError> {
        let candidates = self.client.get(endpoint_id).await?;
        let mark = self.high_water(endpoint_id);
        let statement = select(&candidates, endpoint_id, now_micros(), mark)
            .map_err(HandleDirectoryError::Select)?;
        let mut marks = self.high_water.lock().expect("poisoned");
        let entry = marks.entry(endpoint_id).or_insert(0);
        *entry = (*entry).max(statement.issued_at());
        Ok(statement)
    }
}

impl AddressLookup for HandleDirectory {
    fn publish(&self, data: &EndpointData) {
        let data = data.apply_filter(&self.filter).into_owned();
        self.watchable.set(Some(data)).ok();
    }

    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<BoxStream<Result<AddressLookupItem, AddressLookupError>>> {
        let this = self.clone();
        let fut = async move {
            let statement = this
                .lookup(endpoint_id)
                .await
                .map_err(|err| AddressLookupError::from_err(PROVENANCE, err))?;
            Ok(AddressLookupItem::new(
                statement.endpoint_info(),
                PROVENANCE,
                Some(statement.issued_at()),
            ))
        };
        Some(Box::pin(n0_future::stream::once_future(fut)))
    }
}

#[derive(derive_more::Debug)]
struct PublisherService {
    #[debug("Identity")]
    identity: Identity,
    client: HandleDirectoryClient,
    watcher: n0_watcher::Direct<Option<EndpointData>>,
    lifetime: Duration,
    republish_interval: Duration,
}

impl PublisherService {
    async fn run(mut self) {
        let mut failed_attempts = 0u64;
        let republish = time::sleep(Duration::MAX);
        tokio::pin!(republish);
        let mut last_issued = 0u64;
        loop {
            if !self.watcher.is_connected() {
                break;
            }
            if let Some(data) = self.watcher.get() {
                // `issued_at` is the statement's version: it must rise even if the clock
                // reads the same microsecond twice.
                let issued_at = now_micros().max(last_issued + 1);
                match self.publish_once(&data, issued_at).await {
                    Ok(()) => {
                        last_issued = issued_at;
                        failed_attempts = 0;
                        republish
                            .as_mut()
                            .reset(Instant::now() + self.republish_interval);
                    }
                    Err(err) => {
                        failed_attempts += 1;
                        let retry_after = Duration::from_secs(failed_attempts.min(60));
                        republish.as_mut().reset(Instant::now() + retry_after);
                        warn!(%err, ?retry_after, "failed to publish address statement");
                    }
                }
            }
            tokio::select! {
                res = self.watcher.updated() => match res {
                    Ok(_) => debug!("publish address statement (addresses changed)"),
                    Err(Disconnected { .. }) => break,
                },
                _ = &mut republish => debug!("publish address statement (interval elapsed)"),
            }
        }
    }

    async fn publish_once(
        &self,
        data: &EndpointData,
        issued_at: u64,
    ) -> Result<(), HandleDirectoryError> {
        let expires_at = issued_at + self.lifetime.as_micros() as u64;
        let statement = AddressStatement::sign(&self.identity, data, issued_at, expires_at)
            .map_err(HandleDirectoryError::Sign)?;
        self.client.put(&statement).await
    }
}

#[cfg(test)]
mod tests;
