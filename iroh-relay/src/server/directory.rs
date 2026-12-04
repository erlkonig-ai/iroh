//! The signed-address directory, served on the relay's own origin.
//!
//! Endpoints named by a key handle publish where they can be reached as signed
//! [`AddressStatement`]s, and peers that know only the handle look them up here (see
//! `iroh::address_lookup::handle_directory` for the client). The directory holds no key
//! and decides nothing a reader has to trust: every statement verifies against the
//! handle it was asked for, wherever the bytes came from. What the directory adds is
//! availability, and the high-water marks that refuse an older statement once a newer
//! one was accepted.
//!
//! Routes, under [`DIRECTORY_PATH`](crate::http::DIRECTORY_PATH):
//!
//! - `PUT /statements/<endpoint id>` with one statement as the body: `200` once it is
//!   held (and written to the state file, when there is one), `400` if it does not
//!   verify for that id now, `409` if a statement issued later is already known, `413`
//!   if the body is longer than [`MAX_STATEMENT_BYTES`], `429` if the endpoint's bucket
//!   is empty, `503` if the directory holds as many endpoints as it may.
//! - `GET /statements/<endpoint id>`: `200` with the statements held, framed by
//!   [`encode_response`], or `404` if there are none.
//!
//! # The state file
//!
//! With [`DirectoryConfig::state_path`] set, every statement the directory newly accepts
//! is appended to that file and synced before the `PUT` is answered. On start the file is
//! read back through [`AddressDirectory::restore`], which keeps the high-water mark of a
//! statement even after it has expired, so a restart neither forgets live statements nor
//! lets an older statement back in. The file is then rewritten with only the newest
//! statements per endpoint, and endpoints whose newest statement expired more than
//! [`DirectoryConfig::mark_retention`] ago are forgotten.
//!
//! The records are the statements' own bytes, each prefixed by its length (the framing
//! of [`encode_response`]). Every record is signed by its endpoint's key and is checked
//! again when it is read, so the file cannot carry a mark the key holder did not sign;
//! a torn last record (a crash during an append) is dropped.
//!
//! It is a plain file, not a pile: the relay does not depend on TribleSpace, and the
//! state is operational, statements that expire within an hour and the marks that
//! guard against their rollback.
//!
//! # Rate limits
//!
//! Each endpoint has a token bucket of [`DirectoryConfig::put_burst`] tokens, refilled
//! one per [`DirectoryConfig::put_refill`]. Only a `PUT` that changes what is held
//! takes a token, and only the key holder can sign a statement newer than the ones
//! held, so nobody else can empty an endpoint's bucket. An empty bucket refuses before
//! the body is verified. Lookups are not limited per client here.

use std::{
    collections::HashMap,
    fmt,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use http::{Method, StatusCode, header::CONTENT_TYPE, response::Builder as ResponseBuilder};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, body::Incoming};
use iroh_base::EndpointId;
use iroh_dns::address_statement::{
    AddressDirectory, AddressStatement, MAX_STATEMENT_BYTES, PutError, PutOutcome, encode_response,
};
use tracing::{debug, warn};

use super::http_server::{BytesBody, HyperResult};
use crate::http::DIRECTORY_PATH;

/// Configuration of the signed-address directory served beside the relay.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DirectoryConfig {
    /// Where accepted statements are kept across restarts. `None` keeps them in memory
    /// only, so a restart forgets statements and high-water marks.
    pub state_path: Option<PathBuf>,
    /// How many endpoints the directory keeps statements or marks for. A `PUT` for an
    /// endpoint it does not know yet is refused once it holds this many.
    pub max_endpoints: usize,
    /// How many statements an endpoint may publish in a burst.
    pub put_burst: u32,
    /// How long it takes to earn one more publication.
    pub put_refill: Duration,
    /// How long an endpoint is remembered after its newest statement expired. Read when
    /// the state file is compacted, at start.
    pub mark_retention: Duration,
}

impl Default for DirectoryConfig {
    /// In memory, 100 000 endpoints, a burst of 4 and one more every 60 s (a publisher
    /// republishes every 5 minutes and when its addresses change), marks kept 30 days.
    fn default() -> Self {
        Self {
            state_path: None,
            max_endpoints: 100_000,
            put_burst: 4,
            put_refill: Duration::from_secs(60),
            mark_retention: Duration::from_secs(30 * 24 * 60 * 60),
        }
    }
}

/// Where the state file's appends go: the open file, or in tests a file that fails.
pub(crate) trait Journal: Write + Send + fmt::Debug {
    /// Syncs what was written ([`File::sync_data`]).
    fn sync_data(&mut self) -> io::Result<()>;
    /// Cuts the file back to `len` bytes ([`File::set_len`]).
    fn set_len(&mut self, len: u64) -> io::Result<()>;
}

impl Journal for File {
    fn sync_data(&mut self) -> io::Result<()> {
        File::sync_data(self)
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        File::set_len(self, len)
    }
}

/// Opens the state file for appending, as a [`Journal`].
pub(crate) type OpenJournal = Arc<dyn Fn(File) -> Box<dyn Journal> + Send + Sync>;

/// The directory behind the `/statements/` route.
#[derive(Debug)]
pub(crate) struct Directory {
    config: DirectoryConfig,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    directory: AddressDirectory,
    /// The bytes of the newest statements accepted per endpoint, expired or not: what a
    /// compaction writes back. One normally, more on a same-`issued_at` conflict.
    newest: HashMap<EndpointId, Newest>,
    buckets: HashMap<EndpointId, Bucket>,
    file: Option<Box<dyn Journal>>,
}

#[derive(Debug)]
struct Newest {
    issued_at: u64,
    expires_at: u64,
    bytes: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// What a `PUT` came to, before it is turned into a response.
#[derive(Debug, PartialEq, Eq)]
enum PutResult {
    Held(PutOutcome),
    Refused(String),
    NotNewer(String),
    RateLimited,
    Full,
    Storage(String),
}

impl Directory {
    /// Opens the directory, reading and compacting its state file if it has one.
    pub(crate) fn open(config: DirectoryConfig) -> io::Result<Self> {
        Self::open_with(config, Arc::new(|file| Box::new(file)))
    }

    /// [`open`](Self::open), appending to the state file through `open_journal`.
    pub(crate) fn open_with(config: DirectoryConfig, open_journal: OpenJournal) -> io::Result<Self> {
        let mut state = State {
            directory: AddressDirectory::new(),
            newest: HashMap::new(),
            buckets: HashMap::new(),
            file: None,
        };
        if let Some(path) = &config.state_path {
            let now = now_micros();
            let retention = config.mark_retention.as_micros() as u64;
            let records = read_records(path)?;
            let read = records.len();
            for bytes in records {
                let statement = match AddressStatement::verify_signed(&bytes) {
                    Ok(statement) => statement,
                    Err(err) => {
                        warn!(path = %path.display(), "dropping a record that does not verify: {err}");
                        continue;
                    }
                };
                if statement.expires_at().saturating_add(retention) <= now {
                    continue;
                }
                match state.directory.restore(&bytes, now) {
                    Ok(_) => state.note_newest(&statement, bytes),
                    Err(PutError::NotNewer { .. }) => {}
                    Err(err) => warn!("dropping a record: {err}"),
                }
            }
            compact(path, state.newest.values().flat_map(|n| n.bytes.iter()))?;
            state.file = Some(open_journal(OpenOptions::new().append(true).open(path)?));
            debug!(
                path = %path.display(),
                read,
                endpoints = state.directory.endpoints(),
                "directory state restored"
            );
        }
        Ok(Self {
            config,
            state: Mutex::new(state),
        })
    }

    /// Serves a request whose path starts with `/statements/`.
    pub(crate) async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        response: ResponseBuilder,
    ) -> HyperResult<Response<BytesBody>> {
        let Some(endpoint_id) = request
            .uri()
            .path()
            .strip_prefix(DIRECTORY_PATH)
            .and_then(|rest| rest.strip_prefix('/'))
            .filter(|id| !id.contains('/'))
            .and_then(|id| id.parse::<EndpointId>().ok())
        else {
            return reply(response, StatusCode::BAD_REQUEST, "not an endpoint id");
        };
        match *request.method() {
            Method::GET => {
                let held = self.get(endpoint_id, now_micros());
                if held.is_empty() {
                    return reply(response, StatusCode::NOT_FOUND, "no statement held");
                }
                let body = encode_response(held.iter().map(Vec::as_slice));
                let body: BytesBody = Box::new(Full::from(body));
                response
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .header(http::header::CACHE_CONTROL, "no-store")
                    .body(body)
                    .map_err(Into::into)
            }
            Method::PUT => {
                if self.bucket_empty(endpoint_id) {
                    return reply(
                        response,
                        StatusCode::TOO_MANY_REQUESTS,
                        "publishing too often",
                    );
                }
                let body = match Limited::new(request.into_body(), MAX_STATEMENT_BYTES)
                    .collect()
                    .await
                {
                    Ok(body) => body.to_bytes(),
                    Err(err) if err.is::<http_body_util::LengthLimitError>() => {
                        return reply(
                            response,
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "longer than a statement may be",
                        );
                    }
                    Err(err) => {
                        return reply(response, StatusCode::BAD_REQUEST, &err.to_string());
                    }
                };
                let this = self.clone();
                let result =
                    tokio::task::spawn_blocking(move || this.put(endpoint_id, &body, now_micros()))
                        .await
                        .unwrap_or_else(|err| PutResult::Storage(err.to_string()));
                match result {
                    PutResult::Held(outcome) => {
                        let text = match outcome {
                            PutOutcome::Stored => "stored",
                            PutOutcome::Unchanged => "unchanged",
                            PutOutcome::Conflicting => "conflicting",
                        };
                        reply(response, StatusCode::OK, text)
                    }
                    PutResult::Refused(why) => reply(response, StatusCode::BAD_REQUEST, &why),
                    PutResult::NotNewer(why) => reply(response, StatusCode::CONFLICT, &why),
                    PutResult::RateLimited => reply(
                        response,
                        StatusCode::TOO_MANY_REQUESTS,
                        "publishing too often",
                    ),
                    PutResult::Full => reply(
                        response,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the directory holds as many endpoints as it may",
                    ),
                    PutResult::Storage(why) => {
                        warn!("directory state not written: {why}");
                        reply(response, StatusCode::INTERNAL_SERVER_ERROR, "not stored")
                    }
                }
            }
            _ => reply(response, StatusCode::METHOD_NOT_ALLOWED, "GET or PUT"),
        }
    }

    fn get(&self, endpoint_id: EndpointId, now: u64) -> Vec<Vec<u8>> {
        let mut state = self.state.lock().expect("poisoned");
        state
            .directory
            .get(endpoint_id, now)
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect()
    }

    fn bucket_empty(&self, endpoint_id: EndpointId) -> bool {
        let mut state = self.state.lock().expect("poisoned");
        let config = &self.config;
        state
            .buckets
            .get_mut(&endpoint_id)
            .is_some_and(|bucket| bucket.refill(config, Instant::now()) < 1.0)
    }

    fn put(&self, endpoint_id: EndpointId, bytes: &[u8], now: u64) -> PutResult {
        let mut state = self.state.lock().expect("poisoned");
        let state = &mut *state;
        if !state.directory.knows(endpoint_id)
            && state.directory.endpoints() >= self.config.max_endpoints
        {
            return PutResult::Full;
        }
        let at = Instant::now();
        if let Some(bucket) = state.buckets.get_mut(&endpoint_id)
            && bucket.refill(&self.config, at) < 1.0
        {
            return PutResult::RateLimited;
        }
        let outcome = match state.directory.put(endpoint_id, bytes, now) {
            Ok(outcome) => outcome,
            Err(err @ PutError::NotNewer { .. }) => return PutResult::NotNewer(err.to_string()),
            Err(err) => return PutResult::Refused(err.to_string()),
        };
        if outcome == PutOutcome::Unchanged {
            return PutResult::Held(outcome);
        }
        let bucket = state.buckets.entry(endpoint_id).or_insert(Bucket {
            tokens: self.config.put_burst as f64,
            at,
        });
        bucket.refill(&self.config, at);
        bucket.tokens -= 1.0;
        let statement = AddressStatement::verify_signed(bytes).expect("verified by put");
        state.note_newest(&statement, bytes.to_vec());
        if let Some(file) = &mut state.file
            && let Err(err) = append(&mut **file, bytes)
        {
            return PutResult::Storage(err.to_string());
        }
        PutResult::Held(outcome)
    }
}

impl State {
    fn note_newest(&mut self, statement: &AddressStatement, bytes: Vec<u8>) {
        let newest = self
            .newest
            .entry(statement.endpoint_id())
            .or_insert_with(|| Newest {
                issued_at: statement.issued_at(),
                expires_at: statement.expires_at(),
                bytes: Vec::new(),
            });
        if statement.issued_at() > newest.issued_at {
            newest.issued_at = statement.issued_at();
            newest.expires_at = statement.expires_at();
            newest.bytes.clear();
        }
        if statement.issued_at() == newest.issued_at && !newest.bytes.contains(&bytes) {
            newest.expires_at = newest.expires_at.max(statement.expires_at());
            newest.bytes.push(bytes);
        }
    }
}

impl Bucket {
    /// Adds the tokens earned since the last refill and returns the balance.
    fn refill(&mut self, config: &DirectoryConfig, at: Instant) -> f64 {
        let earned = at.saturating_duration_since(self.at).as_secs_f64()
            / config.put_refill.as_secs_f64().max(f64::MIN_POSITIVE);
        self.tokens = (self.tokens + earned).min(config.put_burst as f64);
        self.at = at;
        self.tokens
    }
}

fn reply(
    response: ResponseBuilder,
    status: StatusCode,
    text: &str,
) -> HyperResult<Response<BytesBody>> {
    let body: BytesBody = Box::new(Full::from(text.to_string()));
    response
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(body)
        .map_err(Into::into)
}

/// One record: the statement's length as 4 bytes big-endian, then its bytes.
fn append(file: &mut dyn Journal, bytes: &[u8]) -> io::Result<()> {
    let mut record = Vec::with_capacity(4 + bytes.len());
    record.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    record.extend_from_slice(bytes);
    file.write_all(&record)?;
    file.sync_data()
}

/// The records in the state file, stopping at a torn or malformed tail.
fn read_records(path: &Path) -> io::Result<Vec<Vec<u8>>> {
    let mut data = Vec::new();
    match File::open(path) {
        Ok(mut file) => {
            file.read_to_end(&mut data)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    }
    let mut records = Vec::new();
    let mut rest = data.as_slice();
    while !rest.is_empty() {
        let Some((len, tail)) = rest.split_at_checked(4) else {
            warn!(path = %path.display(), "dropping a torn record at the end");
            break;
        };
        let len = u32::from_be_bytes(len.try_into().expect("4 bytes")) as usize;
        if len > MAX_STATEMENT_BYTES {
            warn!(path = %path.display(), len, "dropping the rest of the file: a record is too long");
            break;
        }
        let Some((record, tail)) = tail.split_at_checked(len) else {
            warn!(path = %path.display(), "dropping a torn record at the end");
            break;
        };
        records.push(record.to_vec());
        rest = tail;
    }
    Ok(records)
}

/// Rewrites the state file with `records`: written beside it, synced, renamed over it,
/// and the directory synced, so a crash leaves either the old file or the new one.
fn compact<'a>(path: &Path, records: impl Iterator<Item = &'a Vec<u8>>) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".compacting");
    let tmp = PathBuf::from(tmp_name);
    {
        let mut file = File::create(&tmp)?;
        for bytes in records {
            file.write_all(&(bytes.len() as u32).to_be_bytes())?;
            file.write_all(bytes)?;
        }
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use iroh_base::{Identity, MlDsa44SecretKey, TransportAddr};
    use iroh_dns::endpoint_info::EndpointData;

    use super::*;

    const MINUTE: u64 = 60 * 1_000_000;

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "iroh-relay-{name}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("statements")
    }

    fn frame(file: &mut File, bytes: &[u8]) {
        file.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
        file.write_all(bytes).unwrap();
    }

    #[test]
    fn a_torn_tail_is_dropped_and_the_rest_read() {
        let path = temp_path("torn");
        let mut file = File::create(&path).unwrap();
        frame(&mut file, b"first");
        frame(&mut file, b"second");
        file.write_all(&100u32.to_be_bytes()).unwrap();
        file.write_all(b"torn").unwrap();
        drop(file);
        assert_eq!(
            read_records(&path).unwrap(),
            vec![b"first".to_vec(), b"second".to_vec()]
        );
        assert!(read_records(&path.with_file_name("absent")).unwrap().is_empty());
    }

    /// What the next operations on a [`Faulty`] file do.
    #[derive(Debug, Default)]
    struct Faults {
        /// Accept this many more bytes, then fail every write (a full disk): a record
        /// longer than that is written in part.
        write_budget: Option<usize>,
        /// Fail this many syncs.
        failing_syncs: usize,
        /// Fail this many `set_len`s.
        failing_set_lens: usize,
    }

    /// The real state file, failing as its [`Faults`] say.
    #[derive(Debug)]
    struct Faulty {
        file: File,
        faults: Arc<Mutex<Faults>>,
    }

    impl Write for Faulty {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut faults = self.faults.lock().unwrap();
            match &mut faults.write_budget {
                None => self.file.write(buf),
                Some(0) => Err(io::Error::other("injected: no space left")),
                Some(budget) => {
                    let n = self.file.write(&buf[..buf.len().min(*budget)])?;
                    *budget -= n;
                    Ok(n)
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }

    impl Journal for Faulty {
        fn sync_data(&mut self) -> io::Result<()> {
            let mut faults = self.faults.lock().unwrap();
            if faults.failing_syncs > 0 {
                faults.failing_syncs -= 1;
                return Err(io::Error::other("injected: sync failed"));
            }
            self.file.sync_data()
        }

        fn set_len(&mut self, len: u64) -> io::Result<()> {
            let mut faults = self.faults.lock().unwrap();
            if faults.failing_set_lens > 0 {
                faults.failing_set_lens -= 1;
                return Err(io::Error::other("injected: set_len failed"));
            }
            self.file.set_len(len)
        }
    }

    fn config(path: &Path) -> DirectoryConfig {
        DirectoryConfig {
            state_path: Some(path.to_path_buf()),
            put_burst: 1000,
            ..DirectoryConfig::default()
        }
    }

    fn open_faulty(config: DirectoryConfig) -> (Directory, Arc<Mutex<Faults>>) {
        let faults = Arc::new(Mutex::new(Faults::default()));
        let shared = faults.clone();
        let directory = Directory::open_with(
            config,
            Arc::new(move |file| {
                Box::new(Faulty {
                    file,
                    faults: shared.clone(),
                })
            }),
        )
        .expect("open");
        (directory, faults)
    }

    fn identity(seed: u8) -> Identity {
        MlDsa44SecretKey::from_seed(&[seed; 32])
            .expect("ML-DSA-44 key from seed")
            .into()
    }

    /// A statement for `identity` saying it is at port `port`.
    fn signed(identity: &Identity, port: u16, issued_at: u64, expires_at: u64) -> Vec<u8> {
        let data = EndpointData::from_iter([TransportAddr::Ip(
            format!("192.0.2.7:{port}").parse().unwrap(),
        )]);
        AddressStatement::sign(identity, &data, issued_at, expires_at)
            .expect("sign")
            .as_bytes()
            .to_vec()
    }

    /// What is served for `identity`, as a sorted list of statement bytes.
    fn served(directory: &Directory, identity: &Identity, now: u64) -> Vec<Vec<u8>> {
        let mut held = directory.get(identity.endpoint_id(), now);
        held.sort();
        held
    }

    fn sorted(mut statements: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        statements.sort();
        statements
    }

    fn put(directory: &Directory, identity: &Identity, bytes: &[u8], now: u64) -> PutResult {
        directory.put(identity.endpoint_id(), bytes, now)
    }

    fn is_storage(result: &PutResult) -> bool {
        matches!(result, PutResult::Storage(_))
    }

    /// A failed sync leaves nothing in memory, a retry of the same bytes is written,
    /// and a restart serves it.
    #[test]
    fn a_failed_sync_changes_nothing_and_a_retry_is_written() {
        let path = temp_path("sync");
        let (directory, faults) = open_faulty(config(&path));
        let key = identity(1);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let a = signed(&key, 1, t, t + 15 * MINUTE);
        let b = signed(&key, 2, t + 1, t + 15 * MINUTE);
        assert_eq!(put(&directory, &key, &a, t), PutResult::Held(PutOutcome::Stored));

        faults.lock().unwrap().failing_syncs = 1;
        assert!(is_storage(&put(&directory, &key, &b, t + 2)));
        assert_eq!(served(&directory, &key, t + 2), vec![a.clone()], "not durable, not served");

        assert_eq!(
            put(&directory, &key, &b, t + 3),
            PutResult::Held(PutOutcome::Stored),
            "the retry is written, not answered Unchanged"
        );
        assert_eq!(served(&directory, &key, t + 3), vec![b.clone()]);
        drop(directory);

        let restarted = Directory::open(config(&path)).expect("reopen");
        assert_eq!(served(&restarted, &key, t + 4), vec![b]);
    }

    /// An equal-time conflict that was durable is never replaced by one of its sides,
    /// whatever the writes in between do; and a conflicting statement whose write
    /// failed is served only once its retry is durable.
    #[test]
    fn a_durable_conflict_survives_a_failed_write_a_retry_and_restarts() {
        let path = temp_path("conflict");
        let (directory, faults) = open_faulty(config(&path));
        let key = identity(2);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let a = signed(&key, 1, t, t + 15 * MINUTE);
        let b = signed(&key, 2, t, t + 15 * MINUTE);
        let c = signed(&key, 3, t, t + 15 * MINUTE);
        assert_eq!(put(&directory, &key, &a, t), PutResult::Held(PutOutcome::Stored));
        assert_eq!(served(&directory, &key, t), vec![a.clone()]);

        // B conflicts with A; its write fails part way.
        faults.lock().unwrap().write_budget = Some(100);
        assert!(is_storage(&put(&directory, &key, &b, t + 1)));
        faults.lock().unwrap().write_budget = None;
        assert_eq!(served(&directory, &key, t + 1), vec![a.clone()], "only A is durable");

        // B again: written now, so both are served.
        assert_eq!(
            put(&directory, &key, &b, t + 2),
            PutResult::Held(PutOutcome::Conflicting)
        );
        assert_eq!(served(&directory, &key, t + 2), sorted(vec![a.clone(), b.clone()]));
        drop(directory);

        let (restarted, faults) = open_faulty(config(&path));
        assert_eq!(
            served(&restarted, &key, t + 3),
            sorted(vec![a.clone(), b.clone()]),
            "the durable conflict, after a restart"
        );

        // C conflicts with both; its sync fails, and its retry is answered.
        faults.lock().unwrap().failing_syncs = 1;
        assert!(is_storage(&put(&restarted, &key, &c, t + 4)));
        assert_eq!(served(&restarted, &key, t + 4), sorted(vec![a.clone(), b.clone()]));
        assert_eq!(
            put(&restarted, &key, &c, t + 5),
            PutResult::Held(PutOutcome::Conflicting)
        );
        drop(restarted);

        let again = Directory::open(config(&path)).expect("reopen");
        assert_eq!(served(&again, &key, t + 6), sorted(vec![a, b, c]));
    }

    /// After a write that stopped part way through a record, a later record is not
    /// appended behind the partial one: it survives a restart.
    #[test]
    fn a_partial_append_is_cut_back_and_later_records_survive() {
        let path = temp_path("partial");
        let (directory, faults) = open_faulty(config(&path));
        let key = identity(3);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let a = signed(&key, 1, t, t + 15 * MINUTE);
        let b = signed(&key, 2, t + 1, t + 15 * MINUTE);
        let c = signed(&key, 3, t + 2, t + 15 * MINUTE);
        assert_eq!(put(&directory, &key, &a, t), PutResult::Held(PutOutcome::Stored));

        faults.lock().unwrap().write_budget = Some(10);
        assert!(is_storage(&put(&directory, &key, &b, t + 3)));
        faults.lock().unwrap().write_budget = None;

        assert_eq!(put(&directory, &key, &c, t + 4), PutResult::Held(PutOutcome::Stored));
        drop(directory);

        let restarted = Directory::open(config(&path)).expect("reopen");
        assert_eq!(served(&restarted, &key, t + 5), vec![c]);
    }

    /// If the file cannot be cut back, nothing is written until it can.
    #[test]
    fn a_file_that_cannot_be_cut_back_takes_no_records_until_it_can() {
        let path = temp_path("uncut");
        let (directory, faults) = open_faulty(config(&path));
        let key = identity(4);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let a = signed(&key, 1, t, t + 15 * MINUTE);
        let b = signed(&key, 2, t + 1, t + 15 * MINUTE);
        let c = signed(&key, 3, t + 2, t + 15 * MINUTE);
        assert_eq!(put(&directory, &key, &a, t), PutResult::Held(PutOutcome::Stored));

        {
            let mut f = faults.lock().unwrap();
            f.write_budget = Some(10);
            f.failing_set_lens = 2;
        }
        assert!(is_storage(&put(&directory, &key, &b, t + 3)));
        faults.lock().unwrap().write_budget = None;
        let partial = std::fs::metadata(&path).unwrap().len();
        // The cut fails again: C is refused and not written behind the partial record.
        assert!(is_storage(&put(&directory, &key, &c, t + 4)));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), partial);
        assert_eq!(served(&directory, &key, t + 4), vec![a.clone()]);
        // The cut works now: C is written.
        assert_eq!(put(&directory, &key, &c, t + 5), PutResult::Held(PutOutcome::Stored));
        drop(directory);

        let restarted = Directory::open(config(&path)).expect("reopen");
        assert_eq!(served(&restarted, &key, t + 6), vec![c]);
    }

    /// Endpoints past their retention free their slots in a running directory.
    #[test]
    fn expired_endpoints_free_their_slots_while_running() {
        let path = temp_path("prune");
        let (directory, _faults) = open_faulty(DirectoryConfig {
            max_endpoints: 2,
            mark_retention: Duration::from_secs(60),
            ..config(&path)
        });
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let (one, two, three) = (identity(5), identity(6), identity(7));
        for key in [&one, &two] {
            let s = signed(key, 1, t, t + MINUTE);
            assert_eq!(put(&directory, key, &s, t), PutResult::Held(PutOutcome::Stored));
        }
        let early = signed(&three, 1, t, t + 15 * MINUTE);
        assert_eq!(put(&directory, &three, &early, t + 1), PutResult::Full);

        // One minute to expire, one more of retention: both slots are free.
        let late = t + 2 * MINUTE + 1;
        let s = signed(&three, 2, late, late + 15 * MINUTE);
        assert_eq!(put(&directory, &three, &s, late), PutResult::Held(PutOutcome::Stored));
        assert_eq!(directory.state.lock().unwrap().directory.endpoints(), 1);
    }

    /// The state file stays within its bound while one endpoint keeps republishing,
    /// and a restart reads back the newest statement.
    #[test]
    fn the_state_file_is_compacted_while_running() {
        let path = temp_path("compact");
        let (directory, _faults) = open_faulty(config(&path));
        let key = identity(8);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let mut last = Vec::new();
        let mut largest = 0;
        for i in 0..100u64 {
            last = signed(&key, 1 + i as u16, t + i, t + 15 * MINUTE);
            assert_eq!(
                put(&directory, &key, &last, t + i),
                PutResult::Held(PutOutcome::Stored)
            );
            largest = largest.max(std::fs::metadata(&path).unwrap().len());
        }
        let record = 4 + last.len() as u64;
        // At most four times what a rewrite leaves, plus 64 KiB, plus the record that
        // crossed the line.
        let bound = 4 * record + 64 * 1024 + record;
        assert!(largest <= bound, "the file reached {largest} bytes, bound {bound}");
        drop(directory);

        let restarted = Directory::open(config(&path)).expect("reopen");
        assert_eq!(served(&restarted, &key, t + 100), vec![last]);
    }
}
