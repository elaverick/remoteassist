use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{
        DefaultBodyLimit,
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Path, State,
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use dashmap::DashMap;
use futures_util::SinkExt;
use hmac::{Hmac, Mac};
use rand::{rng, RngCore};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::Sha256;
use tokio::sync::{broadcast, Notify, OwnedSemaphorePermit, Semaphore};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    set_header::SetResponseHeaderLayer,
    trace::TraceLayer,
};
use uuid::Uuid;
use url::Url;

mod pairing;
use pairing::{
    constant_time_eq, generate_code, hash_secret, new_secret, normalize_code,
    CODE_TTL_SECONDS,
};

// The HTTP API only accepts tiny JSON control requests; cap bodies well below
// Axum's larger default to reduce memory and parsing exposure.
const MAX_HTTP_BODY_BYTES: usize = 1024;
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT: u32 = 12;
const GLOBAL_PAIRING_RATE_LIMIT: u32 = 120;
const GLOBAL_CREATE_RATE_LIMIT: u32 = 300;
const GLOBAL_WEBSOCKET_RATE_LIMIT: u32 = 1_200;
const MAX_ACTIVE_SESSIONS: usize = 2_000;
const WEBSOCKET_RATE_LIMIT: u32 = 60;
const SIGNAL_MESSAGE_WINDOW: Duration = Duration::from_secs(10);
const SIGNAL_MESSAGE_LIMIT: u32 = 120;
const SESSION_TTL: Duration = Duration::from_secs(4 * 60 * 60);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
const RECIPIENT_READY_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
struct AppState {
    sessions: Arc<DashMap<Uuid, Arc<Session>>>,
    codes: Arc<DashMap<String, Uuid>>,
    rates: Arc<DashMap<String, RateBucket>>,
    allowed_origins: Arc<Vec<String>>,
    trust_proxy: bool,
    pairing_pepper: Arc<[u8; 32]>,
    session_slots: Arc<Semaphore>,
    turn_config: Option<TurnConfig>,
}

struct Session {
    recipient_token_hash: [u8; 32],
    operator_token_hash: MutexOption,
    _capacity_permit: Option<OwnedSemaphorePermit>,
    recipient_connected: AtomicBool,
    operator_connected: AtomicBool,
    pairing_redeemed: AtomicBool,
    operator_joined_notified: AtomicBool,
    recipient_ready: Notify,
    offer_sent: AtomicBool,
    answer_sent: AtomicBool,
    recipient_approved: AtomicBool,
    ended: AtomicBool,
    pairing_expires_at: Instant,
    session_expires_at: Instant,
    turn_expires_unix: u64,
    relay: broadcast::Sender<RelayEnvelope>,
}

struct RateBucket {
    window_started: Instant,
    attempts: u32,
}

#[derive(Clone)]
struct TurnConfig {
    urls: Vec<String>,
    shared_secret: Arc<String>,
}

#[derive(Serialize, Clone)]
struct IceServer {
    urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<String>,
    #[serde(rename = "credentialType", skip_serializing_if = "Option::is_none")]
    credential_type: Option<String>,
}

struct MutexOption(std::sync::Mutex<Option<[u8; 32]>>);

impl MutexOption {
    fn new(value: Option<[u8; 32]>) -> Self {
        Self(std::sync::Mutex::new(value))
    }

    fn set(&self, value: [u8; 32]) {
        *self.0.lock().expect("token mutex poisoned") = Some(value);
    }

    fn matches(&self, value: &[u8; 32]) -> bool {
        self.0
            .lock()
            .expect("token mutex poisoned")
            .as_ref()
            .is_some_and(|stored| constant_time_eq(stored, value))
    }
}

#[derive(Serialize)]
struct CreateResponse {
    session_id: Uuid,
    code: String,
    recipient_token: String,
    expires_in_seconds: u64,
    ice_servers: Vec<IceServer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinRequest {
    code: String,
}

#[derive(Serialize)]
struct JoinResponse {
    session_id: Uuid,
    operator_token: String,
    expires_in_seconds: u64,
    ice_servers: Vec<IceServer>,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientEnvelope {
    kind: String,
    payload: serde_json::Value,
    sequence: u64,
}

#[derive(Clone, Serialize)]
struct RelayEnvelope {
    kind: String,
    payload: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthMessage {
    kind: String,
    token: String,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "remoteassist_signalling=info,tower_http=info".into()),
        )
        .init();

    let configured_origins = std::env::var("RA_ALLOWED_ORIGINS").unwrap_or_default();
    let allowed_origins = match parse_allowed_origins(&configured_origins) {
        Ok(origins) => origins,
        Err(error) => {
            tracing::error!(%error, "Invalid RA_ALLOWED_ORIGINS configuration");
            std::process::exit(2);
        }
    };

    if allowed_origins.is_empty() {
        tracing::warn!("RA_ALLOWED_ORIGINS is empty; browser requests will be rejected");
    }

    let cors_origins = allowed_origins
        .iter()
        .map(|origin| origin.parse().expect("origin was validated"))
        .collect::<Vec<axum::http::HeaderValue>>();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(cors_origins))
        .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
        .allow_headers([axum::http::header::CONTENT_TYPE]);

    let trust_proxy = std::env::var("RA_TRUST_PROXY")
        .map(|value| value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let turn_urls = std::env::var("RA_TURN_URLS").unwrap_or_default();
    let turn_secret = std::env::var("RA_TURN_SHARED_SECRET").unwrap_or_default();
    let turn_config = match parse_turn_config(&turn_urls, &turn_secret) {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(%error, "Invalid TURN configuration");
            std::process::exit(2);
        }
    };

    let mut pairing_pepper = [0u8; 32];
    rng().fill_bytes(&mut pairing_pepper);

    let state = AppState {
        sessions: Arc::new(DashMap::new()),
        codes: Arc::new(DashMap::new()),
        rates: Arc::new(DashMap::new()),
        allowed_origins: Arc::new(allowed_origins),
        trust_proxy,
        pairing_pepper: Arc::new(pairing_pepper),
        session_slots: Arc::new(Semaphore::new(MAX_ACTIVE_SESSIONS)),
        turn_config,
    };

    let cleanup_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
        loop {
            interval.tick().await;
            prune_expired(&cleanup_state);
        }
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/sessions", post(create_session))
        .route("/api/sessions/join", post(join_session))
        .route("/ws/{id}", get(websocket))
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(cors)
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        ))
        .layer(TraceLayer::new_for_http());

    let addr = std::env::var("RA_BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind signalling listener");
    tracing::info!(address = %addr, "RemoteAssist signalling service listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("serve signalling service");
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

fn unix_time_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn parse_turn_url(raw: &str) -> Result<String, String> {
    let (scheme, remainder) = if let Some(value) = raw.strip_prefix("turns:") {
        ("turns:", value)
    } else if let Some(value) = raw.strip_prefix("turn:") {
        ("turn:", value)
    } else {
        return Err("TURN URLs must use turn: or turns:".to_owned());
    };
    let (authority, query) = remainder.split_once('?').unwrap_or((remainder, ""));
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('#')
        || authority.contains('\\')
    {
        return Err("TURN URL must contain only a host, optional port and supported transport query".to_owned());
    }
    let parsed = Url::parse(&format!("https://{authority}/"))
        .map_err(|_| "TURN URL has an invalid host or port".to_owned())?;
    if parsed.host_str().is_none()
        || parsed.username() != ""
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("TURN URL has an invalid host or port".to_owned());
    }
    let suffix = match query {
        "" => String::new(),
        "transport=udp" | "transport=tcp" => format!("?{query}"),
        _ => return Err("TURN URL supports only transport=udp or transport=tcp".to_owned()),
    };
    Ok(format!("{scheme}{authority}{suffix}"))
}

fn parse_turn_config(urls: &str, shared_secret: &str) -> Result<Option<TurnConfig>, String> {
    let configured_urls = urls
        .split(',')
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(parse_turn_url)
        .collect::<Result<Vec<_>, _>>()?;
    if configured_urls.is_empty() && shared_secret.is_empty() {
        return Ok(None);
    }
    if configured_urls.is_empty() || shared_secret.is_empty() {
        return Err("RA_TURN_URLS and RA_TURN_SHARED_SECRET must be configured together".to_owned());
    }
    if shared_secret.len() < 32 {
        return Err("RA_TURN_SHARED_SECRET must contain at least 32 bytes".to_owned());
    }
    Ok(Some(TurnConfig {
        urls: configured_urls,
        shared_secret: Arc::new(shared_secret.to_owned()),
    }))
}

fn build_ice_servers(config: Option<&TurnConfig>, session_id: Uuid, expires_at: u64) -> Vec<IceServer> {
    // When self-hosted TURN is configured, use the same server for STUN
    // binding requests instead of disclosing the clients' public addresses to
    // an unrelated third-party STUN provider.
    let stun_url = config
        .and_then(|config| config.urls.first())
        .map(|turn_url| {
            let (scheme, remainder) = if let Some(value) = turn_url.strip_prefix("turns:") {
                ("stuns:", value)
            } else {
                ("stun:", turn_url.strip_prefix("turn:").unwrap_or(turn_url))
            };
            let authority = remainder.split('?').next().unwrap_or(remainder);
            format!("{scheme}{authority}")
        })
        .unwrap_or_else(|| "stun:stun.l.google.com:19302".to_owned());

    let mut servers = vec![IceServer {
        urls: vec![stun_url],
        username: None,
        credential: None,
        credential_type: None,
    }];
    if let Some(config) = config {
        let username = format!("{expires_at}:{session_id}");
        let mut mac = Hmac::<Sha1>::new_from_slice(config.shared_secret.as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(username.as_bytes());
        let credential = STANDARD.encode(mac.finalize().into_bytes());
        servers.push(IceServer {
            urls: config.urls.clone(),
            username: Some(username),
            credential: Some(credential),
            credential_type: Some("password".to_owned()),
        });
    }
    servers
}

fn parse_allowed_origins(raw: &str) -> Result<Vec<String>, String> {
    let mut origins = Vec::new();
    for configured in raw.split(',').map(str::trim).filter(|value| !value.is_empty()) {
        let parsed = Url::parse(configured)
            .map_err(|_| format!("not a valid URL origin: {configured}"))?;
        let canonical = parsed.origin().ascii_serialization();
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || canonical != configured
        {
            return Err(format!(
                "origin must be a canonical HTTPS origin without credentials or a path: {configured}"
            ));
        }
        if !origins.contains(&canonical) {
            origins.push(canonical);
        }
    }
    Ok(origins)
}

fn origin_allowed(state: &AppState, headers: &HeaderMap, allow_missing: bool) -> bool {
    match headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    {
        Some(origin) => state.allowed_origins.iter().any(|allowed| allowed == origin),
        None => allow_missing,
    }
}

fn client_ip(state: &AppState, peer: SocketAddr, headers: &HeaderMap) -> String {
    if state.trust_proxy {
        if let Some(forwarded) = headers
            .get("x-remote-addr")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .and_then(|value| value.parse::<IpAddr>().ok())
        {
            return forwarded.to_string();
        }
    }
    peer.ip().to_string()
}

fn rate_allowed(state: &AppState, key: String) -> bool {
    rate_allowed_limit(state, key, RATE_LIMIT)
}

fn rate_allowed_limit(state: &AppState, key: String, limit: u32) -> bool {
    let now = Instant::now();
    let mut bucket = state.rates.entry(key).or_insert(RateBucket {
        window_started: now,
        attempts: 0,
    });
    if now.duration_since(bucket.window_started) >= RATE_WINDOW {
        bucket.window_started = now;
        bucket.attempts = 0;
    }
    bucket.attempts = bucket.attempts.saturating_add(1);
    bucket.attempts <= limit
}

async fn create_session(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(_request): Json<CreateRequest>,
) -> Result<Json<CreateResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !origin_allowed(&state, &headers, false) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "origin_not_allowed",
            }),
        ));
    }
    let ip = client_ip(&state, peer, &headers);
    if !rate_allowed_limit(&state, "create:global".to_owned(), GLOBAL_CREATE_RATE_LIMIT)
        || !rate_allowed_limit(&state, format!("create:{ip}"), RATE_LIMIT)
    {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse { error: "try_later" }),
        ));
    }
    prune_expired(&state);
    let capacity_permit = state
        .session_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse { error: "service_busy" }),
            )
        })?;
    let mut id_bytes = [0u8; 16];
    rng().fill_bytes(&mut id_bytes);
    let id = Uuid::from_bytes(id_bytes);
    let recipient_token = new_secret();
    let (relay, _) = broadcast::channel(128);

    let code = loop {
        let candidate = generate_code();
        let digest = pairing_code_digest(&state.pairing_pepper, &candidate);
        if let dashmap::mapref::entry::Entry::Vacant(entry) = state.codes.entry(digest.clone()) {
            entry.insert(id);
            break candidate;
        }
    };

    let now = Instant::now();
    let turn_expires_unix = unix_time_now().saturating_add(SESSION_TTL.as_secs());
    let session = Arc::new(Session {
        recipient_token_hash: hash_secret(&recipient_token),
        operator_token_hash: MutexOption::new(None),
        _capacity_permit: Some(capacity_permit),
        recipient_connected: AtomicBool::new(false),
        operator_connected: AtomicBool::new(false),
        pairing_redeemed: AtomicBool::new(false),
        operator_joined_notified: AtomicBool::new(false),
        recipient_ready: Notify::new(),
        offer_sent: AtomicBool::new(false),
        answer_sent: AtomicBool::new(false),
        recipient_approved: AtomicBool::new(false),
        ended: AtomicBool::new(false),
        pairing_expires_at: now + Duration::from_secs(CODE_TTL_SECONDS),
        session_expires_at: now + SESSION_TTL,
        turn_expires_unix,
        relay,
    });
    state.sessions.insert(id, session);

    Ok(Json(CreateResponse {
        session_id: id,
        code,
        recipient_token,
        expires_in_seconds: CODE_TTL_SECONDS,
        ice_servers: build_ice_servers(state.turn_config.as_ref(), id, turn_expires_unix),
    }))
}

async fn join_session(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<JoinRequest>,
) -> Result<Json<JoinResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !origin_allowed(&state, &headers, false) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "origin_not_allowed",
            }),
        ));
    }
    let ip = client_ip(&state, peer, &headers);
    if !rate_allowed_limit(&state, "join:global".to_owned(), GLOBAL_PAIRING_RATE_LIMIT)
        || !rate_allowed(&state, format!("join:{ip}"))
    {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse { error: "try_later" }),
        ));
    }
    prune_expired(&state);

    let code = normalize_code(&request.code).ok_or_else(unavailable)?;
    let digest = pairing_code_digest(&state.pairing_pepper, &code);
    let (_, id) = state.codes.remove(&digest).ok_or_else(unavailable)?;
    let session = state
        .sessions
        .get(&id)
        .map(|entry| Arc::clone(entry.value()))
        .ok_or_else(unavailable)?;

    if Instant::now() >= session.pairing_expires_at || session.ended.load(Ordering::SeqCst) {
        state.sessions.remove(&id);
        return Err(unavailable());
    }

    let operator_token = new_secret();
    session.pairing_redeemed.store(true, Ordering::SeqCst);
    session
        .operator_token_hash
        .set(hash_secret(&operator_token));

    Ok(Json(JoinResponse {
        session_id: id,
        operator_token,
        expires_in_seconds: SESSION_TTL.as_secs(),
        ice_servers: build_ice_servers(state.turn_config.as_ref(), id, session.turn_expires_unix),
    }))
}

fn prune_expired(state: &AppState) {
    let now = Instant::now();
    state.sessions.retain(|_, session| {
        session.session_expires_at > now
            && !session.ended.load(Ordering::SeqCst)
            && (session.pairing_expires_at > now
                || session.pairing_redeemed.load(Ordering::SeqCst))
    });
    state.codes.retain(|_, id| {
        state.sessions.get(id).is_some_and(|session| session.pairing_expires_at > now)
    });
    state.rates.retain(|_, bucket| now.duration_since(bucket.window_started) < RATE_WINDOW * 2);
}

fn unavailable() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse {
            error: "session_unavailable",
        }),
    )
}

async fn websocket(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
    if !origin_allowed(&state, &headers, false) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "origin_not_allowed",
            }),
        ));
    }
    let ip = client_ip(&state, peer, &headers);
    if !rate_allowed_limit(
        &state,
        "ws:global".to_owned(),
        GLOBAL_WEBSOCKET_RATE_LIMIT,
    ) || !rate_allowed_limit(&state, format!("ws:{ip}"), WEBSOCKET_RATE_LIMIT) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse { error: "try_later" }),
        ));
    }

    let session = state
        .sessions
        .get(&id)
        .map(|entry| Arc::clone(entry.value()))
        .ok_or_else(unavailable)?;
    if Instant::now() >= session.session_expires_at || session.ended.load(Ordering::SeqCst) {
        state.sessions.remove(&id);
        return Err(unavailable());
    }

    Ok(ws
        .max_message_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, session)))
}

async fn handle_socket(mut socket: WebSocket, session: Arc<Session>) {
    // Credentials are sent in the first encrypted WebSocket frame, never in the
    // URL where they could leak into access logs, browser history or telemetry.
    let auth_frame = tokio::time::timeout(Duration::from_secs(10), socket.recv()).await;
    let auth = match auth_frame {
        Ok(Some(Ok(Message::Text(text)))) if text.len() <= 2048 => {
            serde_json::from_str::<AuthMessage>(&text).ok()
        }
        _ => None,
    };

    let Some(auth) = auth.filter(|message| message.kind == "authenticate") else {
        let _ = socket.close().await;
        return;
    };

    if session.ended.load(Ordering::SeqCst) {
        let _ = socket.close().await;
        return;
    }

    let supplied_hash = hash_secret(&auth.token);
    let role = if constant_time_eq(&session.recipient_token_hash, &supplied_hash) {
        "recipient"
    } else if session.operator_token_hash.matches(&supplied_hash) {
        "operator"
    } else {
        let _ = socket.close().await;
        return;
    };

    // Subscribe before advertising this role as connected so a simultaneous
    // peer join cannot race past the receiver and lose its notification.
    let mut rx = session.relay.subscribe();
    if !reserve_role_connection(&session, role) {
        let _ = socket.close().await;
        return;
    }

    // Do not tell the operator to create an offer until the recipient's
    // authenticated WebSocket is subscribed and ready to receive signalling.
    if role == "operator"
        && !wait_for_recipient(&session, RECIPIENT_READY_TIMEOUT).await
    {
        release_role_connection(&session, role);
        let _ = socket.close().await;
        return;
    }

    let hello = serde_json::json!({
        "kind": "connected",
        "payload": { "role": role }
    });
    if socket
        .send(Message::Text(hello.to_string().into()))
        .await
        .is_err()
    {
        release_role_connection(&session, role);
        return;
    }

    let mut signal_window_started = Instant::now();
    let mut signal_attempts = 0;
    let mut last_sequence = 0u64;
    let session_deadline = tokio::time::Instant::from_std(session.session_expires_at);
    if role == "operator"
        && session.recipient_connected.load(Ordering::SeqCst)
        && !session.operator_joined_notified.swap(true, Ordering::SeqCst)
    {
        let sent = session.relay.send(RelayEnvelope {
            kind: "relay".to_owned(),
            payload: serde_json::json!({
                "to_role": "recipient",
                "message": serde_json::json!({"kind":"operator_joined","payload":{}}).to_string()
            }),
        });
        if sent.is_err() {
            session.operator_joined_notified.store(false, Ordering::SeqCst);
        }
    } else if role == "recipient"
        && session.operator_connected.load(Ordering::SeqCst)
        && !session.operator_joined_notified.swap(true, Ordering::SeqCst)
    {
        let joined = serde_json::json!({"kind":"operator_joined","payload":{}});
        if socket.send(Message::Text(joined.to_string().into())).await.is_err() {
            release_role_connection(&session, role);
            return;
        }
    }
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(session_deadline) => {
                terminate_session(&session, if role == "recipient" { "operator" } else { "recipient" });
                break;
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) if text.len() <= MAX_MESSAGE_BYTES => {
                        if !signal_message_allowed(
                            &mut signal_window_started,
                            &mut signal_attempts,
                            Instant::now(),
                        ) {
                            break;
                        }
                        let envelope = match serde_json::from_str::<ClientEnvelope>(&text) {
                            Ok(envelope) => envelope,
                            Err(_) => break,
                        };
                        if !sequence_is_next(last_sequence, envelope.sequence) {
                            break;
                        }
                        last_sequence = envelope.sequence;
                        if !valid_kind_for_role(role, &envelope.kind) {
                            continue;
                        }
                        if envelope.kind == "stop" {
                            terminate_session(
                                &session,
                                if role == "recipient" { "operator" } else { "recipient" },
                            );
                            break;
                        }
                        match validate_signal_transition(&session, role, &envelope) {
                            SignalDecision::Allow => {}
                            SignalDecision::Reject => continue,
                            SignalDecision::Terminate => {
                                terminate_session(
                                    &session,
                                    if role == "recipient" { "operator" } else { "recipient" },
                                );
                                break;
                            }
                        }
                        let outbound = serde_json::json!({
                            "from": role,
                            "kind": envelope.kind,
                            "payload": envelope.payload
                        });
                        if let Ok(text) = serde_json::to_string(&outbound) {
                            let _ = session.relay.send(RelayEnvelope {
                                kind: "relay".to_owned(),
                                payload: serde_json::json!({
                                    "message": text,
                                    "to_role": if role == "recipient" { "operator" } else { "recipient" }
                                }),
                            });
                        }
                    }
                    Some(Ok(Message::Ping(data))) => {
                        if !signal_message_allowed(
                            &mut signal_window_started,
                            &mut signal_attempts,
                            Instant::now(),
                        ) || socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Binary(_))) => break,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
            outgoing = rx.recv() => {
                match outgoing {
                    Ok(envelope) => {
                        let to_role = envelope.payload.get("to_role").and_then(serde_json::Value::as_str).unwrap_or("");
                        let own_role = role;
                        if to_role != own_role {
                            continue;
                        }
                        if let Some(message) = envelope.payload.get("message").and_then(serde_json::Value::as_str) {
                            if socket.send(Message::Text(message.to_owned().into())).await.is_err() { break; }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => break,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    release_role_connection(&session, role);
    terminate_session(&session, if role == "recipient" { "operator" } else { "recipient" });
}

fn sequence_is_next(previous: u64, received: u64) -> bool {
    previous.checked_add(1) == Some(received)
}

fn signal_message_allowed(window_started: &mut Instant, attempts: &mut u32, now: Instant) -> bool {
    if now.duration_since(*window_started) >= SIGNAL_MESSAGE_WINDOW {
        *window_started = now;
        *attempts = 0;
    }
    *attempts += 1;
    *attempts <= SIGNAL_MESSAGE_LIMIT
}

fn reserve_role_connection(session: &Session, role: &str) -> bool {
    let connected = match role {
        "recipient" => &session.recipient_connected,
        "operator" => &session.operator_connected,
        _ => return false,
    };
    let reserved = connected
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok();
    if reserved && role == "recipient" {
        session.recipient_ready.notify_one();
    }
    reserved
}

async fn wait_for_recipient(session: &Session, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, async {
        loop {
            if session.ended.load(Ordering::SeqCst) {
                return false;
            }
            if session.recipient_connected.load(Ordering::SeqCst) {
                return true;
            }
            session.recipient_ready.notified().await;
        }
    })
    .await
    .unwrap_or(false)
}

fn release_role_connection(session: &Session, role: &str) {
    match role {
        "recipient" => {
            session.recipient_connected.store(false, Ordering::SeqCst);
            session.operator_joined_notified.store(false, Ordering::SeqCst);
        },
        "operator" => session.operator_connected.store(false, Ordering::SeqCst),
        _ => {}
    }
}

fn terminate_session(session: &Session, notify_role: &str) {
    session.recipient_approved.store(false, Ordering::SeqCst);
    if session.ended.swap(true, Ordering::SeqCst) {
        return;
    }
    session.recipient_ready.notify_one();
    let message = serde_json::json!({"kind":"stop","payload":{}}).to_string();
    let _ = session.relay.send(RelayEnvelope {
        kind: "relay".to_owned(),
        payload: serde_json::json!({
            "to_role": notify_role,
            "message": message
        }),
    });
}

fn valid_kind_for_role(role: &str, kind: &str) -> bool {
    match role {
        "recipient" => matches!(kind, "consent" | "answer" | "ice" | "stop" | "ping"),
        "operator" => matches!(kind, "offer" | "ice" | "stop" | "ping"),
        _ => false,
    }
}


#[derive(Debug, PartialEq, Eq)]
enum SignalDecision {
    Allow,
    Reject,
    Terminate,
}

fn validate_signal_transition(
    session: &Session,
    role: &str,
    envelope: &ClientEnvelope,
) -> SignalDecision {
    if session.ended.load(Ordering::SeqCst) {
        return SignalDecision::Reject;
    }

    match (role, envelope.kind.as_str()) {
        ("operator", "offer") => {
            let valid_sdp = envelope.payload.get("type").and_then(serde_json::Value::as_str)
                == Some("offer")
                && envelope.payload.get("sdp").and_then(serde_json::Value::as_str).is_some();
            if valid_sdp
                && !session.recipient_approved.load(Ordering::SeqCst)
                && session.offer_sent.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok()
            {
                SignalDecision::Allow
            } else {
                SignalDecision::Reject
            }
        }
        ("operator", "ice") => {
            if session.offer_sent.load(Ordering::SeqCst) {
                SignalDecision::Allow
            } else {
                SignalDecision::Reject
            }
        }
        ("operator", "ping") | ("recipient", "ping") => SignalDecision::Allow,
        ("recipient", "consent") => match envelope.payload.get("approved").and_then(serde_json::Value::as_bool) {
            Some(true) if session.offer_sent.load(Ordering::SeqCst)
                && session.recipient_approved.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() => SignalDecision::Allow,
            Some(false) if session.recipient_approved.load(Ordering::SeqCst) => SignalDecision::Terminate,
            Some(false) => SignalDecision::Allow,
            _ => SignalDecision::Reject,
        },
        ("recipient", "answer") => {
            let valid_sdp = envelope.payload.get("type").and_then(serde_json::Value::as_str)
                == Some("answer")
                && envelope.payload.get("sdp").and_then(serde_json::Value::as_str).is_some();
            if valid_sdp
                && session.offer_sent.load(Ordering::SeqCst)
                && session.recipient_approved.load(Ordering::SeqCst)
                && session.answer_sent.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok()
            {
                SignalDecision::Allow
            } else {
                SignalDecision::Reject
            }
        }
        ("recipient", "ice") => {
            if session.offer_sent.load(Ordering::SeqCst)
                && session.recipient_approved.load(Ordering::SeqCst)
                && session.answer_sent.load(Ordering::SeqCst)
            {
                SignalDecision::Allow
            } else {
                SignalDecision::Reject
            }
        }
        _ => SignalDecision::Reject,
    }
}

fn pairing_code_digest(pepper: &[u8; 32], code: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper)
        .expect("HMAC accepts a 32-byte key");
    mac.update(code.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        client_ip, create_session, join_session, pairing_code_digest, terminate_session,
        parse_allowed_origins, prune_expired, rate_allowed_limit, reserve_role_connection,
        release_role_connection, signal_message_allowed, valid_kind_for_role, wait_for_recipient,
        validate_signal_transition, SignalDecision, sequence_is_next, build_ice_servers,
        parse_turn_config, parse_turn_url, AppState, ClientEnvelope, CreateRequest, JoinRequest,
        Notify, Session, TurnConfig, Uuid,
    };
    use axum::{
        extract::{ConnectInfo, State},
        http::{header, HeaderMap, HeaderValue, StatusCode},
        Json,
    };
    use dashmap::DashMap;
    use std::{
        net::{IpAddr, SocketAddr},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    };

    #[test]
    fn turn_urls_are_limited_to_supported_schemes_and_transports() {
        assert_eq!(
            parse_turn_url("turn:turn.example.test:3478?transport=udp").unwrap(),
            "turn:turn.example.test:3478?transport=udp"
        );
        assert_eq!(
            parse_turn_url("turns:turn.example.test:5349").unwrap(),
            "turns:turn.example.test:5349"
        );
        assert!(parse_turn_url("stun:stun.example.test").is_err());
        assert!(parse_turn_url("turn:user@turn.example.test").is_err());
        assert!(parse_turn_url("turn:turn.example.test/path").is_err());
        assert!(parse_turn_url("turn:turn.example.test?transport=bogus").is_err());
    }

    #[test]
    fn turn_credentials_are_ephemeral_and_only_returned_when_configured() {
        let id = Uuid::new_v4();
        let fallback = build_ice_servers(None, id, 1234);
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].urls, vec!["stun:stun.l.google.com:19302"]);
        let config = TurnConfig {
            urls: vec!["turn:turn.example.test:3478?transport=udp".to_owned()],
            shared_secret: Arc::new("0123456789abcdef0123456789abcdef".to_owned()),
        };
        let servers = build_ice_servers(Some(&config), id, 1234);
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].urls, vec!["stun:turn.example.test:3478"]);
        assert!(servers[0].username.is_none());
        assert_eq!(servers[1].username.as_deref(), Some(format!("1234:{id}").as_str()));
        assert!(servers[1].credential.as_ref().is_some_and(|value| !value.is_empty()));
        assert_eq!(servers[1].credential_type.as_deref(), Some("password"));
        assert_ne!(
            servers[1].credential,
            build_ice_servers(Some(&config), id, 1235)[1].credential
        );
    }

    #[test]
    fn turn_configuration_requires_urls_and_a_long_shared_secret() {
        assert!(parse_turn_config("", "").unwrap().is_none());
        assert!(parse_turn_config("turn:turn.example.test", "").is_err());
        assert!(parse_turn_config("", "0123456789abcdef0123456789abcdef").is_err());
        assert!(parse_turn_config("turn:turn.example.test", "short").is_err());
        assert!(parse_turn_config(
            "turn:turn.example.test:3478?transport=udp,turns:turn.example.test:5349",
            "0123456789abcdef0123456789abcdef"
        ).unwrap().is_some());
    }

    #[test]
    fn allowed_origins_must_be_canonical_https_origins() {
        assert_eq!(
            parse_allowed_origins("https://support.example.test, https://it.example.test").unwrap(),
            vec![
                "https://support.example.test".to_owned(),
                "https://it.example.test".to_owned()
            ]
        );
        assert!(parse_allowed_origins("").unwrap().is_empty());
        assert!(parse_allowed_origins("http://support.example.test").is_err());
        assert!(parse_allowed_origins("https://support.example.test/console").is_err());
        assert!(parse_allowed_origins("https://user@support.example.test").is_err());
        assert!(parse_allowed_origins("https://support.example.test/").is_err());
    }

    #[test]
    fn pairing_code_digest_is_keyed() {
        let code = "7K9M-W2PX";
        assert_eq!(pairing_code_digest(&[7; 32], code), pairing_code_digest(&[7; 32], code));
        assert_ne!(pairing_code_digest(&[7; 32], code), pairing_code_digest(&[8; 32], code));
    }

    #[test]
    fn forwarded_ip_is_used_only_when_proxy_trust_is_enabled() {
        let state = AppState {
            sessions: Arc::new(DashMap::new()),
            codes: Arc::new(DashMap::new()),
            rates: Arc::new(DashMap::new()),
            allowed_origins: Arc::new(Vec::new()),
            trust_proxy: true,
            pairing_pepper: Arc::new([7; 32]),
            session_slots: Arc::new(super::Semaphore::new(super::MAX_ACTIVE_SESSIONS)),
            turn_config: None,
        };
        let peer = SocketAddr::from(([10, 0, 0, 2], 1234));
        let mut headers = HeaderMap::new();
        headers.insert("x-remote-addr", "203.0.113.8".parse().unwrap());
        headers.insert("x-forwarded-for", "198.51.100.99".parse().unwrap());
        assert_eq!(client_ip(&state, peer, &headers), "203.0.113.8");

        let untrusted = AppState { trust_proxy: false, ..state };
        assert_eq!(client_ip(&untrusted, peer, &headers), IpAddr::from([10, 0, 0, 2]).to_string());
    }


    fn test_state() -> AppState {
        AppState {
            sessions: Arc::new(DashMap::new()),
            codes: Arc::new(DashMap::new()),
            rates: Arc::new(DashMap::new()),
            allowed_origins: Arc::new(vec!["https://support.example.test".to_owned()]),
            trust_proxy: false,
            pairing_pepper: Arc::new([7; 32]),
            session_slots: Arc::new(super::Semaphore::new(super::MAX_ACTIVE_SESSIONS)),
            turn_config: None,
        }
    }

    fn test_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://support.example.test"),
        );
        headers
    }

    #[tokio::test]
    async fn pairing_is_single_use_and_has_a_two_minute_expiry() {
        let state = test_state();
        let peer = SocketAddr::from(([192, 0, 2, 10], 4321));
        let created = create_session(
            State(state.clone()),
            ConnectInfo(peer),
            test_headers(),
            Json(CreateRequest {}),
        )
            .await
            .ok()
            .unwrap()
            .0;

        assert_eq!(created.expires_in_seconds, 120);
        assert_eq!(created.code.len(), 9);

        let joined = join_session(
            State(state.clone()),
            ConnectInfo(peer),
            test_headers(),
            Json(JoinRequest { code: created.code.clone() }),
        )
        .await
        .ok()
        .unwrap()
        .0;

        assert_eq!(joined.session_id, created.session_id);
        assert_eq!(joined.expires_in_seconds, Duration::from_secs(4 * 60 * 60).as_secs());
        assert_ne!(joined.operator_token, created.recipient_token);
        assert!(state.codes.is_empty());

        let second_attempt = join_session(
            State(state),
            ConnectInfo(peer),
            test_headers(),
            Json(JoinRequest { code: created.code }),
        )
        .await;
        assert_eq!(second_attempt.err().unwrap().0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn termination_revokes_consent_and_notifies_peer_once() {
        let (relay, _) = tokio::sync::broadcast::channel(4);
        let mut receiver = relay.subscribe();
        let session = Session {
            recipient_token_hash: [0; 32],
            operator_token_hash: super::MutexOption::new(None),
            _capacity_permit: None,
            recipient_connected: AtomicBool::new(false),
            operator_connected: AtomicBool::new(true),
            pairing_redeemed: AtomicBool::new(true),
            operator_joined_notified: AtomicBool::new(false),
            recipient_ready: Notify::new(),
            offer_sent: AtomicBool::new(false),
            answer_sent: AtomicBool::new(false),
            recipient_approved: AtomicBool::new(true),
            ended: AtomicBool::new(false),
            pairing_expires_at: Instant::now() + Duration::from_secs(120),
            session_expires_at: Instant::now() + Duration::from_secs(60),
            turn_expires_unix: 0,
            relay,
        };

        terminate_session(&session, "recipient");
        assert!(session.ended.load(Ordering::SeqCst));
        assert!(!session.recipient_approved.load(Ordering::SeqCst));

        let notice = receiver.recv().await.unwrap();
        assert_eq!(notice.payload["to_role"], "recipient");
        let message: serde_json::Value =
            serde_json::from_str(notice.payload["message"].as_str().unwrap()).unwrap();
        assert_eq!(message["kind"], "stop");

        terminate_session(&session, "recipient");
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn expired_unredeemed_sessions_are_pruned_but_redeemed_sessions_survive() {
        let state = test_state();
        let now = Instant::now();
        let (unredeemed_relay, _) = tokio::sync::broadcast::channel(4);
        let unredeemed_id = uuid::Uuid::new_v4();
        state.sessions.insert(
            unredeemed_id,
            Arc::new(Session {
                recipient_token_hash: [0; 32],
                operator_token_hash: super::MutexOption::new(None),
                _capacity_permit: None,
                recipient_connected: AtomicBool::new(false),
                operator_connected: AtomicBool::new(false),
                pairing_redeemed: AtomicBool::new(false),
                operator_joined_notified: AtomicBool::new(false),
                recipient_ready: Notify::new(),
                offer_sent: AtomicBool::new(false),
                answer_sent: AtomicBool::new(false),
                recipient_approved: AtomicBool::new(false),
                ended: AtomicBool::new(false),
                pairing_expires_at: now - Duration::from_secs(5),
                session_expires_at: now + Duration::from_secs(3600),
                turn_expires_unix: 0,
                relay: unredeemed_relay,
            }),
        );
        state.codes.insert("expired-code".to_owned(), unredeemed_id);

        let (redeemed_relay, _) = tokio::sync::broadcast::channel(4);
        let redeemed_id = uuid::Uuid::new_v4();
        state.sessions.insert(
            redeemed_id,
            Arc::new(Session {
                recipient_token_hash: [0; 32],
                operator_token_hash: super::MutexOption::new(None),
                _capacity_permit: None,
                recipient_connected: AtomicBool::new(false),
                operator_connected: AtomicBool::new(false),
                pairing_redeemed: AtomicBool::new(true),
                operator_joined_notified: AtomicBool::new(false),
                recipient_ready: Notify::new(),
                offer_sent: AtomicBool::new(false),
                answer_sent: AtomicBool::new(false),
                recipient_approved: AtomicBool::new(false),
                ended: AtomicBool::new(false),
                pairing_expires_at: now - Duration::from_secs(5),
                session_expires_at: now + Duration::from_secs(3600),
                turn_expires_unix: 0,
                relay: redeemed_relay,
            }),
        );

        prune_expired(&state);

        assert!(!state.sessions.contains_key(&unredeemed_id));
        assert!(!state.codes.contains_key("expired-code"));
        assert!(state.sessions.contains_key(&redeemed_id));
    }

    #[test]
    fn pairing_and_websocket_rates_use_separate_budgets() {
        let state = test_state();
        for _ in 0..12 {
            assert!(rate_allowed_limit(&state, "join:192.0.2.1".to_owned(), 12));
        }
        assert!(!rate_allowed_limit(&state, "join:192.0.2.1".to_owned(), 12));
        for _ in 0..60 {
            assert!(rate_allowed_limit(&state, "ws:192.0.2.1".to_owned(), 60));
        }
        assert!(!rate_allowed_limit(&state, "ws:192.0.2.1".to_owned(), 60));
    }

    #[test]
    fn authenticated_signalling_messages_are_rate_limited_per_window() {
        let start = Instant::now();
        let mut window_started = start;
        let mut attempts = 0;

        for _ in 0..120 {
            assert!(signal_message_allowed(&mut window_started, &mut attempts, start));
        }
        assert!(!signal_message_allowed(
            &mut window_started,
            &mut attempts,
            start
        ));
        assert!(signal_message_allowed(
            &mut window_started,
            &mut attempts,
            start + Duration::from_secs(10)
        ));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn message_sequences_must_be_strictly_increasing_without_gaps() {
        assert!(sequence_is_next(0, 1));
        assert!(sequence_is_next(1, 2));
        assert!(!sequence_is_next(1, 1));
        assert!(!sequence_is_next(1, 3));
        assert!(!sequence_is_next(u64::MAX, 0));
    }

    #[test]
    fn server_enforces_offer_consent_answer_sequence() {
        let (relay, _) = tokio::sync::broadcast::channel(4);
        let session = Session {
            recipient_token_hash: [0; 32],
            operator_token_hash: super::MutexOption::new(None),
            _capacity_permit: None,
            recipient_connected: AtomicBool::new(true),
            operator_connected: AtomicBool::new(true),
            pairing_redeemed: AtomicBool::new(true),
            operator_joined_notified: AtomicBool::new(true),
            recipient_ready: tokio::sync::Notify::new(),
            offer_sent: AtomicBool::new(false),
            answer_sent: AtomicBool::new(false),
            recipient_approved: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            pairing_expires_at: Instant::now() + Duration::from_secs(120),
            session_expires_at: Instant::now() + Duration::from_secs(3600),
            turn_expires_unix: 0,
            relay,
        };
        let offer = ClientEnvelope { kind: "offer".into(), payload: serde_json::json!({"type":"offer","sdp":"v=0"}), sequence: 1 };
        let answer = ClientEnvelope { kind: "answer".into(), payload: serde_json::json!({"type":"answer","sdp":"v=0"}), sequence: 2 };
        let consent = ClientEnvelope { kind: "consent".into(), payload: serde_json::json!({"approved":true}), sequence: 3 };
        let ice = ClientEnvelope { kind: "ice".into(), payload: serde_json::json!({"candidate":"candidate"}), sequence: 4 };
        let revoke = ClientEnvelope { kind: "consent".into(), payload: serde_json::json!({"approved":false}), sequence: 5 };

        assert_eq!(validate_signal_transition(&session, "recipient", &answer), SignalDecision::Reject);
        assert_eq!(validate_signal_transition(&session, "recipient", &consent), SignalDecision::Reject);
        assert_eq!(validate_signal_transition(&session, "recipient", &ice), SignalDecision::Reject);
        assert_eq!(validate_signal_transition(&session, "operator", &offer), SignalDecision::Allow);
        assert_eq!(validate_signal_transition(&session, "operator", &offer), SignalDecision::Reject);
        assert_eq!(validate_signal_transition(&session, "recipient", &answer), SignalDecision::Reject);
        assert_eq!(validate_signal_transition(&session, "recipient", &consent), SignalDecision::Allow);
        assert_eq!(validate_signal_transition(&session, "recipient", &ice), SignalDecision::Reject);
        assert_eq!(validate_signal_transition(&session, "recipient", &answer), SignalDecision::Allow);
        assert_eq!(validate_signal_transition(&session, "recipient", &answer), SignalDecision::Reject);
        assert_eq!(validate_signal_transition(&session, "recipient", &ice), SignalDecision::Allow);
        assert_eq!(validate_signal_transition(&session, "operator", &ice), SignalDecision::Allow);
        assert_eq!(validate_signal_transition(&session, "recipient", &revoke), SignalDecision::Terminate);
    }

    #[tokio::test]
    async fn operator_waits_for_authenticated_recipient_socket() {
        let (relay, _) = tokio::sync::broadcast::channel(4);
        let session = Arc::new(Session {
            recipient_token_hash: [0; 32],
            operator_token_hash: super::MutexOption::new(None),
            _capacity_permit: None,
            recipient_connected: AtomicBool::new(false),
            operator_connected: AtomicBool::new(true),
            pairing_redeemed: AtomicBool::new(true),
            operator_joined_notified: AtomicBool::new(false),
            recipient_ready: tokio::sync::Notify::new(),
            offer_sent: AtomicBool::new(false),
            answer_sent: AtomicBool::new(false),
            recipient_approved: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            pairing_expires_at: Instant::now() + Duration::from_secs(120),
            session_expires_at: Instant::now() + Duration::from_secs(3600),
            turn_expires_unix: 0,
            relay,
        });

        let waiter = tokio::spawn({
            let session = Arc::clone(&session);
            async move { wait_for_recipient(&session, Duration::from_secs(1)).await }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(reserve_role_connection(&session, "recipient"));
        assert!(waiter.await.unwrap());
    }

    #[tokio::test]
    async fn terminating_session_wakes_waiting_operator() {
        let (relay, _) = tokio::sync::broadcast::channel(4);
        let session = Arc::new(Session {
            recipient_token_hash: [0; 32],
            operator_token_hash: super::MutexOption::new(None),
            _capacity_permit: None,
            recipient_connected: AtomicBool::new(false),
            operator_connected: AtomicBool::new(true),
            pairing_redeemed: AtomicBool::new(true),
            operator_joined_notified: AtomicBool::new(false),
            recipient_ready: Notify::new(),
            offer_sent: AtomicBool::new(false),
            answer_sent: AtomicBool::new(false),
            recipient_approved: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            pairing_expires_at: Instant::now() + Duration::from_secs(120),
            session_expires_at: Instant::now() + Duration::from_secs(3600),
            turn_expires_unix: 0,
            relay,
        });

        let waiter = tokio::spawn({
            let session = Arc::clone(&session);
            async move { wait_for_recipient(&session, Duration::from_secs(5)).await }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        terminate_session(&session, "recipient");
        assert!(!waiter.await.unwrap());
    }

    #[test]
    fn session_capacity_is_held_until_the_session_is_dropped() {
        let slots = Arc::new(super::Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().unwrap();
        let (relay, _) = tokio::sync::broadcast::channel(4);
        let session = Session {
            recipient_token_hash: [0; 32],
            operator_token_hash: super::MutexOption::new(None),
            _capacity_permit: Some(permit),
            recipient_connected: AtomicBool::new(false),
            operator_connected: AtomicBool::new(false),
            pairing_redeemed: AtomicBool::new(false),
            operator_joined_notified: AtomicBool::new(false),
            recipient_ready: Notify::new(),
            offer_sent: AtomicBool::new(false),
            answer_sent: AtomicBool::new(false),
            recipient_approved: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            pairing_expires_at: Instant::now() + Duration::from_secs(120),
            session_expires_at: Instant::now() + Duration::from_secs(3600),
            turn_expires_unix: 0,
            relay,
        };

        assert!(slots.clone().try_acquire_owned().is_err());
        drop(session);
        assert!(slots.try_acquire_owned().is_ok());
    }

    #[test]
    fn each_session_allows_only_one_connection_per_role() {
        let (relay, _) = tokio::sync::broadcast::channel(4);
        let session = Session {
            recipient_token_hash: [0; 32],
            operator_token_hash: super::MutexOption::new(None),
            _capacity_permit: None,
            recipient_connected: AtomicBool::new(false),
            operator_connected: AtomicBool::new(false),
            pairing_redeemed: AtomicBool::new(false),
            operator_joined_notified: AtomicBool::new(false),
            recipient_ready: Notify::new(),
            offer_sent: AtomicBool::new(false),
            answer_sent: AtomicBool::new(false),
            recipient_approved: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            pairing_expires_at: Instant::now() + Duration::from_secs(120),
            session_expires_at: Instant::now() + Duration::from_secs(60),
            turn_expires_unix: 0,
            relay,
        };

        assert!(reserve_role_connection(&session, "recipient"));
        assert!(!reserve_role_connection(&session, "recipient"));
        assert!(reserve_role_connection(&session, "operator"));
        assert!(!reserve_role_connection(&session, "operator"));

        release_role_connection(&session, "recipient");
        assert!(reserve_role_connection(&session, "recipient"));
        assert!(!reserve_role_connection(&session, "unknown"));
    }

    #[test]
    fn signalling_messages_are_limited_by_peer_role() {
        assert!(valid_kind_for_role("recipient", "consent"));
        assert!(valid_kind_for_role("recipient", "answer"));
        assert!(valid_kind_for_role("recipient", "ice"));
        assert!(!valid_kind_for_role("recipient", "offer"));
        assert!(!valid_kind_for_role("recipient", "consent_fake"));
        assert!(valid_kind_for_role("operator", "offer"));
        assert!(valid_kind_for_role("operator", "ice"));
        assert!(!valid_kind_for_role("operator", "answer"));
        assert!(!valid_kind_for_role("operator", "consent"));
        assert!(!valid_kind_for_role("unknown", "stop"));
    }
}

