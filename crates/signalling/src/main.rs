use std::{net::SocketAddr, sync::Arc, time::{Duration, Instant}};

use axum::{
    extract::{ws::{Message, WebSocket, WebSocketUpgrade}, ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use rand::{rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

mod pairing;
use pairing::{constant_time_eq, generate_code, hash_secret, new_secret, normalize_code, CODE_TTL_SECONDS};

const MAX_MESSAGE_BYTES: usize = 64 * 1024;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT: u32 = 12;

#[derive(Clone)]
struct AppState {
    sessions: Arc<DashMap<Uuid, Arc<Session>>>,
    codes: Arc<DashMap<String, Uuid>>,
    rates: Arc<DashMap<String, RateBucket>>,
    allowed_origins: Arc<Vec<String>>,
}

struct Session {
    id: Uuid,
    recipient_token_hash: [u8; 32],
    operator_token_hash: parking_lot_free::MutexOption<[u8; 32]>,
    operator_connected: std::sync::atomic::AtomicBool,
    expires_at: Instant,
    relay: broadcast::Sender<RelayEnvelope>,
}

struct RateBucket { window_started: Instant, attempts: u32 }

mod parking_lot_free {
    pub struct MutexOption<T>(std::sync::Mutex<Option<T>>);
    impl<T> MutexOption<T> {
        pub fn new(value: Option<T>) -> Self { Self(std::sync::Mutex::new(value)) }
        pub fn set(&self, value: T) { *self.0.lock().expect("mutex poisoned") = Some(value); }
        pub fn matches(&self, value: &[u8; 32]) -> bool {
            self.0.lock().expect("mutex poisoned").as_ref().is_some_and(|v| crate::pairing::constant_time_eq(v, value))
        }
    }
}

#[derive(Serialize)]
struct CreateResponse { session_id: Uuid, code: String, recipient_token: String, expires_in_seconds: u64 }

#[derive(Deserialize)]
struct JoinRequest { code: String }

#[derive(Serialize)]
struct JoinResponse { session_id: Uuid, operator_token: String, expires_in_seconds: u64 }

#[derive(Serialize)]
struct ErrorResponse { error: &'static str }

#[derive(Clone, Serialize, Deserialize)]
struct RelayEnvelope {
    from: String,
    kind: String,
    payload: serde_json::Value,
}

#[derive(Deserialize)]
struct WsAuth { token: String }

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "remoteassist_signalling=info,tower_http=info".into()))
        .init();

    let allowed_origins = std::env::var("RA_ALLOWED_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();

    if allowed_origins.is_empty() {
        tracing::warn!("RA_ALLOWED_ORIGINS is empty; browser-origin requests will be rejected");
    }

    let state = AppState {
        sessions: Arc::new(DashMap::new()),
        codes: Arc::new(DashMap::new()),
        rates: Arc::new(DashMap::new()),
        allowed_origins: Arc::new(allowed_origins),
    };

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/sessions", post(create_session))
        .route("/api/sessions/join", post(join_session))
        .route("/ws/{id}", get(websocket))
        .with_state(state)
        .layer(TraceLayer::new_for_http());

    let addr = std::env::var("RA_BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind signalling listener");
    tracing::info!(address = %addr, "RemoteAssist signalling service listening");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .await.expect("serve signalling service");
}

async fn health() -> impl IntoResponse { (StatusCode::OK, "ok") }

fn origin_allowed(state: &AppState, headers: &HeaderMap, allow_missing: bool) -> bool {
    match headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(origin) => state.allowed_origins.iter().any(|allowed| allowed == origin),
        None => allow_missing,
    }
}

fn rate_allowed(state: &AppState, key: String) -> bool {
    let now = Instant::now();
    let mut bucket = state.rates.entry(key).or_insert(RateBucket { window_started: now, attempts: 0 });
    if now.duration_since(bucket.window_started) >= RATE_WINDOW {
        bucket.window_started = now;
        bucket.attempts = 0;
    }
    bucket.attempts += 1;
    bucket.attempts <= RATE_LIMIT
}

async fn create_session(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<CreateResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !origin_allowed(&state, &headers, false) {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse { error: "origin_not_allowed" })));
    }
    if !rate_allowed(&state, peer.ip().to_string()) {
        return Err((StatusCode::TOO_MANY_REQUESTS, Json(ErrorResponse { error: "try_later" })));
    }

    let mut id_bytes = [0u8; 16];
    rng().fill_bytes(&mut id_bytes);
    let id = Uuid::from_bytes(id_bytes);
    let recipient_token = new_secret();
    let (relay, _) = broadcast::channel(128);

    let (code, code_hash) = loop {
        let candidate = generate_code();
        let digest = hex_hash(candidate.as_bytes());
        if !state.codes.contains_key(&digest) { break (candidate, digest); }
    };

    let session = Arc::new(Session {
        id,
        recipient_token_hash: hash_secret(&recipient_token),
        operator_token_hash: parking_lot_free::MutexOption::new(None),
        operator_connected: std::sync::atomic::AtomicBool::new(false),
        expires_at: Instant::now() + Duration::from_secs(CODE_TTL_SECONDS),
        relay,
    });
    state.sessions.insert(id, session);
    state.codes.insert(code_hash, id);

    Ok(Json(CreateResponse { session_id: id, code, recipient_token, expires_in_seconds: CODE_TTL_SECONDS }))
}

async fn join_session(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<JoinRequest>,
) -> Result<Json<JoinResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !origin_allowed(&state, &headers, true) {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse { error: "origin_not_allowed" })));
    }
    if !rate_allowed(&state, peer.ip().to_string()) {
        return Err((StatusCode::TOO_MANY_REQUESTS, Json(ErrorResponse { error: "try_later" })));
    }
    let code = normalize_code(&request.code)
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(ErrorResponse { error: "session_unavailable" })))?;
    let digest = hex_hash(code.as_bytes());
    let (_, id) = state.codes.remove(&digest)
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(ErrorResponse { error: "session_unavailable" })))?;
    let session = state.sessions.get(&id).map(|s| s.clone())
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(ErrorResponse { error: "session_unavailable" })))?;
    if Instant::now() >= session.expires_at {
        state.sessions.remove(&id);
        return Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: "session_unavailable" })));
    }
    let operator_token = new_secret();
    session.operator_token_hash.set(hash_secret(&operator_token));
    Ok(Json(JoinResponse { session_id: id, operator_token, expires_in_seconds: CODE_TTL_SECONDS }))
}

async fn websocket(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(auth): Query<WsAuth>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, (StatusCode, Json<ErrorResponse>)> {
    if !origin_allowed(&state, &headers, true) {
        return Err((StatusCode::FORBIDDEN, Json(ErrorResponse { error: "origin_not_allowed" })));
    }
    let session = state.sessions.get(&id).map(|s| s.clone())
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(ErrorResponse { error: "session_unavailable" })))?;
    if Instant::now() >= session.expires_at {
        state.sessions.remove(&id);
        return Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: "session_unavailable" })));
    }
    let token_hash = hash_secret(&auth.token);
    let role = if constant_time_eq(&session.recipient_token_hash, &token_hash) {
        "recipient"
    } else if session.operator_token_hash.matches(&token_hash) {
        "operator"
    } else {
        return Err((StatusCode::UNAUTHORIZED, Json(ErrorResponse { error: "unauthorized" })));
    };

    if role == "operator" && session.operator_connected.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Err((StatusCode::CONFLICT, Json(ErrorResponse { error: "operator_already_connected" })));
    }
    Ok(ws.max_message_size(MAX_MESSAGE_BYTES).on_upgrade(move |socket| handle_socket(socket, session, role.to_owned())))
}

async fn handle_socket(mut socket: WebSocket, session: Arc<Session>, role: String) {
    let mut rx = session.relay.subscribe();
    let hello = RelayEnvelope { from: "server".into(), kind: "connected".into(), payload: serde_json::json!({"role": role}) };
    if socket.send(Message::Text(serde_json::to_string(&hello).unwrap().into())).await.is_err() { return; }

    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) if text.len() <= MAX_MESSAGE_BYTES => {
                        if let Ok(mut envelope) = serde_json::from_str::<RelayEnvelope>(&text) {
                            if envelope.kind.len() <= 32 {
                                envelope.from = role.clone();
                                let _ = session.relay.send(envelope);
                            }
                        }
                    }
                    Some(Ok(Message::Ping(data))) => { if socket.send(Message::Pong(data)).await.is_err() { break; } }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
            outgoing = rx.recv() => {
                match outgoing {
                    Ok(envelope) if envelope.from != role => {
                        if let Ok(text) = serde_json::to_string(&envelope) {
                            if socket.send(Message::Text(text.into())).await.is_err() { break; }
                        }
                    }
                    Ok(_) => {},
                    Err(broadcast::error::RecvError::Lagged(_)) => break,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    if role == "operator" {
        session.operator_connected.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

fn hex_hash(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
