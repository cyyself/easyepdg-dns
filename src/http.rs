use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::db::{Database, DbOpError, EpdgAaaaRecord, UpsertEpdgAaaaInput};
use crate::dns::server::EpdgAaaaCache;
use crate::encoding::{
    EncodedListenerTrio, EpdgSlotKey, bcd_to_3digits, decode_epdg_ipv6, encode_all_modes,
    parse_ipv6_with_hint, parse_mcc_bcd, parse_mnc_bcd,
};
use crate::ratelimit::{DnsRateLimiter, HttpWriteRateLimiter, client_subnet};

pub struct ApiState {
    pub cfg: AppConfig,
    pub db: Database,
    pub rate_limiter: Arc<DnsRateLimiter>,
    pub aaaa_cache: Arc<EpdgAaaaCache>,
    pub write_limiter: HttpWriteRateLimiter,
    health_cache: Mutex<Option<(Instant, bool)>>,
    index_html: axum::body::Bytes,
}

impl ApiState {
    pub fn new(
        cfg: AppConfig,
        db: Database,
        rate_limiter: Arc<DnsRateLimiter>,
        aaaa_cache: Arc<EpdgAaaaCache>,
    ) -> Arc<Self> {
        let write_limiter = HttpWriteRateLimiter::new(
            cfg.http.api_write_rps,
            cfg.http.api_write_burst,
            cfg.http.global_write_rps,
            cfg.http.global_write_burst,
        );
        let index_html = crate::web::render_index(&cfg);
        Arc::new(Self {
            index_html,
            cfg,
            db,
            rate_limiter,
            aaaa_cache,
            write_limiter,
            health_cache: Mutex::new(None),
        })
    }
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }
    fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: msg.into(),
        }
    }
    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }
    fn too_many(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: msg.into(),
        }
    }
    fn from_db(err: DbOpError) -> Self {
        match err {
            DbOpError::Overloaded => Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                message: "service temporarily overloaded; please retry".to_string(),
            },
            DbOpError::TokenMismatch => Self::forbidden(
                "this record is protected by an update token; provide matching 'token' or 'Authorization: Bearer <token>'",
            ),
            DbOpError::TokenLockoutDisallowed => Self::forbidden(
                "cannot attach a new ownership token to an already-active tokenless record",
            ),
            DbOpError::QuotaExceeded(cap) => Self {
                status: StatusCode::INSUFFICIENT_STORAGE,
                message: format!("maximum active AAAA record quota ({cap}) reached"),
            },
            DbOpError::SubnetQuotaExceeded(cap) => Self::too_many(format!(
                "your network (/24) already has {cap} active AAAA records; \
                 delete some or wait for them to expire"
            )),
            DbOpError::Internal(inner) => {
                tracing::error!(error = %inner, "internal database error");
                Self {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    message: "internal server error".to_string(),
                }
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Deserialize)]
pub struct SlotQuery {
    pub mcc: String,
    pub mnc: String,
    /// Encoding and lookups default to the caller's own IPv4 address. Deletes refuse it: a record
    /// can only be deleted from the IPv4 address it belongs to.
    pub ipv4: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EncodeResponse {
    pub routed_prefix: String,
    pub listeners: EncodedListenerTrio,
    pub mcc: String,
    pub mnc_3digit: String,
    pub mnc_2digit: Option<String>,
    pub ipv4: Ipv4Addr,
    pub epdg_fqdn_3digit: String,
    pub epdg_fqdn_2digit: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertRecordBody {
    pub listener_ipv6: Option<String>,
    pub mcc: Option<String>,
    pub mnc: Option<String>,
    /// Refused with a clear error: a record always belongs to the IPv4 address the client
    /// connects from. Kept only so old clients that still send it are told so.
    pub ipv4: Option<String>,
    #[serde(alias = "aaaa", alias = "target_ipv6")]
    pub epdg_ipv6: String,
    pub valid_duration_secs: Option<u32>,
    pub ttl: Option<u32>,
    pub token: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RecordResponse {
    pub listeners: EncodedListenerTrio,
    pub epdg_ipv6: Ipv6Addr,
    pub mcc: String,
    pub mnc_3digit: String,
    pub mnc_2digit: Option<String>,
    pub ipv4: Ipv4Addr,
    pub epdg_aaaa_enabled: bool,
    pub ttl: u32,
    pub valid_duration_secs: u32,
    pub remaining_secs: u32,
    pub token_protected: bool,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct DeleteResponse {
    pub deleted: bool,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub public_url: String,
    pub routed_prefix: String,
    pub enable_epdg_aaaa: bool,
    pub enable_ecs: bool,
    pub dns_metrics: MetricsSnapshot,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub allowed: u64,
    pub dropped_prefix: u64,
    pub dropped_global: u64,
    pub send_errors: u64,
    pub amplification_truncated: u64,
}

/// Public HTTP router: the home page (usage guide), ePDG AAAA registration and encoding helpers.
/// DNS query rate limits are deliberately NOT exposed here (they come from `config.toml` /
/// command-line flags).
pub fn build_router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/", get(handle_index))
        .route("/static/app.js", get(crate::web::app_js))
        .route("/static/style.css", get(crate::web::style_css))
        .route("/healthz", get(handle_healthz))
        .route("/api/v1/encode", get(handle_encode))
        .route(
            "/api/v1/records",
            get(handle_get_record_query)
                .post(handle_post_record)
                .delete(handle_delete_record_query),
        )
        .route(
            "/api/v1/records/{listener_ipv6}",
            get(handle_get_record_path)
                .put(handle_put_record_path)
                .delete(handle_delete_record_path),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(state)
}

async fn handle_index(State(state): State<Arc<ApiState>>) -> Response {
    crate::web::index_response(state.index_html.clone())
}

async fn handle_healthz(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<HealthResponse>, ApiError> {
    let cached = {
        let guard = state.health_cache.lock();
        guard
            .as_ref()
            .filter(|(ts, _)| ts.elapsed() < Duration::from_secs(2))
            .map(|(_, ok)| *ok)
    };

    let healthy = match cached {
        Some(ok) => ok,
        None => {
            let ok = state.db.ping().await.is_ok();
            *state.health_cache.lock() = Some((Instant::now(), ok));
            ok
        }
    };

    if !healthy {
        return Err(ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "database unavailable".to_string(),
        });
    }

    Ok(Json(HealthResponse {
        status: "ok",
        public_url: state.cfg.http.public_url.clone(),
        routed_prefix: state.cfg.dns.routed_prefix.to_string(),
        enable_epdg_aaaa: state.cfg.dns.enable_epdg_aaaa,
        enable_ecs: state.cfg.upstream.enable_ecs,
        dns_metrics: snapshot_metrics(&state.rate_limiter),
    }))
}

async fn handle_encode(
    State(state): State<Arc<ApiState>>,
    MaybeClientIp(peer_ip): MaybeClientIp,
    headers: HeaderMap,
    Query(q): Query<SlotQuery>,
) -> Result<Json<EncodeResponse>, ApiError> {
    let slot = slot_from_query(&state, peer_ip, &headers, &q)?;
    let listeners = encode_all_modes(
        state.cfg.dns.routed_prefix,
        slot.mcc_bcd,
        slot.mnc_bcd,
        slot.ipv4(),
    )
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let mcc_s = bcd_to_3digits(slot.mcc_bcd);
    let mnc3 = bcd_to_3digits(slot.mnc_bcd);
    let mnc2 = mnc_2digit_opt(slot.mnc_bcd);

    Ok(Json(EncodeResponse {
        routed_prefix: state.cfg.dns.routed_prefix.to_string(),
        listeners,
        epdg_fqdn_3digit: format!("epdg.epc.mnc{mnc3}.mcc{mcc_s}.pub.3gppnetwork.org"),
        epdg_fqdn_2digit: mnc2
            .as_ref()
            .map(|m2| format!("epdg.epc.mnc{m2}.mcc{mcc_s}.pub.3gppnetwork.org")),
        mcc: mcc_s,
        mnc_3digit: mnc3,
        mnc_2digit: mnc2,
        ipv4: slot.ipv4(),
    }))
}

#[derive(Debug, Clone, Copy)]
pub struct MaybeClientIp(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        Ok(Self(ip))
    }
}

async fn handle_post_record(
    State(state): State<Arc<ApiState>>,
    MaybeClientIp(peer_ip): MaybeClientIp,
    headers: HeaderMap,
    Json(body): Json<UpsertRecordBody>,
) -> Result<Json<RecordResponse>, ApiError> {
    let client_ip = enforce_write_limit(&state, peer_ip, &headers)?;
    let owner = caller_ipv4(&state, client_ip)?;
    let slot = extract_slot_from_body(&state, None, &body, owner)?;
    upsert_slot_common(&state, slot, &headers, &body, client_ip).await
}

async fn handle_put_record_path(
    State(state): State<Arc<ApiState>>,
    MaybeClientIp(peer_ip): MaybeClientIp,
    headers: HeaderMap,
    Path(path_listener): Path<String>,
    Json(body): Json<UpsertRecordBody>,
) -> Result<Json<RecordResponse>, ApiError> {
    let client_ip = enforce_write_limit(&state, peer_ip, &headers)?;
    let owner = caller_ipv4(&state, client_ip)?;
    let slot = extract_slot_from_body(&state, Some(&path_listener), &body, owner)?;
    upsert_slot_common(&state, slot, &headers, &body, client_ip).await
}

async fn upsert_slot_common(
    state: &ApiState,
    slot: EpdgSlotKey,
    headers: &HeaderMap,
    body: &UpsertRecordBody,
    client_ip: IpAddr,
) -> Result<Json<RecordResponse>, ApiError> {
    let epdg_ipv6 =
        parse_ipv6_with_hint(&body.epdg_ipv6).map_err(|e| ApiError::bad_request(e.to_string()))?;
    validate_epdg_target_ipv6(state, epdg_ipv6)?;

    let valid_duration_secs = body
        .valid_duration_secs
        .unwrap_or(state.cfg.aaaa.default_valid_secs);
    if valid_duration_secs < state.cfg.aaaa.min_valid_secs
        || valid_duration_secs > state.cfg.aaaa.max_valid_secs
    {
        return Err(ApiError::bad_request(format!(
            "valid_duration_secs must be between {} and {} seconds (up to 7 days)",
            state.cfg.aaaa.min_valid_secs, state.cfg.aaaa.max_valid_secs
        )));
    }

    let ttl = body.ttl.unwrap_or(state.cfg.aaaa.default_ttl);
    if ttl < state.cfg.aaaa.min_ttl || ttl > state.cfg.aaaa.max_ttl {
        return Err(ApiError::bad_request(format!(
            "ttl must be between {} and {} seconds",
            state.cfg.aaaa.min_ttl, state.cfg.aaaa.max_ttl
        )));
    }

    let provided_token = extract_record_token(headers, body.token.as_deref())?;

    let upsert_res = state
        .db
        .upsert_epdg_aaaa(UpsertEpdgAaaaInput {
            slot,
            epdg_ipv6,
            ttl,
            valid_duration_secs,
            provided_token,
            max_active_records: state.cfg.aaaa.max_active_records,
            creator_subnet: client_subnet(client_ip).to_string(),
            max_active_records_per_subnet: state.cfg.aaaa.max_active_records_per_subnet,
        })
        .await;

    state.aaaa_cache.invalidate(slot);

    let rec = upsert_res.map_err(ApiError::from_db)?;
    to_record_response(state, rec)
}

async fn handle_get_record_path(
    State(state): State<Arc<ApiState>>,
    Path(raw_listener): Path<String>,
) -> Result<Json<RecordResponse>, ApiError> {
    let slot = parse_slot_from_listener_str(&state, &raw_listener)?;
    fetch_record_common(&state, slot).await
}

async fn handle_get_record_query(
    State(state): State<Arc<ApiState>>,
    MaybeClientIp(peer_ip): MaybeClientIp,
    headers: HeaderMap,
    Query(q): Query<SlotQuery>,
) -> Result<Json<RecordResponse>, ApiError> {
    let slot = slot_from_query(&state, peer_ip, &headers, &q)?;
    fetch_record_common(&state, slot).await
}

async fn fetch_record_common(
    state: &ApiState,
    slot: EpdgSlotKey,
) -> Result<Json<RecordResponse>, ApiError> {
    let rec = state
        .db
        .get_active_epdg_aaaa_by_slot(slot)
        .await
        .map_err(ApiError::from_db)?
        .ok_or_else(|| ApiError::not_found("no active ePDG AAAA record for this listener slot"))?;

    to_record_response(state, rec)
}

async fn handle_delete_record_path(
    State(state): State<Arc<ApiState>>,
    MaybeClientIp(peer_ip): MaybeClientIp,
    headers: HeaderMap,
    Path(raw_listener): Path<String>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let client_ip = enforce_write_limit(&state, peer_ip, &headers)?;
    let owner = caller_ipv4(&state, client_ip)?;
    let slot = ensure_owned(parse_slot_from_listener_str(&state, &raw_listener)?, owner)?;
    delete_record_common(&state, slot, &headers).await
}

async fn handle_delete_record_query(
    State(state): State<Arc<ApiState>>,
    MaybeClientIp(peer_ip): MaybeClientIp,
    headers: HeaderMap,
    Query(q): Query<SlotQuery>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let client_ip = enforce_write_limit(&state, peer_ip, &headers)?;
    let owner = caller_ipv4(&state, client_ip)?;
    if q.ipv4.is_some() {
        return Err(ipv4_param_refused(owner));
    }
    let slot = parse_slot(&q.mcc, &q.mnc, owner)?;
    delete_record_common(&state, slot, &headers).await
}

async fn delete_record_common(
    state: &ApiState,
    slot: EpdgSlotKey,
    headers: &HeaderMap,
) -> Result<Json<DeleteResponse>, ApiError> {
    let provided_token = extract_record_token(headers, None)?;
    let del_res = state
        .db
        .delete_epdg_aaaa_by_slot(slot, provided_token)
        .await;
    state.aaaa_cache.invalidate(slot);
    let deleted = del_res.map_err(ApiError::from_db)?;

    if !deleted {
        return Err(ApiError::not_found(
            "no record found for this listener slot",
        ));
    }
    Ok(Json(DeleteResponse { deleted: true }))
}

/// Works out which slot a create/update request is for. The slot always belongs to `owner`, the
/// IPv4 address the request comes from: a listener address must encode it, and an explicit
/// `ipv4` is refused.
fn extract_slot_from_body(
    state: &ApiState,
    path_listener: Option<&str>,
    body: &UpsertRecordBody,
    owner: Ipv4Addr,
) -> Result<EpdgSlotKey, ApiError> {
    if body.ipv4.is_some() {
        return Err(ipv4_param_refused(owner));
    }
    let listener_s = match (path_listener, body.listener_ipv6.as_deref()) {
        (Some(p), Some(b)) => {
            let sp = parse_slot_from_listener_str(state, p)?;
            let sb = parse_slot_from_listener_str(state, b)?;
            if sp != sb {
                return Err(ApiError::bad_request(
                    "listener_ipv6 in URL path does not match listener_ipv6 in JSON body",
                ));
            }
            Some(sp)
        }
        (Some(p), None) => Some(parse_slot_from_listener_str(state, p)?),
        (None, Some(b)) => Some(parse_slot_from_listener_str(state, b)?),
        (None, None) => None,
    };

    let has_components = body.mcc.is_some() || body.mnc.is_some();
    match (listener_s, has_components) {
        (Some(_), true) => Err(ApiError::bad_request(
            "specify either 'listener_ipv6' OR ('mcc', 'mnc'), not both",
        )),
        (Some(slot), false) => ensure_owned(slot, owner),
        (None, true) => {
            let mcc = body
                .mcc
                .as_deref()
                .ok_or_else(|| ApiError::bad_request("missing 'mcc'"))?;
            let mnc = body
                .mnc
                .as_deref()
                .ok_or_else(|| ApiError::bad_request("missing 'mnc'"))?;
            parse_slot(mcc, mnc, owner)
        }
        (None, false) => Err(ApiError::bad_request(
            "must specify either ('mcc', 'mnc') or 'listener_ipv6'",
        )),
    }
}

fn parse_slot_from_listener_str(state: &ApiState, raw: &str) -> Result<EpdgSlotKey, ApiError> {
    let v6 = parse_ipv6_with_hint(raw).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let decoded = decode_epdg_ipv6(state.cfg.dns.routed_prefix, v6).ok_or_else(|| {
        ApiError::bad_request(format!(
            "listener IPv6 '{v6}' is not a valid encoded <prefix_64>:<0|6|a><mcc>:<mnc>:<ipv4> address in {}",
            state.cfg.dns.routed_prefix
        ))
    })?;
    Ok(decoded.slot_key())
}

/// Slot for a read-only query (encode / lookup): an explicit `ipv4`, or else the caller's own.
fn slot_from_query(
    state: &ApiState,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    q: &SlotQuery,
) -> Result<EpdgSlotKey, ApiError> {
    let ipv4 = match q.ipv4.as_deref() {
        Some(raw) => parse_ipv4_param(raw)?,
        None => caller_ipv4(state, effective_client_ip(state, peer_ip, headers))?,
    };
    parse_slot(&q.mcc, &q.mnc, ipv4)
}

fn parse_ipv4_param(raw: &str) -> Result<Ipv4Addr, ApiError> {
    raw.trim()
        .parse()
        .map_err(|_| ApiError::bad_request(format!("invalid IPv4 address '{raw}'")))
}

fn parse_slot(mcc_s: &str, mnc_s: &str, ipv4: Ipv4Addr) -> Result<EpdgSlotKey, ApiError> {
    let mcc_bcd = parse_mcc_bcd(mcc_s.trim()).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let mnc_bcd = parse_mnc_bcd(mnc_s.trim()).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if ipv4.is_unspecified() {
        return Err(ApiError::bad_request("ipv4 cannot be 0.0.0.0"));
    }
    Ok(EpdgSlotKey {
        mcc_bcd,
        mnc_bcd,
        key_v4: u32::from(ipv4),
    })
}

/// The IPv4 address a record belongs to: the one the client connects from. Records are never
/// registered for an address the caller does not hold, so nobody can claim someone else's slots.
fn caller_ipv4(state: &ApiState, client_ip: IpAddr) -> Result<Ipv4Addr, ApiError> {
    match client_ip {
        IpAddr::V6(v6) => Err(ApiError::bad_request(format!(
            "this request came over IPv6 ({v6}), but records belong to the public IPv4 address \
             you connect from; retry over IPv4 (for example `curl -4`)"
        ))),
        IpAddr::V4(v4) if state.cfg.aaaa.allow_private_client_ipv4 || is_public_ipv4(v4) => Ok(v4),
        IpAddr::V4(v4) => Err(ApiError::forbidden(format!(
            "{v4} is not a public IPv4 address, and records belong to the public IPv4 address you \
             connect from (behind a reverse proxy, the proxy must connect over loopback and set \
             X-Real-IP)"
        ))),
    }
}

/// Addresses a client on the internet never connects from: "this network", private, shared
/// (carrier-grade NAT), loopback, link-local, multicast, reserved and broadcast.
fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(a == 0
        || ip.is_private()
        || (a == 100 && (b & 0xc0) == 64)
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || a >= 240)
}

fn ensure_owned(slot: EpdgSlotKey, owner: Ipv4Addr) -> Result<EpdgSlotKey, ApiError> {
    if slot.ipv4() != owner {
        return Err(ApiError::forbidden(format!(
            "this listener belongs to IPv4 {}, but the request comes from {owner}; records can \
             only be changed from the IPv4 address they belong to",
            slot.ipv4()
        )));
    }
    Ok(slot)
}

fn ipv4_param_refused(owner: Ipv4Addr) -> ApiError {
    ApiError::bad_request(format!(
        "'ipv4' is not accepted here: records always belong to the IPv4 address you connect from \
         ({owner})"
    ))
}

fn validate_epdg_target_ipv6(state: &ApiState, ipv6: Ipv6Addr) -> Result<(), ApiError> {
    let segs = ipv6.segments();
    let is_ipv4_compat = segs[..6] == [0, 0, 0, 0, 0, 0];
    let is_nat64_wellknown = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
    if ipv6.is_unspecified()
        || ipv6.is_loopback()
        || ipv6.is_multicast()
        || ipv6.is_unicast_link_local()
        || ipv6.to_ipv4_mapped().is_some()
        || is_ipv4_compat
        || is_nat64_wellknown
    {
        return Err(ApiError::bad_request(
            "epdg_ipv6 must be a routable unicast IPv6 address (cannot be ::, ::1, link-local, multicast, NAT64, or IPv4-mapped/compatible)",
        ));
    }
    if state.cfg.dns.routed_prefix.contains(&ipv6) {
        return Err(ApiError::bad_request(format!(
            "epdg_ipv6 ({ipv6}) cannot point back into the DNS server's own routed prefix {}",
            state.cfg.dns.routed_prefix
        )));
    }
    let is_ula = (ipv6.octets()[0] & 0xfe) == 0xfc;
    if is_ula && !state.cfg.aaaa.allow_ula_target {
        return Err(ApiError::bad_request(
            "Unique Local Addresses (fc00::/7) are disabled by aaaa.allow_ula_target",
        ));
    }
    Ok(())
}

fn extract_record_token(
    headers: &HeaderMap,
    body_token: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let hdr_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let raw = match (
        body_token.map(str::trim).filter(|s| !s.is_empty()),
        hdr_token,
    ) {
        (Some(a), Some(b)) if a != b => {
            return Err(ApiError::bad_request(
                "conflicting token in Authorization header and JSON body",
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if let Some(tok) = raw {
        if tok.len() < 8 || tok.len() > 256 {
            return Err(ApiError::bad_request(
                "optional record token must be 8..=256 characters",
            ));
        }
        return Ok(Some(tok.to_string()));
    }
    Ok(None)
}

/// The address the request really comes from: the peer, or the address a trusted loopback reverse
/// proxy reports. IPv4-mapped IPv6 addresses (from a dual-stack socket) are turned into IPv4.
fn effective_client_ip(state: &ApiState, peer_ip: Option<IpAddr>, headers: &HeaderMap) -> IpAddr {
    let direct_ip = peer_ip
        .unwrap_or(IpAddr::V6(Ipv6Addr::LOCALHOST))
        .to_canonical();
    let ip = if state.cfg.http.trust_loopback_proxy_headers && direct_ip.is_loopback() {
        extract_forwarded_ip(headers).unwrap_or(direct_ip)
    } else {
        direct_ip
    };
    ip.to_canonical()
}

/// Applies the HTTP write rate limit and returns the effective client IP.
fn enforce_write_limit(
    state: &ApiState,
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
) -> Result<IpAddr, ApiError> {
    let effective_ip = effective_client_ip(state, peer_ip, headers);
    if !state.write_limiter.check(effective_ip) {
        return Err(ApiError::too_many(
            "HTTP API write rate limit exceeded; please slow down",
        ));
    }
    Ok(effective_ip)
}

fn extract_forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return Some(real_ip);
    }
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next_back())
        .and_then(|last| last.trim().parse::<IpAddr>().ok())
}

fn mnc_2digit_opt(mnc_bcd: u16) -> Option<String> {
    if (mnc_bcd >> 8) == 0 {
        Some(format!("{}{}", (mnc_bcd >> 4) & 0xf, mnc_bcd & 0xf))
    } else {
        None
    }
}

fn to_record_response(
    state: &ApiState,
    rec: EpdgAaaaRecord,
) -> Result<Json<RecordResponse>, ApiError> {
    let listeners = encode_all_modes(
        state.cfg.dns.routed_prefix,
        rec.slot.mcc_bcd,
        rec.slot.mnc_bcd,
        rec.slot.ipv4(),
    )
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    Ok(Json(RecordResponse {
        listeners,
        epdg_ipv6: rec.epdg_ipv6,
        mcc: bcd_to_3digits(rec.slot.mcc_bcd),
        mnc_3digit: bcd_to_3digits(rec.slot.mnc_bcd),
        mnc_2digit: mnc_2digit_opt(rec.slot.mnc_bcd),
        ipv4: rec.slot.ipv4(),
        epdg_aaaa_enabled: state.cfg.dns.enable_epdg_aaaa,
        ttl: rec.ttl,
        valid_duration_secs: rec.valid_duration_secs,
        remaining_secs: rec.remaining_secs,
        token_protected: rec.token_protected,
        expires_at: rec.expires_at,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
    }))
}

fn snapshot_metrics(limiter: &DnsRateLimiter) -> MetricsSnapshot {
    MetricsSnapshot {
        allowed: limiter.metrics.allowed.load(Ordering::Relaxed),
        dropped_prefix: limiter.metrics.dropped_prefix.load(Ordering::Relaxed),
        dropped_global: limiter.metrics.dropped_global.load(Ordering::Relaxed),
        send_errors: limiter.metrics.send_errors.load(Ordering::Relaxed),
        amplification_truncated: limiter
            .metrics
            .amplification_truncated
            .load(Ordering::Relaxed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_ipv4_clients_own_records() {
        for public in [
            "1.1.1.1",
            "203.0.113.7",
            "100.63.255.255",
            "100.128.0.1",
            "223.255.255.1",
        ] {
            assert!(is_public_ipv4(public.parse().unwrap()), "{public}");
        }
        for internal in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "172.17.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_public_ipv4(internal.parse().unwrap()), "{internal}");
        }
    }
}
