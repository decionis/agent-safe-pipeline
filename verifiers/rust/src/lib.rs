//! An independent Rust implementation of the Verifying Provider Profile
//! (`docs/authority/verifying-provider.md` in the agent-safe-pipeline
//! repository), VP-1 and VP-2, the delegation of step 7a included, written
//! against the profile's text and held to its vectors. It shares no code with the executor; that is the point of a
//! second implementation.
//!
//! [`verify`] is the whole procedure for one received request. With the
//! `tower` feature, [`tower::VerifyingProviderLayer`] runs it in front of any
//! service that speaks `http::Request`.

#![forbid(unsafe_code)]

use base64::Engine;
use ed25519_compact::{PublicKey, Signature};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

pub mod canonical;
pub mod receipt;
#[cfg(feature = "tower")]
pub mod tower;

pub use canonical::{canonical_digest, canonical_json, NotIJson};
pub use receipt::{Effect, EffectStatus, Receipt, ReceiptError, RECEIPT_HEADER, RECEIPT_TYPE};

/// The protected header `typ` of a claim attestation.
pub const ATTESTATION_TYPE: &str = "decionis-claim-attestation+jwt";
/// The one canonicalization profile this version defines.
pub const JCS_PROFILE: &str = "RFC8785/JCS";
/// The RFC 9396 `authorization_details` type of one link of a delegation chain.
pub const DELEGATION_DETAILS_TYPE: &str = "https://decionis.com/authorization/execution-delegation";
/// The most links a chain has: the delegation the customer granted and three below it.
pub const DELEGATION_MAX_LINKS: usize = 4;
const LABEL: &str = "agentsafe";

const BASE_COMPONENTS: [&str; 5] = [
    "@method",
    "@path",
    "content-digest",
    "idempotency-key",
    "x-agent-safe-intent-hash",
];
const KNOWN_COMPONENTS: [&str; 8] = [
    "@method",
    "@path",
    "content-digest",
    "idempotency-key",
    "x-agent-safe-intent-hash",
    "x-agent-safe-grant-id",
    "x-agent-safe-decision-id",
    "x-agent-safe-claim-attestation",
];

/// The refusals the profile names, by their codes.
#[derive(Debug, Clone, PartialEq)]
pub enum Refusal {
    SignatureInvalidOrIncomplete,
    AttestationInvalid,
    AttestationDoesNotDescribeThisRequest,
    /// A delegated grant, at a provider that effects only what the
    /// customer's own agents do.
    DelegationNotAccepted,
    /// A delegation chain that is not one the authority issues.
    DelegationInvalid,
    /// A delegated grant whose action, resource or environment some link
    /// does not allow.
    DelegationOutOfScope,
    GrantReplayed,
    /// The provider's own refusal of a genuine, now spent, attestation: the
    /// target moved on. The claims are handed back, boxed as an acceptance's
    /// are, since a provider at VP-3 signs its refusal as a receipt built
    /// from them.
    TargetStateChanged(Box<ClaimAttestation>),
}

impl Refusal {
    /// The code as the profile spells it.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::SignatureInvalidOrIncomplete => "SIGNATURE_INVALID_OR_INCOMPLETE",
            Refusal::AttestationInvalid => "ATTESTATION_INVALID",
            Refusal::AttestationDoesNotDescribeThisRequest => {
                "ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST"
            }
            Refusal::DelegationNotAccepted => "DELEGATION_NOT_ACCEPTED",
            Refusal::DelegationInvalid => "DELEGATION_INVALID",
            Refusal::DelegationOutOfScope => "DELEGATION_OUT_OF_SCOPE",
            Refusal::GrantReplayed => "GRANT_REPLAYED",
            Refusal::TargetStateChanged(_) => "TARGET_STATE_CHANGED",
        }
    }

    /// The refusal body the profile names; the status is the provider's, 409 in the references.
    pub fn body(&self) -> String {
        format!(r#"{{"status":"REJECTED","reason_code":"{}"}}"#, self.code())
    }
}

/// A key the provider issued to, or registered for, the executor, by the keyid a signature names.
#[derive(Debug, Clone)]
pub enum ExecutorKey {
    Ed25519 {
        key_id: String,
        public_key: PublicKey,
    },
    HmacSha256 {
        key_id: String,
        secret: Vec<u8>,
    },
}

impl ExecutorKey {
    /// An Ed25519 key from its SPKI PEM, as the vectors and a key file carry it.
    pub fn ed25519_pem(key_id: &str, public_key_pem: &str) -> Result<Self, ed25519_compact::Error> {
        Ok(ExecutorKey::Ed25519 {
            key_id: key_id.to_owned(),
            public_key: PublicKey::from_pem(public_key_pem)?,
        })
    }

    /// A shared HMAC secret, as UTF-8 text.
    pub fn hmac(key_id: &str, shared_material_utf8: &str) -> Self {
        ExecutorKey::HmacSha256 {
            key_id: key_id.to_owned(),
            secret: shared_material_utf8.as_bytes().to_vec(),
        }
    }

    fn key_id(&self) -> &str {
        match self {
            ExecutorKey::Ed25519 { key_id, .. } | ExecutorKey::HmacSha256 { key_id, .. } => key_id,
        }
    }

    fn algorithm(&self) -> &'static str {
        match self {
            ExecutorKey::Ed25519 { .. } => "ed25519",
            ExecutorKey::HmacSha256 { .. } => "hmac-sha256",
        }
    }
}

/// The authority's execution-grant key set, as served: OKP Ed25519 keys by kid.
#[derive(Debug, Clone, Default)]
pub struct Jwks {
    keys: Vec<(String, PublicKey)>,
}

impl Jwks {
    /// Parses the JWKS document; entries that are not OKP Ed25519 keys are left out.
    pub fn parse(json: &str) -> Result<Self, serde_json::Error> {
        let document: Value = serde_json::from_str(json)?;
        let mut keys = Vec::new();
        for entry in document
            .get("keys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let text = |name: &str| entry.get(name).and_then(Value::as_str);
            if text("kty") != Some("OKP") || text("crv") != Some("Ed25519") {
                continue;
            }
            let (Some(kid), Some(x)) = (text("kid"), text("x")) else {
                continue;
            };
            let Ok(bytes) = base64url(x) else { continue };
            let Ok(key) = PublicKey::from_slice(&bytes) else {
                continue;
            };
            keys.push((kid.to_owned(), key));
        }
        Ok(Jwks { keys })
    }

    fn find(&self, kid: &str) -> Option<&PublicKey> {
        self.keys
            .iter()
            .find(|(id, _)| id == kid)
            .map(|(_, key)| key)
    }
}

/// Where a provider keeps the grants it accepted, until their attestation
/// expires. `record` answers true when the grant was not there and is now,
/// and false when it was: the second presentation. Shared by every instance
/// that can effect; the profile's step 8.
pub trait ReplayStore: Send + Sync {
    fn record(&self, grant_id: &str, expires_at: u64) -> bool;
}

/// A replay store for one process: enough for a single instance, and for the
/// vectors. Expired grants are forgotten on the next record, which is why the
/// store needs no life beyond the lease.
pub struct MemoryReplayStore {
    seen: Mutex<HashMap<String, u64>>,
    now: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl MemoryReplayStore {
    /// A store reading the clock given, in seconds since the epoch.
    pub fn with_clock(now: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        MemoryReplayStore {
            seen: Mutex::new(HashMap::new()),
            now: Box::new(now),
        }
    }
}

impl Default for MemoryReplayStore {
    fn default() -> Self {
        MemoryReplayStore::with_clock(unix_now)
    }
}

impl ReplayStore for MemoryReplayStore {
    fn record(&self, grant_id: &str, expires_at: u64) -> bool {
        let now = (self.now)();
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        seen.retain(|_, expiry| *expiry > now);
        if seen.contains_key(grant_id) {
            return false;
        }
        seen.insert(grant_id.to_owned(), expires_at);
        true
    }
}

/// Seconds since the epoch, from the wall clock.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Whether a provider effects what a vendor's agent was delegated to do for
/// the customer. Step 7a.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DelegatedGrants {
    /// Effect them, inside every link of the chain: the default.
    #[default]
    Accept,
    /// Effect only what the customer's own agents do.
    Refuse,
}

/// How this provider is configured.
pub struct Options {
    /// Whether this endpoint effects anything; an effecting provider requires all eight components covered.
    pub effects: bool,
    /// The keys the provider issued to the executor, unique by keyid.
    pub executor_keys: Vec<ExecutorKey>,
    /// The authority's execution-grant JWKS, as its well-known path serves it.
    pub authority_jwks: Jwks,
    /// The `iss` the provider trusts: `https://decionis.com` for Decionis.
    pub authority_issuer: String,
    /// How far `created` may lie from now, each way, in seconds.
    pub clock_window_seconds: u64,
    /// Whether this provider effects grants a vendor's agent claimed under a
    /// delegation; [`DelegatedGrants::Accept`] unless configured otherwise.
    pub delegation: DelegatedGrants,
    /// The environment this provider runs in, as delegations name one
    /// (`production`, `staging`), when it states one: a link that lists
    /// environments must list it. A provider that knows its own should state
    /// it. Step 7a.
    pub environment: Option<String>,
    pub replay: Box<dyn ReplayStore>,
    /// The provider's clock, in seconds since the epoch.
    pub now: Box<dyn Fn() -> u64 + Send + Sync>,
}

/// What the provider received. Header names are lower case; a covered header
/// received more than once is a refusal and must not be collapsed into this
/// map. `body` is `None` when the request carried none.
pub struct Request<'a> {
    pub method: &'a str,
    /// The request path, without its query.
    pub path: &'a str,
    pub body: Option<&'a [u8]>,
    pub headers: &'a HashMap<String, String>,
}

/// The part of the attestation the provider reads; the authority's schema has
/// more. The dossier, the claim-token digest and the attestation's own id are
/// what a receipt ([`receipt::Receipt`], VP-3) is built from.
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimAttestation {
    pub iss: String,
    pub sub: String,
    pub decision_id: String,
    pub dossier_id: String,
    pub intent_hash: String,
    pub execution_payload_digest: String,
    pub execution_payload_canonicalization_profile: String,
    /// The target's version the grant was decided against, when the
    /// attestation names one: the precondition of the write, compared as a
    /// strong `If-Match` compares.
    pub expected_state_version: Option<String>,
    pub claim_token_digest: String,
    pub jti: String,
    pub exp: f64,
    /// Present only when the grant was claimed under a delegation, which
    /// step 7a held to the request.
    pub delegation: Option<AttestedDelegation>,
}

/// The delegation a grant was claimed under, when a vendor's agent acted for
/// the customer: the action the grant names, the agent that acted, and every
/// link from the delegation it acted under up to the one the customer granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedDelegation {
    pub action: String,
    /// The delegation acted under, the first of `chain`.
    pub delegation_id: String,
    /// The agent that acted, `agent:{id}`.
    pub agent: String,
    /// The organisation that agent belongs to.
    pub agent_org_id: String,
    /// Every delegation id, the one acted under first.
    pub chain: Vec<String>,
}

/// What a request would change, as the provider knows it: the resource, for
/// step 7a, and its version, read under the lock its effect takes, for step
/// 9. The default states neither.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Target<'a> {
    /// The resource the request would change, as the provider names it:
    /// checked against every link's `locations`. Absent, step 7a leaves the
    /// resource to the authority, which checked it when the grant was decided.
    pub resource: Option<&'a str>,
    /// The target's version now. A provider that cannot read it before
    /// effecting states none, and applies the attestation's
    /// `expected_state_version` as its write's own precondition.
    pub version: Option<StateVersion<'a>>,
}

/// The target's version, as the provider read it for step 9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateVersion<'a> {
    /// The target's version now: an entity tag with its quotes, a resource version.
    At(&'a str),
    /// The target no longer exists, so it is at no version.
    Gone,
}

/// The outcome of the procedure for one request. `Accepted(None)` is a read
/// a non-effecting provider verified at VP-1 alone. The attestation is boxed
/// so a refusal, the common small value, is not sized by the rare large one.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Accepted(Option<Box<ClaimAttestation>>),
    Refused(Refusal),
}

/// The RFC 9530 value the executor sends for a body, the empty body included.
pub fn content_digest(body: Option<&[u8]>) -> String {
    let sum = Sha256::digest(body.unwrap_or(&[]));
    format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(sum)
    )
}

/// The whole procedure for one received request. `target` is the provider's
/// own read of what the request would change: its resource, for step 7a, and
/// its version, for step 9; without a version the step is the provider's, at
/// its write, with the accepted claims' `expected_state_version`.
pub fn verify(request: &Request<'_>, options: &Options, target: Target<'_>) -> Verdict {
    let now = (options.now)();
    if !signature_holds(request, options, now) {
        return Verdict::Refused(Refusal::SignatureInvalidOrIncomplete);
    }
    if !options.effects {
        return Verdict::Accepted(None);
    }
    let Some((mut attestation, claims)) = attestation_of(
        request.headers.get("x-agent-safe-claim-attestation"),
        options,
    ) else {
        return Verdict::Refused(Refusal::AttestationInvalid);
    };
    if !described(&attestation, request, now) {
        return Verdict::Refused(Refusal::AttestationDoesNotDescribeThisRequest);
    }
    // Step 7a, before the presentation is recorded: a delegation this
    // provider will not effect leaves the grant unspent here.
    match delegation_of(&claims, options, target.resource) {
        Ok(delegation) => attestation.delegation = delegation,
        Err(refusal) => return Verdict::Refused(refusal),
    }
    if !options
        .replay
        .record(&attestation.sub, attestation.exp as u64)
    {
        return Verdict::Refused(Refusal::GrantReplayed);
    }
    // Step 9, after the presentation is recorded: the attestation is genuine
    // and now spent, and what refuses is the provider's own state, compared
    // byte for byte as a strong If-Match compares. A target that no longer
    // exists is at no version.
    let changed = match (
        attestation.expected_state_version.as_deref(),
        target.version,
    ) {
        (Some(expected), Some(StateVersion::At(version))) => version != expected,
        (Some(_), Some(StateVersion::Gone)) => true,
        (None, _) | (_, None) => false,
    };
    if changed {
        return Verdict::Refused(Refusal::TargetStateChanged(Box::new(attestation)));
    }
    Verdict::Accepted(Some(Box::new(attestation)))
}

// Steps 0 to 5.
fn signature_holds(request: &Request<'_>, options: &Options, now: u64) -> bool {
    let Some(input) = request.headers.get("signature-input") else {
        return false;
    };
    let Some(parameters) = input.strip_prefix(&format!("{LABEL}=")) else {
        return false;
    };
    let Some(encoded) = request
        .headers
        .get("signature")
        .and_then(|value| value.strip_prefix(&format!("{LABEL}=:")))
        .and_then(|value| value.strip_suffix(':'))
    else {
        return false;
    };
    if request.headers.get("content-digest").map(String::as_str)
        != Some(content_digest(request.body).as_str())
    {
        return false;
    }
    let Some(covered) = covered_components(parameters) else {
        return false;
    };
    let required: &[&str] = if options.effects {
        &KNOWN_COMPONENTS
    } else {
        &BASE_COMPONENTS
    };
    if required
        .iter()
        .any(|component| !covered.contains(component))
    {
        return false;
    }
    let Some(created) =
        parameter(parameters, ";created=").and_then(|value| value.parse::<u64>().ok())
    else {
        return false;
    };
    let window = options.clock_window_seconds;
    if created + window < now || created > now + window {
        return false;
    }
    let key_id = quoted_parameter(parameters, ";keyid=\"");
    let algorithm = quoted_parameter(parameters, ";alg=\"");
    let Some(key) = options
        .executor_keys
        .iter()
        .find(|key| Some(key.key_id()) == key_id && Some(key.algorithm()) == algorithm)
    else {
        return false;
    };
    let Some(base) = signature_base(request, &covered, parameters) else {
        return false;
    };
    let Ok(signature) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return false;
    };
    match key {
        ExecutorKey::Ed25519 { public_key, .. } => {
            let Ok(signature) = Signature::from_slice(&signature) else {
                return false;
            };
            public_key.verify(&base, &signature).is_ok()
        }
        ExecutorKey::HmacSha256 { secret, .. } => {
            let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
                return false;
            };
            mac.update(&base);
            mac.verify_slice(&signature).is_ok()
        }
    }
}

/// The covered components a signature-input names, or None when the list is
/// not one, names a component this profile does not know, or names one twice.
fn covered_components(parameters: &str) -> Option<Vec<&str>> {
    let inner = parameters.strip_prefix('(')?;
    let end = inner.find(')')?;
    let inner = &inner[..end];
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut names = Vec::new();
    for quoted in inner.split(' ') {
        let name = quoted.strip_prefix('"')?.strip_suffix('"')?;
        if name.is_empty() || !KNOWN_COMPONENTS.contains(&name) || names.contains(&name) {
            return None;
        }
        names.push(name);
    }
    Some(names)
}

/// The base, exactly as both sides build it.
fn signature_base(request: &Request<'_>, covered: &[&str], parameters: &str) -> Option<Vec<u8>> {
    let mut lines = Vec::with_capacity(covered.len() + 1);
    for component in covered {
        let value = match *component {
            "@method" => request.method.to_ascii_uppercase(),
            "@path" => request.path.to_owned(),
            "content-digest" => content_digest(request.body),
            name => request.headers.get(name)?.clone(),
        };
        lines.push(format!("\"{component}\": {value}"));
    }
    lines.push(format!("\"@signature-params\": {parameters}"));
    Some(lines.join("\n").into_bytes())
}

/// The value of an unquoted parameter such as `;created=1700000000`.
fn parameter<'a>(parameters: &'a str, name: &str) -> Option<&'a str> {
    let start = parameters.find(name)? + name.len();
    let rest = &parameters[start..];
    let end = rest.find(';').unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The value of a quoted parameter such as `;keyid="executor-1"`.
fn quoted_parameter<'a>(parameters: &'a str, name: &str) -> Option<&'a str> {
    let start = parameters.find(name)? + name.len();
    let rest = &parameters[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn base64url(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text.trim_end_matches('='))
}

// Step 6: the attestation by form, key, signature, issuer and the shape of
// its claims; what the provider reads of them, and the claims as received for
// step 7a, when it is the authority's.
fn attestation_of(
    compact: Option<&String>,
    options: &Options,
) -> Option<(ClaimAttestation, Value)> {
    let compact = compact?;
    let mut parts = compact.split('.');
    let (header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let protected: Value = serde_json::from_slice(&base64url(header).ok()?).ok()?;
    let field = |name: &str| protected.get(name).and_then(Value::as_str);
    if field("alg") != Some("EdDSA") || field("typ") != Some(ATTESTATION_TYPE) {
        return None;
    }
    let key = options.authority_jwks.find(field("kid")?)?;
    let signature = Signature::from_slice(&base64url(signature).ok()?).ok()?;
    key.verify(format!("{header}.{payload}").as_bytes(), &signature)
        .ok()?;
    let claims: Value = serde_json::from_slice(&base64url(payload).ok()?).ok()?;
    // The claims a provider compares, and the ones a receipt is built from,
    // must be there in the right type: an attestation without them is not one.
    let text =
        |value: &Value, name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
    let binding = claims.get("binding")?;
    // The version the grant was decided against is optional, and a string
    // when it is there; null is not one.
    let expected_state_version = match binding.get("expected_state_version") {
        None => None,
        Some(Value::String(version)) => Some(version.clone()),
        Some(_) => return None,
    };
    let attestation = ClaimAttestation {
        iss: text(&claims, "iss")?,
        sub: text(&claims, "sub")?,
        decision_id: text(&claims, "decision_id")?,
        dossier_id: text(&claims, "dossier_id")?,
        intent_hash: text(binding, "intent_hash")?,
        execution_payload_digest: text(binding, "execution_payload_digest")?,
        execution_payload_canonicalization_profile: text(
            binding,
            "execution_payload_canonicalization_profile",
        )?,
        expected_state_version,
        claim_token_digest: text(&claims, "claim_token_digest")?,
        jti: text(&claims, "jti")?,
        exp: claims.get("exp").and_then(Value::as_f64)?,
        delegation: None,
    };
    if attestation.iss != options.authority_issuer {
        return None;
    }
    Some((attestation, claims))
}

// Step 7: whether the attestation describes this request.
fn described(attestation: &ClaimAttestation, request: &Request<'_>, now: u64) -> bool {
    let Some(body) = request.body else {
        return false;
    };
    let Ok(digest) = canonical_digest(body) else {
        return false;
    };
    let header = |name: &str| request.headers.get(name).map(String::as_str);
    Some(attestation.sub.as_str()) == header("x-agent-safe-grant-id")
        && Some(attestation.decision_id.as_str()) == header("x-agent-safe-decision-id")
        && Some(attestation.intent_hash.as_str()) == header("x-agent-safe-intent-hash")
        && attestation.execution_payload_canonicalization_profile == JCS_PROFILE
        && attestation.execution_payload_digest == digest
        && attestation.exp.partial_cmp(&(now as f64)) == Some(std::cmp::Ordering::Greater)
}

// Step 7a: the delegation, when the attestation carries one. The authority
// re-checked the whole chain when it attested the claim (every link active,
// inside its validity and its hours, none wider than the one above), so a
// chain revoked before the claim has no attestation; what is left is the
// provider's: that it effects delegated work at all, that the chain is one the
// authority issues, and that the action, this resource and this environment
// are inside every link. None when there is no chain.
fn delegation_of(
    claims: &Value,
    options: &Options,
    resource: Option<&str>,
) -> Result<Option<AttestedDelegation>, Refusal> {
    if ["act", "authorization_details", "action", "dlg_id"]
        .iter()
        .all(|name| claims.get(name).is_none())
    {
        return Ok(None);
    }
    if options.delegation == DelegatedGrants::Refuse {
        return Err(Refusal::DelegationNotAccepted);
    }
    let Some((delegation, links)) = chain_of(claims) else {
        return Err(Refusal::DelegationInvalid);
    };
    let environment = options.environment.as_deref();
    for link in &links {
        if !action_within(&link.actions, &delegation.action)
            || resource.is_some_and(|resource| !resource_within(&link.locations, resource))
            || environment
                .is_some_and(|environment| !environment_within(&link.environments, environment))
        {
            return Err(Refusal::DelegationOutOfScope);
        }
    }
    Ok(Some(delegation))
}

/// One link of a delegation chain, as far as the provider holds a request to it.
struct ChainLink<'a> {
    actions: Vec<&'a str>,
    locations: Vec<&'a str>,
    environments: Vec<&'a str>,
}

fn non_empty_text(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// A list of non-empty strings, or an absent one as none when it may be
/// absent; None for anything else, a required list that is empty included.
fn texts_of(value: Option<&Value>, required: bool) -> Option<Vec<&str>> {
    let Some(value) = value else {
        return if required { None } else { Some(Vec::new()) };
    };
    let texts = value
        .as_array()?
        .iter()
        .map(|entry| non_empty_text(Some(entry)))
        .collect::<Option<Vec<_>>>()?;
    if required && texts.is_empty() {
        return None;
    }
    Some(texts)
}

/// Step 7a's form: the chain the attestation carries, read back into its
/// links and the agent that acted, or None when it is not one the authority
/// issues. `act` nests one level per link, the agent acting under the
/// narrowest first; `authorization_details` lists the same links in the same
/// order, each naming the one above it as its `parent`, the last naming none.
/// `dlg_id`, when present, is the identifier of the first link.
fn chain_of(claims: &Value) -> Option<(AttestedDelegation, Vec<ChainLink<'_>>)> {
    let action = non_empty_text(claims.get("action"))?;
    let details = claims.get("authorization_details")?.as_array()?;
    if details.len() > DELEGATION_MAX_LINKS || !details.iter().all(Value::is_object) {
        return None;
    }
    let mut links = Vec::with_capacity(details.len());
    let mut chain = Vec::with_capacity(details.len());
    let mut actor = claims.get("act");
    let mut leaf = None;
    for (index, entry) in details.iter().enumerate() {
        let acting = actor?.as_object()?;
        let sub = non_empty_text(acting.get("sub")).filter(|sub| sub.starts_with("agent:"))?;
        let org_id = non_empty_text(acting.get("org_id"))?;
        let identifier = non_empty_text(entry.get("identifier"))?;
        let parent = entry.get("parent");
        let parent_holds = match details.get(index + 1) {
            None => parent.is_none(),
            Some(above) => parent == above.get("identifier"),
        };
        if entry.get("type").and_then(Value::as_str) != Some(DELEGATION_DETAILS_TYPE)
            || acting.get("delegation_id").and_then(Value::as_str) != Some(identifier)
            || !parent_holds
        {
            return None;
        }
        links.push(ChainLink {
            actions: texts_of(entry.get("actions"), true)?,
            locations: texts_of(entry.get("locations"), false)?,
            environments: texts_of(entry.get("environments"), false)?,
        });
        chain.push(identifier.to_owned());
        leaf.get_or_insert((sub, org_id));
        actor = acting.get("act");
    }
    // One actor for each link, and no more, a null one included; and at least one link.
    if actor.is_some() {
        return None;
    }
    let (agent, agent_org_id) = leaf?;
    // `dlg_id`, when present, names the link acted under: the first.
    if let Some(dlg_id) = claims.get("dlg_id") {
        if dlg_id.as_str() != chain.first().map(String::as_str) {
            return None;
        }
    }
    Some((
        AttestedDelegation {
            action: action.to_owned(),
            delegation_id: chain[0].clone(),
            agent: agent.to_owned(),
            agent_org_id: agent_org_id.to_owned(),
            chain,
        },
        links,
    ))
}

/// Exact, or under a `prefix.*`; without regard to case, as the authority
/// matches a decision type.
fn action_within(actions: &[&str], action: &str) -> bool {
    let wanted = action.to_lowercase();
    actions.iter().any(|entry| {
        let pattern = entry.to_lowercase();
        if pattern.ends_with(".*") {
            wanted.starts_with(&pattern[..pattern.len() - 1])
        } else {
            wanted == pattern
        }
    })
}

/// Exact, or under one ending in `*`, with regard to case; a link that names
/// none allows any.
fn resource_within(locations: &[&str], resource: &str) -> bool {
    locations.is_empty()
        || locations.iter().any(|entry| match entry.strip_suffix('*') {
            Some(prefix) => resource.starts_with(prefix),
            None => resource == *entry,
        })
}

/// Without regard to case; a link that names none allows any.
fn environment_within(environments: &[&str], environment: &str) -> bool {
    let wanted = environment.to_lowercase();
    environments.is_empty()
        || environments
            .iter()
            .any(|entry| entry.to_lowercase() == wanted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_replay_store_forgets_a_grant_once_its_attestation_expired() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        let clock = Arc::new(AtomicU64::new(1_789_819_200));
        let reading = clock.clone();
        let store = MemoryReplayStore::with_clock(move || reading.load(Ordering::SeqCst));
        assert!(store.record("g", 1_789_819_201));
        assert!(!store.record("g", 1_789_819_201));
        assert!(!store.record("g", 1_789_819_205));
        clock.store(1_789_819_201, Ordering::SeqCst);
        assert!(store.record("g", 1_789_819_205));
    }

    #[test]
    fn covered_components_refuse_the_unknown_and_the_repeated() {
        assert_eq!(covered_components("()").map(|list| list.len()), Some(0));
        assert!(covered_components(r#"("@method" "@path")"#).is_some());
        assert!(covered_components(r#"("@method" "@method")"#).is_none());
        assert!(covered_components(r#"("@method" "x-other")"#).is_none());
        assert!(covered_components(r#"("@method)"#).is_none());
        assert!(covered_components(r#""@method""#).is_none());
    }

    fn link(identifier: &str, parent: Option<&str>) -> Value {
        let mut link = serde_json::json!({
            "type": DELEGATION_DETAILS_TYPE,
            "identifier": identifier,
            "actions": ["payments.wire.*"],
        });
        if let Some(parent) = parent {
            link["parent"] = Value::from(parent);
        }
        link
    }

    fn actor(delegation_id: &str) -> Value {
        serde_json::json!({ "sub": "agent:a", "org_id": "o", "delegation_id": delegation_id })
    }

    /// A chain of two links, the actor under the narrowest first.
    fn two_links() -> Value {
        let mut act = actor("d2");
        act["act"] = actor("d1");
        serde_json::json!({
            "action": "payments.wire.send",
            "act": act,
            "authorization_details": [link("d2", Some("d1")), link("d1", None)],
        })
    }

    #[test]
    fn a_chain_reads_back_into_the_agent_and_its_links() {
        let claims = two_links();
        let (delegation, links) = chain_of(&claims).expect("a chain the authority issues");
        assert_eq!(delegation.delegation_id, "d2");
        assert_eq!(delegation.chain, ["d2", "d1"]);
        assert_eq!(delegation.agent, "agent:a");
        assert_eq!(links.len(), 2);
    }

    #[test]
    fn a_chain_refuses_what_the_authority_never_issues() {
        let broken: [fn(&mut Value); 8] = [
            // A null actor beyond the last link is still one more actor.
            |claims| claims["act"]["act"]["act"] = Value::Null,
            // A null parent on the root is still a parent.
            |claims| claims["authorization_details"][1]["parent"] = Value::Null,
            |claims| claims["authorization_details"][0]["parent"] = Value::from("d9"),
            |claims| claims["authorization_details"][1] = Value::from("d1"),
            |claims| claims["authorization_details"][1]["locations"] = Value::Null,
            |claims| claims["authorization_details"][1]["environments"] = serde_json::json!([""]),
            |claims| claims["authorization_details"] = serde_json::json!([]),
            |claims| claims["act"]["org_id"] = Value::from(""),
        ];
        for (index, breaking) in broken.iter().enumerate() {
            let mut claims = two_links();
            breaking(&mut claims);
            assert!(chain_of(&claims).is_none(), "case {index}");
        }
        let mut five = two_links();
        five["authorization_details"] = Value::Array(vec![link("d", None); 5]);
        assert!(chain_of(&five).is_none());
    }

    #[test]
    fn scope_matches_as_the_profile_compares() {
        assert!(action_within(&["Payments.Wire.*"], "payments.wire.send"));
        assert!(action_within(&["payments.wire.send"], "PAYMENTS.WIRE.SEND"));
        // Only an entry ending `.*` is a prefix; a bare `*` is a name.
        assert!(!action_within(&["payments.wire*"], "payments.wire.send"));
        assert!(!action_within(&["payments.wire.*"], "payments.wire"));
        assert!(resource_within(&[], "anything"));
        assert!(resource_within(&["wires/vendor-*"], "wires/vendor-7781"));
        assert!(!resource_within(&["wires/vendor-*"], "Wires/vendor-7781"));
        assert!(!resource_within(
            &["wires/vendor-7781"],
            "wires/vendor-77810"
        ));
        assert!(environment_within(&[], "staging"));
        assert!(environment_within(&["PRODUCTION"], "production"));
        assert!(!environment_within(&["production"], "staging"));
    }
}
