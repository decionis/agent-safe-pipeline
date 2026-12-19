// Package verifier is an independent implementation of the Verifying
// Provider Profile (docs/authority/verifying-provider.md in the
// agent-safe-pipeline repository), VP-1 and VP-2, written against the
// profile's text and held to its vectors. It shares no code with the
// executor; that is the point of a second implementation.
package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
)

// The refusal codes the profile names.
const (
	SignatureInvalidOrIncomplete          = "SIGNATURE_INVALID_OR_INCOMPLETE"
	AttestationInvalid                    = "ATTESTATION_INVALID"
	AttestationDoesNotDescribeThisRequest = "ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST"
	DelegationNotAccepted                 = "DELEGATION_NOT_ACCEPTED"
	DelegationInvalid                     = "DELEGATION_INVALID"
	DelegationOutOfScope                  = "DELEGATION_OUT_OF_SCOPE"
	GrantReplayed                         = "GRANT_REPLAYED"
	TargetStateChanged                    = "TARGET_STATE_CHANGED"
)

const (
	// AttestationType is the protected header typ of a claim attestation.
	AttestationType = "decionis-claim-attestation+jwt"
	// JCSProfile is the one canonicalization profile this version defines.
	JCSProfile = "RFC8785/JCS"
	// DelegationDetailsType is the RFC 9396 authorization_details type of one
	// link of a delegation chain.
	DelegationDetailsType = "https://decionis.com/authorization/execution-delegation"
	// DelegationMaxLinks is the most links a chain has: the delegation the
	// customer granted and three below it.
	DelegationMaxLinks = 4
	label              = "agentsafe"
)

var (
	baseComponents  = []string{"@method", "@path", "content-digest", "idempotency-key", "x-agent-safe-intent-hash"}
	grantComponents = []string{"x-agent-safe-grant-id", "x-agent-safe-decision-id", "x-agent-safe-claim-attestation"}
	known           = append(append([]string{}, baseComponents...), grantComponents...)
	createdParam    = regexp.MustCompile(`;created=(\d{1,12})(?:;|$)`)
	keyIDParam      = regexp.MustCompile(`;keyid="([^"]*)"(?:;|$)`)
	algParam        = regexp.MustCompile(`;alg="([a-z0-9-]+)"(?:;|$)`)
	signatureValue  = regexp.MustCompile(`^agentsafe=:(.*):$`)
)

// ExecutorKey is a key the provider issued to, or registered for, the
// executor, by the keyid a signature names. Exactly one of PublicKey and
// Secret is set, by Algorithm: "ed25519" or "hmac-sha256".
type ExecutorKey struct {
	KeyID     string
	Algorithm string
	PublicKey ed25519.PublicKey
	Secret    []byte
}

// JWK is one key of the authority's execution-grant JWKS, as served.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
}

// JWKS is the authority's execution-grant key set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// ReplayStore keeps the grants a provider accepted until their attestation
// expires. Record answers true when the grant was not there and is now, and
// false when it was: the second presentation. The profile's step 8.
type ReplayStore interface {
	Record(grantID string, expiresAt time.Time) bool
}

// Options configures a provider.
type Options struct {
	// Effects says whether this endpoint effects anything; an effecting
	// provider requires all eight components covered.
	Effects         bool
	ExecutorKeys    []ExecutorKey
	AuthorityJWKS   JWKS
	AuthorityIssuer string
	// ClockWindow is how far `created` may lie from now, each way.
	ClockWindow time.Duration
	// RefuseDelegations makes this a provider that effects only what the
	// customer's own agents do, and refuses a grant a vendor's agent claimed
	// under a delegation with DelegationNotAccepted. False, the default,
	// effects delegated grants inside their chain. Step 7a.
	RefuseDelegations bool
	// Environment is the environment this provider runs in, as delegations
	// name one (production, staging): a link that lists environments must
	// list it. Empty states none, and leaves the check to the authority.
	// Step 7a.
	Environment string
	Replay      ReplayStore
	Now         func() time.Time
}

// Request is what the provider received. Header names are lower case; a
// covered header received more than once is a refusal and must not be
// collapsed into this map. Body is nil when the request carried none.
type Request struct {
	Method  string
	Path    string
	Body    []byte
	Headers map[string]string
}

// Binding is the part of the attestation's binding the provider reads.
type Binding struct {
	IntentHash                              string `json:"intent_hash"`
	ExecutionPayloadDigest                  string `json:"execution_payload_digest"`
	ExecutionPayloadCanonicalizationProfile string `json:"execution_payload_canonicalization_profile"`
	// The target's version the grant was decided against, when the
	// attestation names one: the precondition of the write, compared as a
	// strong If-Match compares. Nil when it names none.
	ExpectedStateVersion *string `json:"expected_state_version,omitempty"`
}

// Target is what a request would change, as the provider reads it under the
// lock its effect takes: its version now, or a nil Version when it no longer
// exists. A provider that cannot read it before effecting passes none, and
// applies the attestation's ExpectedStateVersion as its write's own
// precondition.
type Target struct {
	Version *string
	// VersionUnread says the provider did not read the target's version:
	// step 9 is then its own, at its write, as with no Target at all. A
	// Target that only names the Resource sets it.
	VersionUnread bool
	// Resource is the resource the request would change, as the provider
	// names it, for step 7a: checked against every link's locations. Empty
	// names none, and leaves the resource to the authority, which checked it
	// when the grant was decided.
	Resource string
}

// Delegation is the delegation a grant was claimed under, when a vendor's
// agent acted for the customer: the action the grant names, the agent that
// acted, and every link from the delegation it acted under up to the one the
// customer granted.
type Delegation struct {
	Action string
	// DelegationID is the delegation acted under, the first of Chain.
	DelegationID string
	// Agent is the agent that acted, agent:{id}.
	Agent string
	// AgentOrgID is the organisation that agent belongs to.
	AgentOrgID string
	// Chain is every delegation id, the one acted under first.
	Chain []string
}

// Claims is the part of the attestation the provider reads; the authority's
// schema has more. The dossier, the claim-token digest and the attestation's
// own id are what a receipt (VP-3, receipt.go) is built from.
type Claims struct {
	Iss              string  `json:"iss"`
	Sub              string  `json:"sub"`
	DecisionID       string  `json:"decision_id"`
	DossierID        string  `json:"dossier_id"`
	Binding          Binding `json:"binding"`
	ClaimTokenDigest string  `json:"claim_token_digest"`
	JTI              string  `json:"jti"`
	Exp              float64 `json:"exp"`
	// Delegation is set only when the grant was claimed under a delegation;
	// step 7a held it.
	Delegation *Delegation `json:"-"`
}

// Verdict is the outcome of the procedure for one request. Attestation is
// set on an accepted dispatch, and nil for a read a non-effecting provider
// verified at VP-1 alone. A refusal carries none, except TargetStateChanged:
// the provider's own refusal of a genuine, now spent, attestation, whose
// claims a provider at VP-3 signs its refusal as a receipt from.
type Verdict struct {
	Accepted    bool
	ReasonCode  string
	Attestation *Claims
}

func refuse(code string) Verdict { return Verdict{ReasonCode: code} }

// Verify runs the whole procedure for one received request. target is the
// provider's own read of what the request would change: the resource, for
// step 7a, and the version, for step 9. nil names no resource, and leaves
// step 9 to the provider, at its write, with the accepted claims'
// ExpectedStateVersion.
func Verify(request Request, options Options, target *Target) Verdict {
	now := time.Now
	if options.Now != nil {
		now = options.Now
	}
	nowSeconds := now().Unix()
	if !signatureHolds(request, options, nowSeconds) {
		return refuse(SignatureInvalidOrIncomplete)
	}
	if !options.Effects {
		return Verdict{Accepted: true}
	}
	claims, payload, err := attestationOf(request.Headers["x-agent-safe-claim-attestation"], options)
	if err != nil {
		return refuse(AttestationInvalid)
	}
	if err := described(claims, request, nowSeconds); err != nil {
		return refuse(AttestationDoesNotDescribeThisRequest)
	}
	// Step 7a, before the presentation is recorded: a delegation this
	// provider will not effect leaves the grant unspent here.
	delegation, code := delegated(payload, options, target)
	if code != "" {
		return refuse(code)
	}
	claims.Delegation = delegation
	if !options.Replay.Record(claims.Sub, time.Unix(int64(claims.Exp), 0)) {
		return refuse(GrantReplayed)
	}
	// Step 9, after the presentation is recorded: the attestation is genuine
	// and now spent, and what refuses is the provider's own state, compared
	// byte for byte as a strong If-Match compares. A target that no longer
	// exists is at no version.
	expected := claims.Binding.ExpectedStateVersion
	if expected != nil && target != nil && !target.VersionUnread && (target.Version == nil || *target.Version != *expected) {
		return Verdict{ReasonCode: TargetStateChanged, Attestation: claims}
	}
	return Verdict{Accepted: true, Attestation: claims}
}

// ContentDigest is the RFC 9530 value the executor sends for a body, the
// empty body included.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// Steps 0 to 5.
func signatureHolds(request Request, options Options, nowSeconds int64) bool {
	input, ok := request.Headers["signature-input"]
	if !ok || !strings.HasPrefix(input, label+"=") {
		return false
	}
	parameters := strings.TrimPrefix(input, label+"=")
	encoded := signatureValue.FindStringSubmatch(request.Headers["signature"])
	if encoded == nil {
		return false
	}
	if request.Headers["content-digest"] != ContentDigest(request.Body) {
		return false
	}
	covered := coveredComponents(parameters)
	if covered == nil {
		return false
	}
	required := baseComponents
	if options.Effects {
		required = known
	}
	for _, component := range required {
		if !contains(covered, component) {
			return false
		}
	}
	created, err := strconv.ParseInt(submatch(createdParam, parameters), 10, 64)
	if err != nil {
		return false
	}
	window := int64(options.ClockWindow / time.Second)
	if created < nowSeconds-window || created > nowSeconds+window {
		return false
	}
	keyID := submatch(keyIDParam, parameters)
	algorithm := submatch(algParam, parameters)
	var key *ExecutorKey
	for index := range options.ExecutorKeys {
		if options.ExecutorKeys[index].KeyID == keyID && options.ExecutorKeys[index].Algorithm == algorithm {
			key = &options.ExecutorKeys[index]
			break
		}
	}
	if key == nil {
		return false
	}
	base, ok := signatureBase(request, covered, parameters)
	if !ok {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(encoded[1])
	if err != nil {
		return false
	}
	switch key.Algorithm {
	case "ed25519":
		return len(key.PublicKey) == ed25519.PublicKeySize && ed25519.Verify(key.PublicKey, base, signature)
	case "hmac-sha256":
		mac := hmac.New(sha256.New, key.Secret)
		mac.Write(base)
		return hmac.Equal(mac.Sum(nil), signature)
	default:
		return false
	}
}

// The covered components a signature-input names, or nil when the list is
// not one, names a component this profile does not know, or names one twice.
func coveredComponents(parameters string) []string {
	if !strings.HasPrefix(parameters, "(") {
		return nil
	}
	end := strings.IndexByte(parameters, ')')
	if end < 0 {
		return nil
	}
	inner := parameters[1:end]
	if inner == "" {
		return []string{}
	}
	names := strings.Split(inner, " ")
	seen := map[string]bool{}
	for index, quoted := range names {
		if len(quoted) < 3 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
			return nil
		}
		name := quoted[1 : len(quoted)-1]
		if !contains(known, name) || seen[name] {
			return nil
		}
		seen[name] = true
		names[index] = name
	}
	return names
}

// The base, exactly as both sides build it.
func signatureBase(request Request, covered []string, parameters string) ([]byte, bool) {
	lines := make([]string, 0, len(covered)+1)
	for _, component := range covered {
		var value string
		switch component {
		case "@method":
			value = strings.ToUpper(request.Method)
		case "@path":
			value = request.Path
		case "content-digest":
			value = ContentDigest(request.Body)
		default:
			header, ok := request.Headers[component]
			if !ok {
				return nil, false
			}
			value = header
		}
		lines = append(lines, `"`+component+`": `+value)
	}
	lines = append(lines, `"@signature-params": `+parameters)
	return []byte(strings.Join(lines, "\n")), true
}

type protectedHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Step 6: the attestation by form, key, signature, issuer and the shape of
// its claims; the claims when it is the authority's, and the whole payload,
// which step 7a reads the delegation from.
func attestationOf(compact string, options Options) (*Claims, map[string]any, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, nil, errors.New("form")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	if err != nil {
		return nil, nil, err
	}
	var header protectedHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, nil, err
	}
	if header.Alg != "EdDSA" || header.Typ != AttestationType {
		return nil, nil, errors.New("header")
	}
	var key ed25519.PublicKey
	for _, jwk := range options.AuthorityJWKS.Keys {
		if jwk.Kid == header.Kid && jwk.Kty == "OKP" && jwk.Crv == "Ed25519" {
			x, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(jwk.X, "="))
			if err != nil || len(x) != ed25519.PublicKeySize {
				return nil, nil, errors.New("key")
			}
			key = ed25519.PublicKey(x)
			break
		}
	}
	if key == nil {
		return nil, nil, errors.New("kid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	if err != nil {
		return nil, nil, err
	}
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), signature) {
		return nil, nil, errors.New("signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, nil, err
	}
	// The claims a provider compares, and the ones a receipt is built from,
	// must be there in the right type: an attestation without them is not one.
	var shape struct {
		Iss        *string `json:"iss"`
		Sub        *string `json:"sub"`
		DecisionID *string `json:"decision_id"`
		DossierID  *string `json:"dossier_id"`
		Binding    *struct {
			IntentHash                              *string         `json:"intent_hash"`
			ExecutionPayloadDigest                  *string         `json:"execution_payload_digest"`
			ExecutionPayloadCanonicalizationProfile *string         `json:"execution_payload_canonicalization_profile"`
			ExpectedStateVersion                    json.RawMessage `json:"expected_state_version"`
		} `json:"binding"`
		ClaimTokenDigest *string  `json:"claim_token_digest"`
		JTI              *string  `json:"jti"`
		Exp              *float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &shape); err != nil {
		return nil, nil, err
	}
	var whole map[string]any
	if err := json.Unmarshal(payload, &whole); err != nil {
		return nil, nil, err
	}
	if shape.Iss == nil || shape.Sub == nil || shape.DecisionID == nil || shape.DossierID == nil ||
		shape.Binding == nil || shape.Binding.IntentHash == nil ||
		shape.Binding.ExecutionPayloadDigest == nil ||
		shape.Binding.ExecutionPayloadCanonicalizationProfile == nil ||
		shape.ClaimTokenDigest == nil || shape.JTI == nil || shape.Exp == nil {
		return nil, nil, errors.New("shape")
	}
	if *shape.Iss != options.AuthorityIssuer {
		return nil, nil, errors.New("issuer")
	}
	// The version the grant was decided against is optional, and a string
	// when it is there; null is not one.
	var expected *string
	if shape.Binding.ExpectedStateVersion != nil {
		var version any
		if err := json.Unmarshal(shape.Binding.ExpectedStateVersion, &version); err != nil {
			return nil, nil, err
		}
		text, ok := version.(string)
		if !ok {
			return nil, nil, errors.New("shape")
		}
		expected = &text
	}
	return &Claims{
		Iss:        *shape.Iss,
		Sub:        *shape.Sub,
		DecisionID: *shape.DecisionID,
		DossierID:  *shape.DossierID,
		Binding: Binding{
			IntentHash:                              *shape.Binding.IntentHash,
			ExecutionPayloadDigest:                  *shape.Binding.ExecutionPayloadDigest,
			ExecutionPayloadCanonicalizationProfile: *shape.Binding.ExecutionPayloadCanonicalizationProfile,
			ExpectedStateVersion:                    expected,
		},
		ClaimTokenDigest: *shape.ClaimTokenDigest,
		JTI:              *shape.JTI,
		Exp:              *shape.Exp,
	}, whole, nil
}

// Step 7: whether the attestation describes this request.
func described(claims *Claims, request Request, nowSeconds int64) error {
	if request.Body == nil {
		return errors.New("no body")
	}
	digest, err := CanonicalDigest(request.Body)
	if err != nil {
		return err
	}
	if claims.Sub != request.Headers["x-agent-safe-grant-id"] ||
		claims.DecisionID != request.Headers["x-agent-safe-decision-id"] ||
		claims.Binding.IntentHash != request.Headers["x-agent-safe-intent-hash"] ||
		claims.Binding.ExecutionPayloadCanonicalizationProfile != JCSProfile ||
		claims.Binding.ExecutionPayloadDigest != digest ||
		!(claims.Exp > float64(nowSeconds)) {
		return errors.New("describes another request")
	}
	return nil
}

// One link of a delegation chain, as step 7a reads it.
type link struct {
	id           string
	actions      []string
	locations    []string
	environments []string
}

// Step 7a: the delegation, when the attestation carries one. The authority
// re-checked the whole chain when it attested the claim (every link active,
// inside its validity and hours, none wider than the one above), so a chain
// revoked before the claim has no attestation; what is left is the
// provider's: that it effects delegated work at all, that the chain is one
// the authority issues, and that the action, this resource and this
// environment are inside every link. No code, and no delegation, when the
// attestation carries none of the three claims, nor dlg_id.
func delegated(payload map[string]any, options Options, target *Target) (*Delegation, string) {
	_, hasAct := payload["act"]
	_, hasDetails := payload["authorization_details"]
	_, hasAction := payload["action"]
	_, hasDlgID := payload["dlg_id"]
	if !hasAct && !hasDetails && !hasAction && !hasDlgID {
		return nil, ""
	}
	if options.RefuseDelegations {
		return nil, DelegationNotAccepted
	}
	delegation, links, ok := chainOf(payload)
	if !ok {
		return nil, DelegationInvalid
	}
	resource := ""
	if target != nil {
		resource = target.Resource
	}
	for _, link := range links {
		if !actionWithin(link.actions, delegation.Action) ||
			(resource != "" && !resourceWithin(link.locations, resource)) ||
			(options.Environment != "" && !environmentWithin(link.environments, options.Environment)) {
			return nil, DelegationOutOfScope
		}
	}
	return delegation, ""
}

// Step 7a's form: the chain the attestation carries, read back into its
// links and the agent that acted, or false when it is not one the authority
// issues. act nests one level per link, the agent acting under the
// narrowest first; authorization_details lists the same links in the same
// order, each naming the one above it as its parent, the last naming none.
// dlg_id, when present, is the identifier of the first link.
func chainOf(payload map[string]any) (*Delegation, []link, bool) {
	action, ok := nonEmpty(payload["action"])
	details, isList := payload["authorization_details"].([]any)
	if !ok || !isList || len(details) == 0 || len(details) > DelegationMaxLinks {
		return nil, nil, false
	}
	entries := make([]map[string]any, 0, len(details))
	for _, detail := range details {
		entry, ok := detail.(map[string]any)
		if !ok {
			return nil, nil, false
		}
		entries = append(entries, entry)
	}
	links := make([]link, 0, len(entries))
	var agent, agentOrgID string
	actor, hasActor := payload["act"]
	for index, entry := range entries {
		object, ok := actor.(map[string]any)
		if !hasActor || !ok {
			return nil, nil, false
		}
		sub, subOK := nonEmpty(object["sub"])
		orgID, orgOK := nonEmpty(object["org_id"])
		delegationID, idOK := object["delegation_id"].(string)
		if !subOK || !strings.HasPrefix(sub, "agent:") || !orgOK {
			return nil, nil, false
		}
		kind, _ := entry["type"].(string)
		identifier, identifierOK := nonEmpty(entry["identifier"])
		actions, actionsOK := texts(entry, "actions", true)
		locations, locationsOK := texts(entry, "locations", false)
		environments, environmentsOK := texts(entry, "environments", false)
		if kind != DelegationDetailsType || !identifierOK || !idOK || delegationID != identifier ||
			!actionsOK || !locationsOK || !environmentsOK || !parentHolds(entries, index) {
			return nil, nil, false
		}
		if index == 0 {
			agent, agentOrgID = sub, orgID
		}
		links = append(links, link{id: identifier, actions: actions, locations: locations, environments: environments})
		actor, hasActor = object["act"]
	}
	// One actor for each link, and no more.
	if hasActor {
		return nil, nil, false
	}
	// dlg_id, when present, names the link acted under: the first.
	if dlgID, hasDlgID := payload["dlg_id"]; hasDlgID {
		if text, ok := dlgID.(string); !ok || text != links[0].id {
			return nil, nil, false
		}
	}
	chain := make([]string, 0, len(links))
	for _, link := range links {
		chain = append(chain, link.id)
	}
	return &Delegation{
		Action:       action,
		DelegationID: links[0].id,
		Agent:        agent,
		AgentOrgID:   agentOrgID,
		Chain:        chain,
	}, links, true
}

// Each link names the next one's identifier as its parent; the last, the
// delegation the customer granted, names none.
func parentHolds(entries []map[string]any, index int) bool {
	parent, hasParent := entries[index]["parent"]
	if index == len(entries)-1 {
		return !hasParent
	}
	named, ok := parent.(string)
	above, aboveOK := entries[index+1]["identifier"].(string)
	return hasParent && ok && aboveOK && named == above
}

// A non-empty string, or false.
func nonEmpty(value any) (string, bool) {
	text, ok := value.(string)
	return text, ok && text != ""
}

// A list of non-empty strings by name, an absent optional one as none, or
// false for anything else; a required list must have at least one.
func texts(object map[string]any, name string, required bool) ([]string, bool) {
	value, present := object[name]
	if !present && !required {
		return []string{}, true
	}
	list, ok := value.([]any)
	if !ok || (required && len(list) == 0) {
		return nil, false
	}
	result := make([]string, 0, len(list))
	for _, item := range list {
		text, ok := nonEmpty(item)
		if !ok {
			return nil, false
		}
		result = append(result, text)
	}
	return result, true
}

// Exact, or under a prefix.*; case-insensitive, as the authority matches a
// decision type.
func actionWithin(actions []string, action string) bool {
	wanted := strings.ToLower(action)
	for _, entry := range actions {
		pattern := strings.ToLower(entry)
		if strings.HasSuffix(pattern, ".*") {
			if strings.HasPrefix(wanted, pattern[:len(pattern)-1]) {
				return true
			}
		} else if wanted == pattern {
			return true
		}
	}
	return false
}

// Exact, or under one ending in *, with case; a link that names none allows
// any.
func resourceWithin(locations []string, resource string) bool {
	if len(locations) == 0 {
		return true
	}
	for _, entry := range locations {
		if strings.HasSuffix(entry, "*") {
			if strings.HasPrefix(resource, entry[:len(entry)-1]) {
				return true
			}
		} else if resource == entry {
			return true
		}
	}
	return false
}

// A link that names no environment allows any; case-insensitive.
func environmentWithin(environments []string, environment string) bool {
	if len(environments) == 0 {
		return true
	}
	wanted := strings.ToLower(environment)
	for _, entry := range environments {
		if strings.ToLower(entry) == wanted {
			return true
		}
	}
	return false
}

// CanonicalDigest is "sha256:" and the hex SHA-256 over the RFC 8785
// canonical form of a JSON object, or an error when the text is not one that
// is I-JSON: not valid UTF-8, not an object, a name repeated within one
// object, or a lone surrogate escape, each of which another parser would
// read differently.
func CanonicalDigest(body []byte) (string, error) {
	if !utf8.Valid(body) {
		return "", errors.New("not UTF-8")
	}
	if len(bytes.TrimLeft(body, " \n\r\t")) == 0 || bytes.TrimLeft(body, " \n\r\t")[0] != '{' {
		return "", errors.New("not a JSON object")
	}
	if hasRepeatedName(body) {
		return "", errors.New("repeated name")
	}
	if hasLoneSurrogate(body) {
		return "", errors.New("lone surrogate")
	}
	canonical, err := jcs.Transform(body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// A name repeated within one object, found by walking the tokens; also true
// for a text that is not JSON at all, which has no canonical form either.
func hasRepeatedName(body []byte) bool {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	var repeated bool
	var walk func() bool
	walk = func() bool {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		delim, isDelim := token.(json.Delim)
		if !isDelim {
			return true
		}
		switch delim {
		case '{':
			names := map[string]bool{}
			for decoder.More() {
				name, err := decoder.Token()
				if err != nil {
					return false
				}
				text, _ := name.(string)
				if names[text] {
					repeated = true
					return false
				}
				names[text] = true
				if !walk() {
					return false
				}
			}
			_, err := decoder.Token()
			return err == nil
		case '[':
			for decoder.More() {
				if !walk() {
					return false
				}
			}
			_, err := decoder.Token()
			return err == nil
		}
		return false
	}
	if !walk() {
		return true
	}
	if _, err := decoder.Token(); err == nil {
		return true
	}
	return repeated
}

// A \uD800-\uDFFF escape without its partner, read the way a JSON string is
// read, so an escaped backslash before a "u" is not mistaken for one. Go's
// decoder would replace a lone surrogate with U+FFFD and canonicalise
// something the authority never digested. Only strings carry escapes, and
// the grammar was checked before this runs.
func hasLoneSurrogate(body []byte) bool {
	inString := false
	pendingHigh := false
	for index := 0; index < len(body); index++ {
		char := body[index]
		if !inString {
			if char == '"' {
				inString = true
			}
			continue
		}
		unit, isEscape := escapedUnit(body, index)
		switch {
		case isEscape && unit >= 0xD800 && unit <= 0xDBFF:
			if pendingHigh {
				return true
			}
			pendingHigh = true
			index += 5
			continue
		case isEscape && unit >= 0xDC00 && unit <= 0xDFFF:
			if !pendingHigh {
				return true
			}
			pendingHigh = false
			index += 5
			continue
		}
		if pendingHigh {
			return true
		}
		switch {
		case isEscape:
			index += 5
		case char == '\\':
			index++
		case char == '"':
			inString = false
		}
	}
	return pendingHigh
}

// The code unit of a \uXXXX escape starting at index, when there is one.
func escapedUnit(body []byte, index int) (int64, bool) {
	if body[index] != '\\' || index+5 >= len(body) || body[index+1] != 'u' {
		return 0, false
	}
	unit, err := strconv.ParseInt(string(body[index+2:index+6]), 16, 32)
	if err != nil {
		return 0, false
	}
	return unit, true
}

func submatch(pattern *regexp.Regexp, text string) string {
	match := pattern.FindStringSubmatch(text)
	if match == nil {
		return ""
	}
	return match[1]
}

func contains(list []string, item string) bool {
	for _, candidate := range list {
		if candidate == item {
			return true
		}
	}
	return false
}
