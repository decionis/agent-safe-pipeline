package verifier

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type vectorKey struct {
	KeyID          string `json:"keyid"`
	Alg            string `json:"alg"`
	PublicPEM      string `json:"public_pem"`
	SharedMaterial string `json:"shared_material_utf8"`
}

type vectorRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    *string           `json:"body"`
	// The provider's own read of the target, for step 9: absent for none,
	// null when it no longer exists.
	TargetVersion json.RawMessage `json:"target_version"`
	// The resource the request would change, as the provider names it, for
	// step 7a: absent for none.
	TargetResource *string `json:"target_resource"`
	Expect         struct {
		Outcome    string `json:"outcome"`
		ReasonCode string `json:"reason_code"`
		// The version the attestation names, handed back on an acceptance or
		// a step 9 refusal.
		ExpectedStateVersion *string `json:"expected_state_version"`
	} `json:"expect"`
}

func (request vectorRequest) received() Request {
	var body []byte
	if request.Body != nil {
		body = []byte(*request.Body)
	}
	return Request{Method: request.Method, Path: request.Path, Body: body, Headers: request.Headers}
}

func (request vectorRequest) target(t *testing.T) *Target {
	if request.TargetVersion == nil && request.TargetResource == nil {
		return nil
	}
	target := &Target{VersionUnread: request.TargetVersion == nil}
	if request.TargetVersion != nil {
		if err := json.Unmarshal(request.TargetVersion, &target.Version); err != nil {
			t.Fatal(err)
		}
	}
	if request.TargetResource != nil {
		target.Resource = *request.TargetResource
	}
	return target
}

type vector struct {
	Profile  string `json:"profile"`
	Version  string `json:"version"`
	Vector   string `json:"vector"`
	Level    string `json:"level"`
	Provider struct {
		Effects            bool   `json:"effects"`
		ClockWindowSeconds int    `json:"clock_window_seconds"`
		Now                string `json:"now"`
		AuthorityIssuer    string `json:"authority_issuer"`
		// For step 7a: the environment the provider states, and whether it
		// effects delegated grants, "accept" or "refuse"; absent, it states
		// none and accepts them.
		Environment string `json:"environment"`
		Delegation  string `json:"delegation"`
	} `json:"provider"`
	ExecutorKeys  []vectorKey     `json:"executor_keys"`
	AuthorityJWKS JWKS            `json:"authority_jwks"`
	Requests      []vectorRequest `json:"requests"`
}

// The vectors live at the repository root; walk up to them from this package.
func vectorsDirectory(t *testing.T) string {
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		candidate := filepath.Join(directory, "conformance", "provider", "vectors")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			t.Fatal("conformance/provider/vectors not found above this package")
		}
		directory = parent
	}
}

func executorKey(t *testing.T, key vectorKey) ExecutorKey {
	switch key.Alg {
	case "ed25519":
		block, _ := pem.Decode([]byte(key.PublicPEM))
		if block == nil {
			t.Fatalf("%s: not PEM", key.KeyID)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		public, ok := parsed.(ed25519.PublicKey)
		if !ok {
			t.Fatalf("%s: not an Ed25519 key", key.KeyID)
		}
		return ExecutorKey{KeyID: key.KeyID, Algorithm: "ed25519", PublicKey: public}
	case "hmac-sha256":
		return ExecutorKey{KeyID: key.KeyID, Algorithm: "hmac-sha256", Secret: []byte(key.SharedMaterial)}
	default:
		t.Fatalf("%s: unknown algorithm %q", key.KeyID, key.Alg)
		return ExecutorKey{}
	}
}

func readVector(t *testing.T, file string) vector {
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	return v
}

// A provider at the vector's instant, with the vector's keys and a replay
// store of its own.
func optionsFor(t *testing.T, v vector) Options {
	now, err := time.Parse(time.RFC3339Nano, v.Provider.Now)
	if err != nil {
		t.Fatal(err)
	}
	if v.Provider.Delegation != "" && v.Provider.Delegation != "accept" && v.Provider.Delegation != "refuse" {
		t.Fatalf("provider.delegation %q", v.Provider.Delegation)
	}
	keys := make([]ExecutorKey, 0, len(v.ExecutorKeys))
	for _, key := range v.ExecutorKeys {
		keys = append(keys, executorKey(t, key))
	}
	return Options{
		Effects:           v.Provider.Effects,
		ExecutorKeys:      keys,
		AuthorityJWKS:     v.AuthorityJWKS,
		AuthorityIssuer:   v.Provider.AuthorityIssuer,
		ClockWindow:       time.Duration(v.Provider.ClockWindowSeconds) * time.Second,
		RefuseDelegations: v.Provider.Delegation == "refuse",
		Environment:       v.Provider.Environment,
		Replay:            NewMemoryReplayStore(func() time.Time { return now }),
		Now:               func() time.Time { return now },
	}
}

// The version a verdict's attestation names, or nil when it names none or
// the verdict carries no attestation.
func stateVersion(verdict Verdict) *string {
	if verdict.Attestation == nil {
		return nil
	}
	return verdict.Attestation.Binding.ExpectedStateVersion
}

func sameVersion(got, want *string) bool {
	if got == nil || want == nil {
		return got == want
	}
	return *got == *want
}

func TestVectors(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(vectorsDirectory(t), "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 20 {
		t.Fatalf("found %d vectors", len(files))
	}
	for _, file := range files {
		v := readVector(t, file)
		t.Run(v.Vector, func(t *testing.T) {
			if v.Profile != "agent-safe.verifying-provider/1" || v.Version != "0.1" {
				t.Fatalf("profile %s version %s", v.Profile, v.Version)
			}
			options := optionsFor(t, v)
			for index, request := range v.Requests {
				verdict := Verify(request.received(), options, request.target(t))
				switch request.Expect.Outcome {
				case "ACCEPT":
					if !verdict.Accepted || verdict.ReasonCode != "" {
						t.Fatalf("request %d: expected ACCEPT, got %+v", index, verdict)
					}
					if v.Provider.Effects && verdict.Attestation == nil {
						t.Fatalf("request %d: an accepted dispatch carries its attestation", index)
					}
				case "REFUSE":
					if verdict.Accepted || verdict.ReasonCode != request.Expect.ReasonCode {
						t.Fatalf("request %d: expected %s, got %+v", index, request.Expect.ReasonCode, verdict)
					}
					// Only the provider's own refusal at step 9 hands the claims back.
					if (verdict.Attestation != nil) != (verdict.ReasonCode == TargetStateChanged) {
						t.Fatalf("request %d: %s with attestation %+v", index, verdict.ReasonCode, verdict.Attestation)
					}
				default:
					t.Fatalf("request %d: unknown outcome %q", index, request.Expect.Outcome)
				}
				if !sameVersion(stateVersion(verdict), request.Expect.ExpectedStateVersion) {
					t.Fatalf("request %d: expected_state_version %v, want %v", index, stateVersion(verdict), request.Expect.ExpectedStateVersion)
				}
			}
		})
	}
}

func TestStepNineHoldsTheEffectToTheVersionTheGrantWasDecidedOn(t *testing.T) {
	v := readVector(t, filepath.Join(vectorsDirectory(t), "state-version-unchanged-accepts.json"))
	request := v.Requests[0].received()
	decided, other, weak := `"17"`, `"18"`, `W/"17"`
	accepted := Verify(request, optionsFor(t, v), nil)
	if !accepted.Accepted || !sameVersion(stateVersion(accepted), &decided) {
		t.Fatalf("no target: %+v", accepted)
	}
	if same := Verify(request, optionsFor(t, v), &Target{Version: &decided}); !reflect.DeepEqual(same, accepted) {
		t.Fatalf("the same version: %+v", same)
	}
	for name, target := range map[string]*Target{
		"another version":                {Version: &other},
		"the weak tag of the same value": {Version: &weak},
		"a target that no longer exists": {},
	} {
		options := optionsFor(t, v)
		refused := Verify(request, options, target)
		if refused.Accepted || refused.ReasonCode != TargetStateChanged || !reflect.DeepEqual(refused.Attestation, accepted.Attestation) {
			t.Errorf("%s: %+v", name, refused)
		}
		// The presentation was recorded before the target refused it: the grant is spent.
		if again := Verify(request, options, &Target{Version: &decided}); again.ReasonCode != GrantReplayed {
			t.Errorf("%s: presented again, %+v", name, again)
		}
	}
}

func TestStepNineIgnoresTheTargetWhenTheAttestationNamesNoVersion(t *testing.T) {
	v := readVector(t, filepath.Join(vectorsDirectory(t), "dispatch-attested-accepts.json"))
	other := `"18"`
	for name, target := range map[string]*Target{"another version": {Version: &other}, "a target that no longer exists": {}} {
		verdict := Verify(v.Requests[0].received(), optionsFor(t, v), target)
		if !verdict.Accepted || verdict.Attestation == nil || stateVersion(verdict) != nil {
			t.Errorf("%s: %+v", name, verdict)
		}
	}
}

func TestCanonicalDigestRefusesWhatOtherParsersReadDifferently(t *testing.T) {
	for _, body := range []string{
		`{"a":1,"a":2}`,
		`{"x":{"a":1,"b":2,"a":3}}`,
		`{"x":[1,{"a":1,"a":2}]}`,
		`{"a":1,"a":2}`,
		`{"a":"\udc00"}`,
		`{"a":"\ud83d"}`,
		`{"a":"\ud83d\ud83d"}`,
		`{"a":"\udc00\ud83d"}`,
		`{"a":"\ud83dx"}`,
		`{"a":1} {"b":2}`,
		`not json`,
		"\xff",
		``,
		`5`,
		`"a"`,
		`[1]`,
		` [{"a":1}]`,
	} {
		if _, err := CanonicalDigest([]byte(body)); err == nil {
			t.Errorf("%q: expected a refusal", body)
		}
	}
	for _, body := range []string{
		`{"a":1,"b":{"a":2},"c":[{"a":3},{"a":4}],"d":[],"e":{}}`,
		`{"a":"🚀","b":"\\ud83d","c":"\\\\uDC00"}`,
		`{"a":"\"","a2":"\\"}`,
		` {"a":1}`,
	} {
		if _, err := CanonicalDigest([]byte(body)); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}

func TestCanonicalDigestIsOverTheCanonicalForm(t *testing.T) {
	spaced, err := CanonicalDigest([]byte("{\n  \"b\": 1,\n  \"a\": [1.50, 1e21, -0]\n}"))
	if err != nil {
		t.Fatal(err)
	}
	compact, err := CanonicalDigest([]byte(`{"a":[1.5,1e+21,0],"b":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if spaced != compact {
		t.Fatalf("%s != %s", spaced, compact)
	}
}

func TestMemoryReplayStore(t *testing.T) {
	now := time.Unix(1_789_819_200, 0)
	store := NewMemoryReplayStore(func() time.Time { return now })
	if !store.Record("g", now.Add(time.Second)) {
		t.Fatal("first presentation")
	}
	if store.Record("g", now.Add(time.Second)) {
		t.Fatal("second presentation")
	}
	now = now.Add(999 * time.Millisecond)
	if store.Record("g", now.Add(5*time.Second)) {
		t.Fatal("still inside the lease")
	}
	now = now.Add(time.Millisecond)
	if !store.Record("g", now.Add(5*time.Second)) {
		t.Fatal("lease ended")
	}
}

func TestStepSevenAHandsTheDelegationBackOnAcceptance(t *testing.T) {
	v := readVector(t, filepath.Join(vectorsDirectory(t), "delegation-sub-delegated-accepts.json"))
	request := v.Requests[0]
	verdict := Verify(request.received(), optionsFor(t, v), request.target(t))
	want := &Delegation{
		Action:       "payments.wire.send",
		DelegationID: "44444444-4444-4444-8444-000000000002",
		Agent:        "agent:subcontractor-agent",
		AgentOrgID:   "00000000-0000-4000-8000-000000000010",
		Chain:        []string{"44444444-4444-4444-8444-000000000002", "44444444-4444-4444-8444-000000000001"},
	}
	if !verdict.Accepted || verdict.Attestation == nil || !reflect.DeepEqual(verdict.Attestation.Delegation, want) {
		t.Fatalf("%+v", verdict)
	}
	own := readVector(t, filepath.Join(vectorsDirectory(t), "dispatch-attested-accepts.json"))
	if verdict := Verify(own.Requests[0].received(), optionsFor(t, own), nil); !verdict.Accepted || verdict.Attestation.Delegation != nil {
		t.Fatalf("the customer's own agent: %+v", verdict)
	}
}

func TestStepSevenALeavesStepNineToTheWriteWhenTheTargetOnlyNamesTheResource(t *testing.T) {
	v := readVector(t, filepath.Join(vectorsDirectory(t), "state-version-unchanged-accepts.json"))
	verdict := Verify(v.Requests[0].received(), optionsFor(t, v), &Target{Resource: "wires/anything", VersionUnread: true})
	if !verdict.Accepted || stateVersion(verdict) == nil {
		t.Fatalf("%+v", verdict)
	}
}

// A chain the authority issues, as a payload decodes, for the cases the
// vectors do not carry.
const delegatedPayload = `{
	"action": "payments.wire.send",
	"act": {"sub": "agent:sub", "org_id": "org-b", "delegation_id": "d2",
		"act": {"sub": "agent:vendor", "org_id": "org-a", "delegation_id": "d1"}},
	"authorization_details": [
		{"type": "https://decionis.com/authorization/execution-delegation", "identifier": "d2",
			"actions": ["payments.wire.*"], "locations": ["wires/v-1"], "environments": ["production"], "parent": "d1"},
		{"type": "https://decionis.com/authorization/execution-delegation", "identifier": "d1",
			"actions": ["payments.*"]}
	]
}`

func delegatedClaims(t *testing.T, change func(payload map[string]any)) map[string]any {
	var payload map[string]any
	if err := json.Unmarshal([]byte(delegatedPayload), &payload); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(payload)
	}
	return payload
}

func TestStepSevenAFormRefusesWhatTheAuthorityDoesNotIssue(t *testing.T) {
	link := func(payload map[string]any, index int) map[string]any {
		return payload["authorization_details"].([]any)[index].(map[string]any)
	}
	actor := func(payload map[string]any) map[string]any { return payload["act"].(map[string]any) }
	if delegation, code := delegated(delegatedClaims(t, nil), Options{}, nil); code != "" || delegation == nil {
		t.Fatalf("the chain itself: %s", code)
	}
	for name, change := range map[string]func(map[string]any){
		"no links":                                  func(p map[string]any) { p["authorization_details"] = []any{} },
		"a link that is not an object":              func(p map[string]any) { p["authorization_details"].([]any)[1] = "d1" },
		"links not a list":                          func(p map[string]any) { p["authorization_details"] = map[string]any{} },
		"an empty action":                           func(p map[string]any) { p["action"] = "" },
		"an action that is not a string":            func(p map[string]any) { p["action"] = 5.0 },
		"a null act after the last link":            func(p map[string]any) { actor(actor(p))["act"] = nil },
		"a null act":                                func(p map[string]any) { p["act"] = nil },
		"a null parent on the last link":            func(p map[string]any) { link(p, 1)["parent"] = nil },
		"a parent naming another link":              func(p map[string]any) { link(p, 0)["parent"] = "d3" },
		"an empty location":                         func(p map[string]any) { link(p, 0)["locations"] = []any{""} },
		"locations not a list":                      func(p map[string]any) { link(p, 0)["locations"] = "wires/v-1" },
		"null environments":                         func(p map[string]any) { link(p, 1)["environments"] = nil },
		"an action that is not a string in actions": func(p map[string]any) { link(p, 1)["actions"] = []any{1.0} },
		"an empty identifier": func(p map[string]any) {
			link(p, 1)["identifier"] = ""
			link(p, 0)["parent"] = ""
			actor(actor(p))["delegation_id"] = ""
		},
		"a delegation id that is not a string": func(p map[string]any) { actor(p)["delegation_id"] = 2.0 },
		"an actor without an organisation":     func(p map[string]any) { delete(actor(p), "org_id") },
		"an actor with an empty sub":           func(p map[string]any) { actor(p)["sub"] = "" },
		"five links": func(p map[string]any) {
			p["authorization_details"] = append(p["authorization_details"].([]any), map[string]any{}, map[string]any{}, map[string]any{})
		},
	} {
		if _, code := delegated(delegatedClaims(t, change), Options{}, nil); code != DelegationInvalid {
			t.Errorf("%s: %q", name, code)
		}
	}
}

func TestStepSevenAAppliesToAnyOfTheThreeClaimsAndRefusesBeforeTheForm(t *testing.T) {
	for _, name := range []string{"act", "authorization_details", "action"} {
		payload := map[string]any{name: nil}
		if _, code := delegated(payload, Options{}, nil); code != DelegationInvalid {
			t.Errorf("%s alone: %q", name, code)
		}
		if _, code := delegated(payload, Options{RefuseDelegations: true}, nil); code != DelegationNotAccepted {
			t.Errorf("%s alone, at a refusing provider: %q", name, code)
		}
	}
	if delegation, code := delegated(map[string]any{"sub": "g"}, Options{RefuseDelegations: true}, nil); delegation != nil || code != "" {
		t.Errorf("no delegation: %v %q", delegation, code)
	}
}

func TestStepSevenAScopeHoldsAtEveryLink(t *testing.T) {
	for name, c := range map[string]struct {
		options Options
		target  *Target
		code    string
	}{
		"inside every link":                     {Options{Environment: "PRODUCTION"}, &Target{Resource: "wires/v-1"}, ""},
		"no resource, no environment":           {Options{}, nil, ""},
		"a resource outside the narrowest link": {Options{}, &Target{Resource: "wires/v-2"}, DelegationOutOfScope},
		"a resource in another case":            {Options{}, &Target{Resource: "Wires/v-1"}, DelegationOutOfScope},
		"an environment the narrowest lacks":    {Options{Environment: "staging"}, nil, DelegationOutOfScope},
	} {
		if _, code := delegated(delegatedClaims(t, nil), c.options, c.target); code != c.code {
			t.Errorf("%s: %q", name, code)
		}
	}
	if _, code := delegated(delegatedClaims(t, func(p map[string]any) { p["action"] = "payments.refund" }), Options{}, nil); code != DelegationOutOfScope {
		t.Errorf("an action only the root allows: %q", code)
	}
}

func TestStepSevenAMatchers(t *testing.T) {
	for _, c := range []struct {
		actions []string
		action  string
		within  bool
	}{
		{[]string{"payments.wire.send"}, "payments.wire.send", true},
		{[]string{"Payments.Wire.Send"}, "payments.wire.SEND", true},
		{[]string{"payments.*"}, "payments.wire.send", true},
		{[]string{"PAYMENTS.*"}, "payments.wire", true},
		{[]string{"payments.*"}, "payments", false},
		{[]string{"payments.*"}, "paymentsx.send", false},
		{[]string{"payments*"}, "payments.send", false},
		{[]string{"payments.wire"}, "payments.wire.send", false},
	} {
		if actionWithin(c.actions, c.action) != c.within {
			t.Errorf("action %q in %v: want %t", c.action, c.actions, c.within)
		}
	}
	for _, c := range []struct {
		locations []string
		resource  string
		within    bool
	}{
		{[]string{}, "anything", true},
		{[]string{"wires/v-1"}, "wires/v-1", true},
		{[]string{"wires/v-*"}, "wires/v-9", true},
		{[]string{"*"}, "anything", true},
		{[]string{"wires/v-1"}, "wires/V-1", false},
		{[]string{"wires/v-*"}, "wires/V-9", false},
		{[]string{"wires/v-1"}, "wires/v-10", false},
	} {
		if resourceWithin(c.locations, c.resource) != c.within {
			t.Errorf("resource %q in %v: want %t", c.resource, c.locations, c.within)
		}
	}
	for _, c := range []struct {
		environments []string
		environment  string
		within       bool
	}{
		{[]string{}, "staging", true},
		{[]string{"production"}, "Production", true},
		{[]string{"production"}, "staging", false},
		{[]string{"prod*"}, "production", false},
	} {
		if environmentWithin(c.environments, c.environment) != c.within {
			t.Errorf("environment %q in %v: want %t", c.environment, c.environments, c.within)
		}
	}
}
