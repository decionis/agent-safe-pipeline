package change

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// runner is the synthetic GitHub Actions run of Decionis' shared fixture.
var runner = Facts{
	System:     "github_actions",
	Repository: "acme/infra",
	Actor:      "synth-actor",
	RunID:      "1000001",
	RunAttempt: "1",
	Workflow:   "deploy",
	Job:        "deploy",
	RunURL:     "https://github.com/acme/infra/actions/runs/1000001",
}

// testdata/subject-github_actions.json is a copy of Decionis'
// packages/shared/test/fixtures/changerecords/subject-github_actions.json:
// the subject the shared contract parses, byte for byte the Action Gate v1's.
func TestSubjectIsTheSharedGitHubActionsSubject(t *testing.T) {
	raw, err := os.ReadFile("testdata/subject-github_actions.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden map[string]any
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(Subject(runner, Stated{Environment: "staging"}))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, golden) {
		t.Fatalf("got %s", encoded)
	}
}

func TestOneChangePerJobAttempt(t *testing.T) {
	retry := runner
	retry.RunAttempt = "2"
	if key := Subject(retry, Stated{})["change_key"]; key != "github:acme/infra:1000001:2:deploy" {
		t.Fatalf("%v", key)
	}
	bare := runner
	bare.RunAttempt, bare.Job = "", ""
	if key := Subject(bare, Stated{})["change_key"]; key != "github:acme/infra:1000001:1:job" {
		t.Fatalf("%v", key)
	}
}

func TestStatedFactsAndWhatIsDropped(t *testing.T) {
	odd := runner
	odd.Workflow = " Deploy\u0007 prod "
	odd.RunURL = "http://ghe.internal/acme/infra/actions/runs/1000001"
	subject := Subject(odd, Stated{Environment: "  production ", Service: "payments", Risk: "HIGH"})
	target := subject["target"].(map[string]any)
	if target["environment"] != "production" || target["service"] != "payments" {
		t.Fatalf("%+v", target)
	}
	if subject["risk"] != "high" {
		t.Fatalf("%v", subject["risk"])
	}
	if name := subject["requester"].(map[string]any)["workflow"].(map[string]any)["name"]; name != "Deploy prod" {
		t.Fatalf("%q", name)
	}
	if _, linked := subject["links"]; linked {
		t.Fatal("only an https run link is signed")
	}
	if _, set := Subject(runner, Stated{Risk: "severe"})["risk"]; set {
		t.Fatal("an unknown risk is dropped")
	}
	anonymous := runner
	anonymous.Actor = ""
	if _, set := Subject(anonymous, Stated{})["requester"]; set {
		t.Fatal("no actor, no requester")
	}
}

func TestNoSubjectOffGitHubOrWithoutARun(t *testing.T) {
	gitlab := runner
	gitlab.System = "gitlab_ci"
	noRun := runner
	noRun.RunID = " "
	for _, facts := range []Facts{gitlab, noRun, {System: "github_actions", RunID: "1"}} {
		if Subject(facts, Stated{}) != nil {
			t.Fatalf("%+v", facts)
		}
	}
}
