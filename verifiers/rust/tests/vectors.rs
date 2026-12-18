mod common;

use common::{epoch_seconds, load, vectors_directory};
use decionis_verifying_provider::{
    verify, DelegatedGrants, Refusal, StateVersion, Target, Verdict,
};
use std::path::PathBuf;

#[test]
fn the_instant_reads_as_the_generator_wrote_it() {
    assert_eq!(epoch_seconds("2026-09-19T12:00:00.000Z"), 1_789_819_200);
    assert_eq!(epoch_seconds("1970-01-01T00:00:00Z"), 0);
}

#[test]
fn every_vector_reaches_the_outcomes_it_names() {
    let mut files: Vec<PathBuf> = std::fs::read_dir(vectors_directory())
        .expect("vectors")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    files.sort();
    assert!(files.len() >= 20, "found {} vectors", files.len());
    for file in files {
        let vector = load(&file);
        assert_eq!(vector.profile, "agent-safe.verifying-provider/1");
        assert_eq!(vector.version, "0.1");
        let options = vector.options();
        for (index, request) in vector.requests.iter().enumerate() {
            let verdict = verify(&request.received(), &options, request.target());
            let name = &vector.name;
            match request.outcome.as_str() {
                "ACCEPT" => match verdict {
                    Verdict::Accepted(attestation) => {
                        assert!(
                            attestation.is_some() || !vector.effects,
                            "{name} request {index}: an accepted dispatch carries its attestation"
                        );
                        assert_eq!(
                            attestation.and_then(|attestation| attestation.expected_state_version),
                            request.expected_state_version,
                            "{name} request {index}"
                        );
                    }
                    Verdict::Refused(refusal) => {
                        panic!(
                            "{name} request {index}: expected ACCEPT, got {}",
                            refusal.code()
                        )
                    }
                },
                "REFUSE" => match verdict {
                    Verdict::Refused(refusal) => {
                        assert_eq!(
                            refusal.code(),
                            request.reason_code.as_deref().unwrap(),
                            "{name} request {index}"
                        );
                        // Only the provider's own refusal at step 9 hands the claims back.
                        let handed_back = match refusal {
                            Refusal::TargetStateChanged(attestation) => {
                                attestation.expected_state_version
                            }
                            _ => None,
                        };
                        assert_eq!(
                            handed_back, request.expected_state_version,
                            "{name} request {index}"
                        );
                    }
                    Verdict::Accepted(_) => panic!("{name} request {index}: expected a refusal"),
                },
                other => panic!("{name} request {index}: unknown outcome {other}"),
            }
        }
    }
}

#[test]
fn step_nine_holds_the_effect_to_the_version_the_grant_was_decided_on() {
    let vector = load(&vectors_directory().join("state-version-unchanged-accepts.json"));
    let request = vector.requests[0].received();
    let accepted = verify(&request, &vector.options(), Target::default());
    let Verdict::Accepted(Some(attestation)) = &accepted else {
        panic!("no target: {accepted:?}");
    };
    assert_eq!(
        attestation.expected_state_version.as_deref(),
        Some("\"17\"")
    );
    assert_eq!(
        verify(&request, &vector.options(), at(StateVersion::At("\"17\""))),
        accepted
    );
    for target in [
        StateVersion::At("\"18\""),
        StateVersion::At("W/\"17\""),
        StateVersion::Gone,
    ] {
        let options = vector.options();
        assert_eq!(
            verify(&request, &options, at(target)),
            Verdict::Refused(Refusal::TargetStateChanged(attestation.clone())),
            "{target:?}"
        );
        // The presentation was recorded before the target refused it: the grant is spent.
        assert_eq!(
            verify(&request, &options, at(StateVersion::At("\"17\""))),
            Verdict::Refused(Refusal::GrantReplayed),
            "{target:?} presented again"
        );
    }
}

#[test]
fn step_nine_ignores_the_target_when_the_attestation_names_no_version() {
    let vector = load(&vectors_directory().join("dispatch-attested-accepts.json"));
    for target in [StateVersion::At("\"18\""), StateVersion::Gone] {
        match verify(
            &vector.requests[0].received(),
            &vector.options(),
            at(target),
        ) {
            Verdict::Accepted(Some(attestation)) => {
                assert_eq!(attestation.expected_state_version, None, "{target:?}")
            }
            other => panic!("{target:?}: {other:?}"),
        }
    }
}

/// A target the provider read the version of, naming no resource.
fn at(version: StateVersion<'_>) -> Target<'_> {
    Target {
        version: Some(version),
        ..Target::default()
    }
}

#[test]
fn step_seven_a_hands_the_chain_it_held_the_request_to_back() {
    let vector = load(&vectors_directory().join("delegation-sub-delegated-accepts.json"));
    let request = &vector.requests[0];
    let Verdict::Accepted(Some(attestation)) =
        verify(&request.received(), &vector.options(), request.target())
    else {
        panic!("the sub-delegated grant is inside both links");
    };
    let delegation = attestation.delegation.expect("the chain");
    assert_eq!(delegation.action, "payments.wire.send");
    assert_eq!(delegation.agent, "agent:subcontractor-agent");
    assert_eq!(
        delegation.agent_org_id,
        "00000000-0000-4000-8000-000000000010"
    );
    assert_eq!(
        delegation.delegation_id,
        "44444444-4444-4444-8444-000000000002"
    );
    assert_eq!(
        delegation.chain,
        [
            "44444444-4444-4444-8444-000000000002",
            "44444444-4444-4444-8444-000000000001"
        ]
    );
    // The customer's own agent's grant carries no chain.
    let own = load(&vectors_directory().join("dispatch-attested-accepts.json"));
    match verify(
        &own.requests[0].received(),
        &own.options(),
        Target::default(),
    ) {
        Verdict::Accepted(Some(attestation)) => assert_eq!(attestation.delegation, None),
        other => panic!("{other:?}"),
    }
}

#[test]
fn step_seven_a_refuses_delegated_work_before_it_reads_the_chain() {
    // A chain the authority never issues, at a provider that effects only
    // what the customer's own agents do: the setting answers first.
    let vector = load(&vectors_directory().join("delegation-actor-not-an-agent.json"));
    let request = &vector.requests[0];
    let mut options = vector.options();
    options.delegation = DelegatedGrants::Refuse;
    assert_eq!(
        verify(&request.received(), &options, request.target()),
        Verdict::Refused(Refusal::DelegationNotAccepted)
    );
}

#[test]
fn step_seven_a_leaves_what_the_provider_does_not_state_to_the_authority() {
    for name in [
        "delegation-resource-out-of-scope",
        "delegation-environment-out-of-scope",
    ] {
        let vector = load(&vectors_directory().join(format!("{name}.json")));
        let request = &vector.requests[0];
        assert_eq!(
            verify(&request.received(), &vector.options(), request.target()),
            Verdict::Refused(Refusal::DelegationOutOfScope),
            "{name}"
        );
        let mut options = vector.options();
        options.environment = None;
        assert!(
            matches!(
                verify(&request.received(), &options, Target::default()),
                Verdict::Accepted(Some(_))
            ),
            "{name}, stating neither"
        );
    }
}
