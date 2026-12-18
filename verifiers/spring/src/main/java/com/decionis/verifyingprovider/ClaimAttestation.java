package com.decionis.verifyingprovider;

import java.util.Optional;

/**
 * The part of the attestation the provider reads; the authority's schema has more. The dossier,
 * the claim-token digest and the attestation's own id are what a receipt ({@link EffectReceipt},
 * VP-3) is built from. {@code expectedStateVersion} is the target's version the grant was decided
 * against, when the attestation names one: the precondition of the write, compared as a strong
 * {@code If-Match} is. {@code delegation} is present only when the grant was claimed under a
 * delegation, and step 7a held it.
 */
public record ClaimAttestation(
    String iss,
    String sub,
    String decisionId,
    String dossierId,
    String intentHash,
    String executionPayloadDigest,
    String executionPayloadCanonicalizationProfile,
    String claimTokenDigest,
    String jti,
    double exp,
    Optional<String> expectedStateVersion,
    Optional<AttestedDelegation> delegation) {

  /** An attestation of a grant claimed under no delegation. */
  public ClaimAttestation(
      String iss,
      String sub,
      String decisionId,
      String dossierId,
      String intentHash,
      String executionPayloadDigest,
      String executionPayloadCanonicalizationProfile,
      String claimTokenDigest,
      String jti,
      double exp,
      Optional<String> expectedStateVersion) {
    this(iss, sub, decisionId, dossierId, intentHash, executionPayloadDigest,
        executionPayloadCanonicalizationProfile, claimTokenDigest, jti, exp, expectedStateVersion,
        Optional.empty());
  }

  /** An attestation that names no version of the target, of a grant claimed under no delegation. */
  public ClaimAttestation(
      String iss,
      String sub,
      String decisionId,
      String dossierId,
      String intentHash,
      String executionPayloadDigest,
      String executionPayloadCanonicalizationProfile,
      String claimTokenDigest,
      String jti,
      double exp) {
    this(iss, sub, decisionId, dossierId, intentHash, executionPayloadDigest,
        executionPayloadCanonicalizationProfile, claimTokenDigest, jti, exp, Optional.empty());
  }

  /** The same attestation, with the delegation step 7a held. */
  ClaimAttestation withDelegation(AttestedDelegation held) {
    return new ClaimAttestation(iss, sub, decisionId, dossierId, intentHash, executionPayloadDigest,
        executionPayloadCanonicalizationProfile, claimTokenDigest, jti, exp, expectedStateVersion,
        Optional.of(held));
  }
}
