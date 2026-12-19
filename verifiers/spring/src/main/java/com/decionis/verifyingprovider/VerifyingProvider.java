package com.decionis.verifyingprovider;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * An independent implementation of the Verifying Provider Profile
 * (docs/authority/verifying-provider.md in the agent-safe-pipeline repository),
 * VP-1 and VP-2 with step 7a, the delegation, written against the profile's
 * text and held to its vectors.
 * It shares no code with the executor; that is the point of a second
 * implementation.
 */
public final class VerifyingProvider {
  public static final String ATTESTATION_TYPE = "decionis-claim-attestation+jwt";
  public static final String JCS_PROFILE = "RFC8785/JCS";
  /** The RFC 9396 {@code authorization_details} type of one link of a delegation chain. */
  public static final String DELEGATION_DETAILS_TYPE =
      "https://decionis.com/authorization/execution-delegation";
  /** The most links a chain has: the delegation the customer granted and three below it. */
  public static final int DELEGATION_MAX_LINKS = 4;
  private static final String LABEL = "agentsafe";

  static final List<String> BASE_COMPONENTS =
      List.of("@method", "@path", "content-digest", "idempotency-key", "x-agent-safe-intent-hash");
  static final List<String> GRANT_COMPONENTS =
      List.of("x-agent-safe-grant-id", "x-agent-safe-decision-id", "x-agent-safe-claim-attestation");
  static final List<String> KNOWN_COMPONENTS;

  static {
    List<String> known = new ArrayList<>(BASE_COMPONENTS);
    known.addAll(GRANT_COMPONENTS);
    KNOWN_COMPONENTS = List.copyOf(known);
  }

  private static final Pattern CREATED = Pattern.compile(";created=(\\d{1,12})(?:;|$)");
  private static final Pattern KEY_ID = Pattern.compile(";keyid=\"([^\"]*)\"(?:;|$)");
  private static final Pattern ALG = Pattern.compile(";alg=\"([a-z0-9-]+)\"(?:;|$)");
  private static final Pattern SIGNATURE = Pattern.compile("^agentsafe=:(.*):$");
  private static final ObjectMapper JSON = new ObjectMapper();

  private final ProviderOptions options;

  public VerifyingProvider(ProviderOptions options) {
    this.options = options;
  }

  /** The RFC 9530 value the executor sends for a body, the empty body included. */
  public static String contentDigest(byte[] body) {
    try {
      byte[] sum = MessageDigest.getInstance("SHA-256").digest(body == null ? new byte[0] : body);
      return "sha-256=:" + Base64.getEncoder().encodeToString(sum) + ":";
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * The whole procedure for one received request, by a provider that reads no target before
   * effecting: step 9 is then the provider's, at its write, with the accepted claims'
   * {@code expectedStateVersion}.
   */
  public Verdict verify(ProviderRequest request) {
    return verified(request, null);
  }

  /**
   * The whole procedure for one received request, with the provider's own read of what the
   * request would change: the resource it names, for step 7a, and its version, for step 9.
   */
  public Verdict verify(ProviderRequest request, ProviderTarget target) {
    return verified(request, Objects.requireNonNull(target, "target"));
  }

  private Verdict verified(ProviderRequest request, ProviderTarget target) {
    long nowSeconds = options.clock().instant().getEpochSecond();
    if (!signatureHolds(request, nowSeconds)) {
      return Verdict.refuse(Verdict.SIGNATURE_INVALID_OR_INCOMPLETE);
    }
    if (!options.effects()) {
      return new Verdict(true, null, null);
    }
    JsonNode claims;
    ClaimAttestation attestation;
    try {
      claims = claimsOf(request.headers().get("x-agent-safe-claim-attestation"));
      attestation = attestationOf(claims);
    } catch (Exception e) {
      return Verdict.refuse(Verdict.ATTESTATION_INVALID);
    }
    try {
      described(attestation, request, nowSeconds);
    } catch (Exception e) {
      return Verdict.refuse(Verdict.ATTESTATION_DOES_NOT_DESCRIBE_THIS_REQUEST);
    }
    // Step 7a, before the presentation is recorded: a delegation this provider will not effect
    // leaves the grant unspent here.
    if (claims.has("act") || claims.has("authorization_details") || claims.has("action")
        || claims.has("dlg_id")) {
      if (options.delegation() == ProviderOptions.Delegation.REFUSE) {
        return Verdict.refuse(Verdict.DELEGATION_NOT_ACCEPTED);
      }
      Chain chain = chainOf(claims);
      if (chain == null) {
        return Verdict.refuse(Verdict.DELEGATION_INVALID);
      }
      Optional<String> resource = target == null ? Optional.empty() : target.resource();
      if (!chain.within(resource, options.environment())) {
        return Verdict.refuse(Verdict.DELEGATION_OUT_OF_SCOPE);
      }
      attestation = attestation.withDelegation(chain.delegation());
    }
    // The record is kept to the end of the second `exp` falls in, never shorter than `exp`.
    Instant expiresAt = Instant.ofEpochSecond((long) Math.ceil(attestation.exp()));
    if (!options.replay().record(attestation.sub(), expiresAt)) {
      return Verdict.refuse(Verdict.GRANT_REPLAYED);
    }
    // Step 9, after the presentation is recorded: the attestation is genuine and now spent, and
    // what refuses is the provider's own state, compared byte for byte as a strong If-Match
    // compares. A target that no longer exists is at no version.
    if (attestation.expectedStateVersion().isPresent()
        && target != null
        && target.read()
        && !target.version().equals(attestation.expectedStateVersion())) {
      return new Verdict(false, Verdict.TARGET_STATE_CHANGED, attestation);
    }
    return new Verdict(true, null, attestation);
  }

  // Steps 0 to 5.
  private boolean signatureHolds(ProviderRequest request, long nowSeconds) {
    Map<String, String> headers = request.headers();
    String input = headers.get("signature-input");
    if (input == null || !input.startsWith(LABEL + "=")) {
      return false;
    }
    String parameters = input.substring(LABEL.length() + 1);
    Matcher encoded = SIGNATURE.matcher(headers.getOrDefault("signature", ""));
    if (!encoded.matches()) {
      return false;
    }
    if (!contentDigest(request.body()).equals(headers.get("content-digest"))) {
      return false;
    }
    List<String> covered = coveredComponents(parameters);
    if (covered == null) {
      return false;
    }
    for (String component : options.effects() ? KNOWN_COMPONENTS : BASE_COMPONENTS) {
      if (!covered.contains(component)) {
        return false;
      }
    }
    String createdText = group(CREATED, parameters);
    if (createdText == null) {
      return false;
    }
    long created = Long.parseLong(createdText);
    long window = options.clockWindow().getSeconds();
    if (created < nowSeconds - window || created > nowSeconds + window) {
      return false;
    }
    String keyId = group(KEY_ID, parameters);
    String algorithm = group(ALG, parameters);
    Optional<ExecutorKey> key = options.executorKeys().stream()
        .filter(candidate -> candidate.keyId().equals(keyId) && candidate.algorithm().equals(algorithm))
        .findFirst();
    if (key.isEmpty()) {
      return false;
    }
    byte[] base = signatureBase(request, covered, parameters);
    if (base == null) {
      return false;
    }
    byte[] signature;
    try {
      signature = Base64.getDecoder().decode(encoded.group(1));
    } catch (IllegalArgumentException e) {
      return false;
    }
    try {
      switch (key.get().algorithm()) {
        case "ed25519" -> {
          Signature verifier = Signature.getInstance("Ed25519");
          verifier.initVerify(key.get().publicKey());
          verifier.update(base);
          return verifier.verify(signature);
        }
        case "hmac-sha256" -> {
          Mac mac = Mac.getInstance("HmacSHA256");
          mac.init(new SecretKeySpec(key.get().secret(), "HmacSHA256"));
          return MessageDigest.isEqual(mac.doFinal(base), signature);
        }
        default -> {
          return false;
        }
      }
    } catch (Exception e) {
      return false;
    }
  }

  /** The covered components a signature-input names, or null when the list is not one, names an unknown one, or one twice. */
  static List<String> coveredComponents(String parameters) {
    if (!parameters.startsWith("(")) {
      return null;
    }
    int end = parameters.indexOf(')');
    if (end < 0) {
      return null;
    }
    String inner = parameters.substring(1, end);
    if (inner.isEmpty()) {
      return List.of();
    }
    List<String> names = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    for (String quoted : inner.split(" ", -1)) {
      if (quoted.length() < 3 || quoted.charAt(0) != '"' || quoted.charAt(quoted.length() - 1) != '"') {
        return null;
      }
      String name = quoted.substring(1, quoted.length() - 1);
      if (!KNOWN_COMPONENTS.contains(name) || !seen.add(name)) {
        return null;
      }
      names.add(name);
    }
    return names;
  }

  /** The base, exactly as both sides build it. */
  static byte[] signatureBase(ProviderRequest request, List<String> covered, String parameters) {
    List<String> lines = new ArrayList<>();
    for (String component : covered) {
      String value;
      switch (component) {
        case "@method" -> value = request.method().toUpperCase(java.util.Locale.ROOT);
        case "@path" -> value = request.path();
        case "content-digest" -> value = contentDigest(request.body());
        default -> {
          value = request.headers().get(component);
          if (value == null) {
            return null;
          }
        }
      }
      lines.add("\"" + component + "\": " + value);
    }
    lines.add("\"@signature-params\": " + parameters);
    return String.join("\n", lines).getBytes(StandardCharsets.UTF_8);
  }

  // Step 6: the attestation by form, key and signature; its claims when it is the authority's.
  private JsonNode claimsOf(String compact) throws Exception {
    String[] parts = compact == null ? new String[0] : compact.split("\\.", -1);
    if (parts.length != 3) {
      throw new IllegalArgumentException("form");
    }
    Base64.Decoder base64url = Base64.getUrlDecoder();
    JsonNode header = JSON.readTree(base64url.decode(parts[0]));
    if (!"EdDSA".equals(header.path("alg").asText(null))
        || !ATTESTATION_TYPE.equals(header.path("typ").asText(null))) {
      throw new IllegalArgumentException("header");
    }
    PublicKey key = options.authorityJwks().find(header.path("kid").asText(""))
        .orElseThrow(() -> new IllegalArgumentException("kid"));
    Signature verifier = Signature.getInstance("Ed25519");
    verifier.initVerify(key);
    verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
    if (!verifier.verify(base64url.decode(parts[2]))) {
      throw new IllegalArgumentException("signature");
    }
    JsonNode claims = JSON.readTree(base64url.decode(parts[1]));
    if (claims == null || !claims.isObject()) {
      throw new IllegalArgumentException("claims");
    }
    return claims;
  }

  // Step 6, continued: the issuer and the shape of the claims.
  private ClaimAttestation attestationOf(JsonNode claims) {
    // The claims a provider compares, and the ones a receipt is built from, must be there in the
    // right type: an attestation without them is not one.
    JsonNode binding = claims.path("binding");
    JsonNode exp = claims.path("exp");
    if (!exp.isNumber()) {
      throw new IllegalArgumentException("exp");
    }
    ClaimAttestation attestation = new ClaimAttestation(
        text(claims, "iss"),
        text(claims, "sub"),
        text(claims, "decision_id"),
        text(claims, "dossier_id"),
        text(binding, "intent_hash"),
        text(binding, "execution_payload_digest"),
        text(binding, "execution_payload_canonicalization_profile"),
        text(claims, "claim_token_digest"),
        text(claims, "jti"),
        exp.asDouble(),
        binding.has("expected_state_version")
            ? Optional.of(text(binding, "expected_state_version"))
            : Optional.empty());
    if (!options.authorityIssuer().equals(attestation.iss())) {
      throw new IllegalArgumentException("issuer");
    }
    return attestation;
  }

  // Step 7: whether the attestation describes this request.
  private static void described(ClaimAttestation attestation, ProviderRequest request, long nowSeconds)
      throws Exception {
    if (request.body() == null) {
      throw new IllegalArgumentException("no body");
    }
    String digest = CanonicalDigest.of(request.body());
    Map<String, String> headers = request.headers();
    if (!attestation.sub().equals(headers.get("x-agent-safe-grant-id"))
        || !attestation.decisionId().equals(headers.get("x-agent-safe-decision-id"))
        || !attestation.intentHash().equals(headers.get("x-agent-safe-intent-hash"))
        || !JCS_PROFILE.equals(attestation.executionPayloadCanonicalizationProfile())
        || !attestation.executionPayloadDigest().equals(digest)
        || !(attestation.exp() > nowSeconds)) {
      throw new IllegalArgumentException("describes another request");
    }
  }

  /** One link of a delegation chain, as step 7a reads it. */
  private record Link(String id, List<String> actions, List<String> locations, List<String> environments) {}

  /** A chain the authority issues: the delegation it summarises and its links, narrowest first. */
  private record Chain(AttestedDelegation delegation, List<Link> links) {

    // Step 7a's scope: the action, the resource the provider names and the environment it states,
    // inside every link.
    boolean within(Optional<String> resource, Optional<String> environment) {
      for (Link link : links) {
        if (!actionWithin(link.actions(), delegation.action())
            || (resource.isPresent() && !resourceWithin(link.locations(), resource.get()))
            || (environment.isPresent() && !environmentWithin(link.environments(), environment.get()))) {
          return false;
        }
      }
      return true;
    }
  }

  /**
   * Step 7a's form: the chain the attestation carries, read back into its links and the agent
   * that acted, or null when it is not one the authority issues. {@code act} nests one level per
   * link, the agent acting under the narrowest first; {@code authorization_details} lists the same
   * links in the same order, each naming the one above it as its {@code parent}, the last naming
   * none. {@code dlg_id}, when present, is the identifier of the first link.
   */
  private static Chain chainOf(JsonNode claims) {
    JsonNode action = claims.get("action");
    JsonNode details = claims.get("authorization_details");
    if (!isText(action) || details == null || !details.isArray()
        || details.size() > DELEGATION_MAX_LINKS) {
      return null;
    }
    for (JsonNode entry : details) {
      if (!entry.isObject()) {
        return null;
      }
    }
    List<Link> links = new ArrayList<>();
    JsonNode actor = claims.get("act");
    String agent = null;
    String agentOrgId = null;
    for (int index = 0; index < details.size(); index++) {
      if (actor == null || !actor.isObject()) {
        return null;
      }
      JsonNode sub = actor.get("sub");
      JsonNode orgId = actor.get("org_id");
      if (!isText(sub) || !sub.textValue().startsWith("agent:") || !isText(orgId)) {
        return null;
      }
      JsonNode entry = details.get(index);
      JsonNode identifier = entry.get("identifier");
      JsonNode type = entry.get("type");
      JsonNode delegationId = actor.get("delegation_id");
      List<String> actions = textsOf(entry.get("actions"), true);
      List<String> locations = textsOf(entry.get("locations"), false);
      List<String> environments = textsOf(entry.get("environments"), false);
      JsonNode parent = entry.get("parent");
      boolean last = index + 1 == details.size();
      // The next link's identifier, or none after the last.
      JsonNode above = last ? null : details.get(index + 1).get("identifier");
      if (type == null || !DELEGATION_DETAILS_TYPE.equals(type.textValue())
          || !isText(identifier)
          || delegationId == null || !identifier.textValue().equals(delegationId.textValue())
          || actions == null
          || locations == null
          || environments == null
          || (last
              ? parent != null
              : !isText(parent) || !isText(above) || !parent.textValue().equals(above.textValue()))) {
        return null;
      }
      if (agent == null) {
        agent = sub.textValue();
        agentOrgId = orgId.textValue();
      }
      links.add(new Link(identifier.textValue(), actions, locations, environments));
      actor = actor.get("act");
    }
    // One actor for each link, and no more; and at least one link.
    if (actor != null || links.isEmpty()) {
      return null;
    }
    // dlg_id, when present, names the link acted under: the first.
    JsonNode dlgId = claims.get("dlg_id");
    if (dlgId != null && (!dlgId.isTextual() || !links.get(0).id().equals(dlgId.textValue()))) {
      return null;
    }
    return new Chain(
        new AttestedDelegation(action.textValue(), links.get(0).id(), agent, agentOrgId,
            links.stream().map(Link::id).toList()),
        List.copyOf(links));
  }

  /** Exact, or under a {@code prefix.*}; case-insensitive, as the authority matches a decision type. */
  static boolean actionWithin(List<String> actions, String action) {
    String wanted = action.toLowerCase(Locale.ROOT);
    for (String entry : actions) {
      String pattern = entry.toLowerCase(Locale.ROOT);
      if (pattern.endsWith(".*")
          ? wanted.startsWith(pattern.substring(0, pattern.length() - 1))
          : wanted.equals(pattern)) {
        return true;
      }
    }
    return false;
  }

  /** Exact, or under one ending in {@code *}; case-sensitive; a link that names none allows any. */
  static boolean resourceWithin(List<String> locations, String resource) {
    if (locations.isEmpty()) {
      return true;
    }
    for (String entry : locations) {
      if (entry.endsWith("*")
          ? resource.startsWith(entry.substring(0, entry.length() - 1))
          : resource.equals(entry)) {
        return true;
      }
    }
    return false;
  }

  /** A link that names no environment allows any; case-insensitive. */
  static boolean environmentWithin(List<String> environments, String environment) {
    String wanted = environment.toLowerCase(Locale.ROOT);
    return environments.isEmpty()
        || environments.stream().anyMatch(entry -> entry.toLowerCase(Locale.ROOT).equals(wanted));
  }

  private static boolean isText(JsonNode node) {
    return node != null && node.isTextual() && !node.textValue().isEmpty();
  }

  /** A list of non-empty strings, or an absent one as none; null for anything else. */
  private static List<String> textsOf(JsonNode node, boolean required) {
    if (node == null) {
      return required ? null : List.of();
    }
    if (!node.isArray() || (required && node.isEmpty())) {
      return null;
    }
    List<String> texts = new ArrayList<>();
    for (JsonNode element : node) {
      if (!isText(element)) {
        return null;
      }
      texts.add(element.textValue());
    }
    return List.copyOf(texts);
  }

  private static String text(JsonNode node, String field) {
    JsonNode value = node.path(field);
    if (!value.isTextual()) {
      throw new IllegalArgumentException(field);
    }
    return value.textValue();
  }

  private static String group(Pattern pattern, String text) {
    Matcher matcher = pattern.matcher(text);
    return matcher.find() ? matcher.group(1) : null;
  }
}
