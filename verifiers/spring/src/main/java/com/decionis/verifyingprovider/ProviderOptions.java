package com.decionis.verifyingprovider;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

/**
 * How this provider is configured.
 *
 * @param effects whether this endpoint effects anything; an effecting provider requires all eight components covered
 * @param executorKeys the keys the provider issued to the executor, unique by keyid
 * @param authorityJwks the authority's execution-grant JWKS, as its well-known path serves it
 * @param authorityIssuer the iss the provider trusts: https://decionis.com for Decionis
 * @param clockWindow how far created may lie from now, each way
 * @param replay the replay store
 * @param clock the provider's clock
 * @param delegation whether this provider effects what a vendor's agent was delegated to do for
 *     the customer ({@link Delegation#ACCEPT}, the default) or only what the customer's own agents
 *     do ({@link Delegation#REFUSE}); step 7a
 * @param environment the environment this provider runs in, as delegations name one
 *     ({@code production}, {@code staging}), when it states one: a link that lists environments
 *     must list it; step 7a
 */
public record ProviderOptions(
    boolean effects,
    List<ExecutorKey> executorKeys,
    Jwks authorityJwks,
    String authorityIssuer,
    Duration clockWindow,
    ReplayStore replay,
    Clock clock,
    Delegation delegation,
    Optional<String> environment) {

  /** Whether a provider effects grants a vendor's agent claimed under a delegation. */
  public enum Delegation {
    /** Effect them, inside every link of the chain; the default. */
    ACCEPT,
    /** Effect only what the customer's own agents do: {@code DELEGATION_NOT_ACCEPTED}. */
    REFUSE
  }

  /** A null delegation is the default, accepting; a null environment states none. */
  public ProviderOptions {
    delegation = delegation == null ? Delegation.ACCEPT : delegation;
    environment = environment == null ? Optional.empty() : environment;
  }

  /** A provider that accepts delegated grants and states no environment. */
  public ProviderOptions(
      boolean effects,
      List<ExecutorKey> executorKeys,
      Jwks authorityJwks,
      String authorityIssuer,
      Duration clockWindow,
      ReplayStore replay,
      Clock clock) {
    this(effects, executorKeys, authorityJwks, authorityIssuer, clockWindow, replay, clock,
        Delegation.ACCEPT, Optional.empty());
  }
}
