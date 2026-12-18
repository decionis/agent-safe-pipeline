package com.decionis.verifyingprovider;

import java.util.Optional;

/**
 * The target a request would change, as the provider reads it under the lock its effect takes:
 * its version now, or none when it no longer exists, and the resource it is, as the provider names
 * it. A provider that cannot read it before effecting passes none to
 * {@link VerifyingProvider#verify(ProviderRequest)}, and applies the attestation's
 * {@code expectedStateVersion} as its write's own precondition.
 *
 * @param read whether the provider read the target's version; unread, step 9 is the provider's own,
 *     at its write
 * @param version the version read, or none when the target no longer exists; empty when unread
 * @param resource the resource the request would change, for step 7a: checked against every
 *     link's {@code locations}; none leaves the resource to the authority, which checked it when
 *     the grant was decided
 */
public record ProviderTarget(boolean read, Optional<String> version, Optional<String> resource) {

  /** A null version or resource is none. */
  public ProviderTarget {
    version = version == null ? Optional.empty() : version;
    resource = resource == null ? Optional.empty() : resource;
  }

  /** The target as read, at a version or gone, naming no resource. */
  public ProviderTarget(Optional<String> version) {
    this(true, version, Optional.empty());
  }

  /** The target at this version: an ETag with its quotes, a resource version. */
  public static ProviderTarget at(String version) {
    return new ProviderTarget(Optional.of(version));
  }

  /** The target no longer exists, so it is at no version. */
  public static ProviderTarget gone() {
    return new ProviderTarget(Optional.empty());
  }

  /** The resource this request would change, its version unread: step 7a alone. */
  public static ProviderTarget naming(String resource) {
    return new ProviderTarget(false, Optional.empty(), Optional.of(resource));
  }

  /** This target, naming the resource it is, for step 7a. */
  public ProviderTarget named(String resource) {
    return new ProviderTarget(read, version, Optional.of(resource));
  }
}
