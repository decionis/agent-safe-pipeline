package com.decionis.verifyingprovider;

import java.util.List;

/**
 * The delegation a grant was claimed under, when a vendor's agent acted for the customer: the
 * action the grant names, the agent that acted, and every link from the delegation it acted under
 * up to the one the customer granted. Step 7a held it before the grant was recorded.
 *
 * @param action the action type the grant names
 * @param delegationId the delegation acted under, the first of {@code chain}
 * @param agent the agent that acted, {@code agent:{id}}
 * @param agentOrgId the organisation that agent belongs to
 * @param chain every delegation id, the one acted under first
 */
public record AttestedDelegation(
    String action, String delegationId, String agent, String agentOrgId, List<String> chain) {

  public AttestedDelegation {
    chain = List.copyOf(chain);
  }
}
