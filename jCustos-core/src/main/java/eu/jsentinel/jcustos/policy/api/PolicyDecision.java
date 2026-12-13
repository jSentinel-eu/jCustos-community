/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.policy.api;

import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Outcome of a {@code Policy} evaluation.
 * <p>
 * {@code PolicyDecision} is more expressive than
 * {@link eu.jsentinel.jcustos.authorization.api.AuthorizationDecision}:
 * it distinguishes a hard deny from a step-up challenge (e.g. MFA / re-auth).
 * Adapters bridge it down to {@code AuthorizationDecision} via
 * {@link PolicyDecisions#toAuthorizationDecision(PolicyDecision)}.
 *
 * <p>Until adapter-side step-up routing ships, {@link StepUpRequired} is
 * mapped to {@code Forbidden} by the bridge. The variant is part of the
 * sealed hierarchy from day one so later step-up support is additive,
 * not a breaking change.
 */
@ExperimentalJCustosApi
public sealed interface PolicyDecision
    permits PolicyDecision.Allowed,
            PolicyDecision.Denied,
            PolicyDecision.StepUpRequired {

  /**
   * Access is permitted.
   *
   * @param reason short, adapter-neutral diagnostic
   */
  record Allowed(String reason) implements PolicyDecision {
    public Allowed {
      reason = reason == null ? "" : reason;
    }
  }

  /**
   * Access is denied.
   *
   * @param reason short, adapter-neutral diagnostic
   */
  record Denied(String reason) implements PolicyDecision {
    public Denied {
      reason = reason == null ? "" : reason;
    }
  }

  /**
   * Subject is authenticated but a step-up challenge is required before
   * access can be granted.
   *
   * <p>Since 00.86.00 (S5a) the decision can carry the {@link StepUpRequirement} that a
   * fresh-proof policy ({@code JCustosPolicies.requireFreshProof}) asks for: maximum age,
   * accepted proof methods, user verification and minimum level. {@code method} stays
   * {@link StepUpMethod#MFA} for such a decision - the enum keeps its two constants, so
   * exhaustive {@code switch} statements over it do not break - and the finer token
   * ({@code HARDWARE} or {@code MFA}) is {@link #methodToken()}, which the bridge to
   * {@code AuthorizationDecision.StepUpRequired} uses.
   *
   * @param reason      short, adapter-neutral diagnostic
   * @param method      requested step-up mechanism
   * @param requirement the requirement of a fresh-proof policy; empty for every other step-up
   */
  record StepUpRequired(String reason, StepUpMethod method,
                        Optional<StepUpRequirement> requirement) implements PolicyDecision {

    /**
     * Normalises the reason and validates the components.
     *
     * @param reason      short, adapter-neutral diagnostic; {@code null} becomes empty
     * @param method      requested step-up mechanism; non-null
     * @param requirement the requirement of a fresh-proof policy; {@code null} becomes empty
     */
    public StepUpRequired {
      reason = reason == null ? "" : reason;
      method = requireNonNull(method, "method must not be null");
      requirement = requirement == null ? Optional.empty() : requirement;
    }

    /**
     * The step-up decision without a requirement - the shape before 00.86.00.
     *
     * @param reason short, adapter-neutral diagnostic
     * @param method requested step-up mechanism
     */
    public StepUpRequired(String reason, StepUpMethod method) {
      this(reason, method, Optional.empty());
    }

    /**
     * The mechanism token for the adapters: the requirement's
     * {@linkplain StepUpRequirement#stepUpMethod() token} ({@code HARDWARE} or {@code MFA})
     * when the decision carries one, otherwise the name of {@link #method()}.
     *
     * @return the token; non-blank
     * @since 00.86.00
     */
    public String methodToken() {
      return requirement.map(StepUpRequirement::stepUpMethod).orElse(method.name());
    }
  }

  /**
   * Step-up mechanism a policy may ask for.
   */
  enum StepUpMethod {
    /** Multi-factor authentication (e.g. TOTP, WebAuthn). */
    MFA,
    /** Re-authentication with the primary credentials. */
    REAUTH
  }

  /**
   * Creates an {@link Allowed} decision.
   *
   * @param reason diagnostic
   * @return decision
   */
  static PolicyDecision allowed(String reason) {
    return new Allowed(reason);
  }

  /**
   * Creates a {@link Denied} decision.
   *
   * @param reason diagnostic
   * @return decision
   */
  static PolicyDecision denied(String reason) {
    return new Denied(reason);
  }

  /**
   * Creates a {@link StepUpRequired} decision.
   *
   * @param reason diagnostic
   * @param method requested step-up mechanism
   * @return decision
   */
  static PolicyDecision stepUpRequired(String reason, StepUpMethod method) {
    return new StepUpRequired(reason, method);
  }

  /**
   * Creates the {@link StepUpRequired} decision of a fresh-proof policy: method
   * {@link StepUpMethod#MFA}, the requirement's reason and the requirement itself.
   *
   * @param requirement the requirement the session does not meet; non-null
   * @return decision
   * @since 00.86.00
   */
  static PolicyDecision freshProofRequired(StepUpRequirement requirement) {
    requireNonNull(requirement, "requirement must not be null");
    return new StepUpRequired(requirement.reason(), StepUpMethod.MFA, Optional.of(requirement));
  }
}
