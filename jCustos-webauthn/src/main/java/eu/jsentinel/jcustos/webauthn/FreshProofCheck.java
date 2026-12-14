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
package eu.jsentinel.jcustos.webauthn;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * Whether the session of a registration holds a recent proof of the account (Architecture
 * 4.1, 5.1): a key is added only by somebody who has just signed in, so that a session left
 * open cannot be used to plant a key.
 *
 * <p>{@link DefaultWebAuthnCeremonyService} asks it for every
 * {@link eu.jsentinel.jcustos.credential.webauthn.CeremonyKind#REGISTRATION} and refuses with
 * {@link eu.jsentinel.jcustos.credential.webauthn.CeremonyError.FreshProofRequired} when it
 * answers {@code false}. The default {@link #refuseAll()} never confirms a proof (fail closed):
 * an application that registers keys from a session configures
 * {@link #fromAssuranceStore(AuthenticationAssuranceStore, Function)} or its own check.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface FreshProofCheck {

  /**
   * Whether the session of {@code binding} holds a proof of the account not older than
   * {@code maxAge}.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @param binding the binding of the registration; non-null
   * @param maxAge  the maximum age of the proof; positive
   * @param now     the current instant; non-null
   * @return {@code true} when a fresh proof is there; {@code false} otherwise and on any failure
   */
  boolean hasFreshProof(TenantId tenant, SubjectId subject, CeremonyBinding binding,
                        Duration maxAge, Instant now);

  /**
   * The check that never confirms a proof.
   *
   * @return a check that answers {@code false}
   */
  static FreshProofCheck refuseAll() {
    return (tenant, subject, binding, maxAge, now) -> false;
  }

  /**
   * The check over the session assurance: the assurance of the binding's session must belong
   * to the account and hold a proof - any method but
   * {@link ProofMethod#ENROLMENT_LINK} - that is at most {@code maxAge} old and not more than
   * {@link StepUpRequirement#MAX_FUTURE_SKEW} in the future. A store that fails answers
   * {@code false}.
   *
   * @param store     the assurance store; non-null
   * @param sessionOf the key of the binding's session in the store, for example
   *                  {@code SessionId.of(SessionRef.of(httpSessionId))}; empty when the binding
   *                  belongs to no session; non-null
   * @return the check
   */
  static FreshProofCheck fromAssuranceStore(AuthenticationAssuranceStore store,
                                            Function<CeremonyBinding, Optional<SessionId>> sessionOf) {
    Objects.requireNonNull(store, "store must not be null");
    Objects.requireNonNull(sessionOf, "sessionOf must not be null");
    return (tenant, subject, binding, maxAge, now) -> {
      try {
        Optional<SessionId> session = sessionOf.apply(binding);
        if (session == null || session.isEmpty()) {
          return false;
        }
        Optional<AuthenticationAssurance> assurance = store.find(session.get());
        return assurance.isPresent()
            && assurance.get().belongsTo(tenant, subject)
            && assurance.get().proofs().stream().anyMatch(proof -> fresh(proof, maxAge, now));
      } catch (RuntimeException storeFailure) {
        HasLogger.staticLogger().warn("webauthn/fresh-proof-unavailable: the assurance could not "
            + "be read: {}", storeFailure.getClass().getName());
        return false;
      }
    };
  }

  private static boolean fresh(AuthenticationProof proof, Duration maxAge, Instant now) {
    return proof.method() != ProofMethod.ENROLMENT_LINK
        && !proof.at().isBefore(now.minus(maxAge))
        && !proof.at().isAfter(now.plus(StepUpRequirement.MAX_FUTURE_SKEW));
  }
}
