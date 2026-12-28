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
import java.util.Set;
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
 * <p><strong>An account that already holds a second factor</strong> (SC049, since 00.87.00):
 * the ceremony service then asks the method-aware
 * {@link #hasFreshProof(TenantId, SubjectId, CeremonyBinding, Duration, Instant, Set)} with
 * {@link DefaultWebAuthnCeremonyService#HELD_FACTOR_PROOF_METHODS} - a fresh security key, TOTP
 * or recovery code, never the password or a federated sign-in alone. A check of the application
 * that does not implement that method refuses every further key of such an account (fail
 * closed); {@link #fromAssuranceStore} implements it, and a step-up with the registered key
 * meets it.</p>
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
   * Whether the session of {@code binding} holds a proof of the account by one of the
   * {@code accepted} methods, not older than {@code maxAge}. The ceremony service asks it after
   * the enrolment period of a required rule has ended (SC004): then only a fresh proof of a
   * second factor opens a registration from the session, not the password.
   *
   * <p>The default answers {@code false} (fail closed): a check of the application that does
   * not tell the methods apart never confirms such a proof, and an account past its period
   * registers through an enrolment link. {@link #fromAssuranceStore} implements it.</p>
   *
   * @param tenant   the tenant; non-null
   * @param subject  the account; non-null
   * @param binding  the binding of the registration; non-null
   * @param maxAge   the maximum age of the proof; positive
   * @param now      the current instant; non-null
   * @param accepted the methods that count; non-null
   * @return {@code true} when a fresh proof by an accepted method is there; {@code false}
   *     otherwise and on any failure
   * @since 00.87.00
   */
  default boolean hasFreshProof(TenantId tenant, SubjectId subject, CeremonyBinding binding,
                                Duration maxAge, Instant now, Set<ProofMethod> accepted) {
    return false;
  }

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
   * {@code false}. The method-aware variant (since 00.87.00) counts only proofs of the accepted
   * methods, never {@link ProofMethod#ENROLMENT_LINK}.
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
    return new FreshProofCheck() {
      @Override
      public boolean hasFreshProof(TenantId tenant, SubjectId subject, CeremonyBinding binding,
                                   Duration maxAge, Instant now) {
        return anyFresh(store, sessionOf, tenant, subject, binding, maxAge, now, null);
      }

      @Override
      public boolean hasFreshProof(TenantId tenant, SubjectId subject, CeremonyBinding binding,
                                   Duration maxAge, Instant now, Set<ProofMethod> accepted) {
        Objects.requireNonNull(accepted, "accepted must not be null");
        return anyFresh(store, sessionOf, tenant, subject, binding, maxAge, now,
            Set.copyOf(accepted));
      }
    };
  }

  /** {@code accepted} null: any method but the enrolment link. */
  private static boolean anyFresh(AuthenticationAssuranceStore store,
                                  Function<CeremonyBinding, Optional<SessionId>> sessionOf,
                                  TenantId tenant, SubjectId subject, CeremonyBinding binding,
                                  Duration maxAge, Instant now, Set<ProofMethod> accepted) {
    try {
      Optional<SessionId> session = sessionOf.apply(binding);
      if (session == null || session.isEmpty()) {
        return false;
      }
      Optional<AuthenticationAssurance> assurance = store.find(session.get());
      return assurance.isPresent()
          && assurance.get().belongsTo(tenant, subject)
          && assurance.get().proofs().stream()
              .filter(proof -> accepted == null || accepted.contains(proof.method()))
              .anyMatch(proof -> fresh(proof, maxAge, now));
    } catch (RuntimeException storeFailure) {
      HasLogger.staticLogger().warn("webauthn/fresh-proof-unavailable: the assurance could not "
          + "be read: {}", storeFailure.getClass().getName());
      return false;
    }
  }

  private static boolean fresh(AuthenticationProof proof, Duration maxAge, Instant now) {
    return proof.method() != ProofMethod.ENROLMENT_LINK
        && !proof.at().isBefore(now.minus(maxAge))
        && !proof.at().isAfter(now.plus(StepUpRequirement.MAX_FUTURE_SKEW));
  }
}
