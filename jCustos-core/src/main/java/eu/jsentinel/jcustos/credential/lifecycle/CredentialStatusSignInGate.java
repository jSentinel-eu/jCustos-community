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
package eu.jsentinel.jcustos.credential.lifecycle;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authentication.SubjectSignInGate;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * Shipped {@link SubjectSignInGate}: admits a subject only while its stored
 * credential would let the password sign-in proceed (SB08, CWE-613, CWE-285).
 *
 * <p>The gate maps the subject to a username, reads the record from the
 * {@link CredentialStore} and asks
 * {@link CredentialLifecycleService#decide(eu.jsentinel.jcustos.credential.store.CredentialStatus)}.
 * Only {@link CredentialLifecycleDecision.Proceed} admits the subject -
 * {@code ACTIVE}, {@code REHASH_REQUIRED}, {@code DEPRECATED_ALGORITHM}. Every
 * other decision refuses it: {@code MUST_CHANGE} and {@code RESET_PENDING},
 * because the password sign-in would not hand out a session either, and
 * {@code LOCKED}, {@code DISABLED} and {@code COMPROMISED}. An unknown account
 * and a mapping that returns {@code null} or a blank name refuse the subject
 * as well.</p>
 *
 * <p>The gate fails closed, but it does not mistake a failure for a refusal
 * (RF04): when the mapping or the store throws, {@link #judge} reports the
 * subject as undecidable. The token services then refuse the renewal at hand
 * without revoking the subject's tokens or auditing an inactive account, so a
 * short outage of a database-backed store does not sign every active user
 * out. {@link #maySignIn} folds the undecidable case into {@code false}.</p>
 *
 * <p>The mapping from {@link SubjectId} to username defaults to
 * {@link SubjectId#value()}. An application that issues its tokens for a user
 * id or another spelling of the name configures
 * {@link #withSubjectResolver(Function)} - the counterpart of
 * {@code RevokingCredentialChangeListener.Builder.subjectResolver}. A
 * {@link CredentialStore} has no tenant; the gate does not consult the tenant
 * it is called with. A multi-tenant application uses one gate per tenant's
 * store, or a resolver that encodes the tenant in the username.</p>
 *
 * <p>Typical wiring:</p>
 * <pre>{@code
 * TokenService tokens = new TokenService(refreshStore, hasher, audit)
 *     .withSignInGate(new CredentialStatusSignInGate(credentialStore));
 * }</pre>
 *
 * @see TokenService#withSignInGate(SubjectSignInGate)
 * @see StoreBackedRememberMeService#withSignInGate(SubjectSignInGate)
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class CredentialStatusSignInGate implements SubjectSignInGate, HasLogger {

  private final CredentialStore store;
  private final CredentialLifecycleService lifecycle;
  private final Function<SubjectId, String> subjectResolver;

  /**
   * Gate over {@code store} with the default decision table of
   * {@link CredentialLifecycleService#decide} and {@link SubjectId#value()} as
   * username.
   *
   * @param store credential store the accounts live in; non-null
   */
  public CredentialStatusSignInGate(CredentialStore store) {
    this(store, new CredentialLifecycleService(
        store, NoopJCustosAuditService.INSTANCE, Clock.systemUTC()));
  }

  /**
   * Gate over {@code store} that decides through {@code lifecycle}.
   *
   * @param store     credential store the accounts live in; non-null
   * @param lifecycle lifecycle service whose {@code decide} is consulted; non-null
   */
  public CredentialStatusSignInGate(CredentialStore store, CredentialLifecycleService lifecycle) {
    this(store, lifecycle, SubjectId::value);
  }

  private CredentialStatusSignInGate(CredentialStore store,
                                     CredentialLifecycleService lifecycle,
                                     Function<SubjectId, String> subjectResolver) {
    this.store = Objects.requireNonNull(store, "store");
    this.lifecycle = Objects.requireNonNull(lifecycle, "lifecycle");
    this.subjectResolver = Objects.requireNonNull(subjectResolver, "subjectResolver");
  }

  /**
   * @param subjectResolver maps the subject a token was issued for to the
   *                        username the credential store registered; non-null
   * @return a copy of this gate with the mapping; this instance is unchanged
   */
  public CredentialStatusSignInGate withSubjectResolver(
      Function<SubjectId, String> subjectResolver) {
    return new CredentialStatusSignInGate(store, lifecycle,
        Objects.requireNonNull(subjectResolver, "subjectResolver"));
  }

  /**
   * @return {@code true} only when {@link #judge} admits the subject; a
   *     subject that cannot be judged is refused and the failure is logged
   */
  @Override
  public boolean maySignIn(TenantId tenant, SubjectId subject) {
    return judge(tenant, subject).fold(admitted -> admitted, failureClass -> {
      logger().warn("authentication/sign-in-gate-failed: the account of subject '{}' could "
          + "not be read; the subject is refused: {}",
          LogFieldScrubber.scrub(subject.value()), failureClass);
      return false;
    });
  }

  /**
   * @return success {@code true} for an account whose status lets the
   *     password sign-in proceed; success {@code false} for a {@code null}
   *     subject, an unmapped or unknown account and any other status; a
   *     failure when the mapping or the store threw (RF04), carrying the class of the
   *     exception only (SL210, since 00.87.00)
   */
  @Override
  public Result<Boolean, String> judge(TenantId tenant, SubjectId subject) {
    if (subject == null) {
      return Result.success(false);
    }
    try {
      String username = subjectResolver.apply(subject);
      if (username == null || username.isBlank()) {
        return Result.success(false);
      }
      Optional<CredentialRecord> record = store.findByUsername(username);
      return Result.success(record.isPresent()
          && lifecycle.decide(record.get().status())
              instanceof CredentialLifecycleDecision.Proceed);
    } catch (RuntimeException failure) {
      // SB08 fails closed; RF04: an unreadable account is not an inactive one. SL210
      // (CWE-532): the class only - the message of the mapping or the store may repeat the
      // user name it was asked for, and callers log this failure.
      return Result.failure(failure.getClass().getName());
    }
  }
}
