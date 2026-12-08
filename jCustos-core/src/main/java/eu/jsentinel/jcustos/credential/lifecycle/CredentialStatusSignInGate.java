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
 * {@code LOCKED}, {@code DISABLED} and {@code COMPROMISED}. The gate fails
 * closed: an unknown account, a mapping that throws or returns
 * {@code null} and a store that throws all refuse the subject.</p>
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

  @Override
  public boolean maySignIn(TenantId tenant, SubjectId subject) {
    if (subject == null) {
      return false;
    }
    try {
      String username = subjectResolver.apply(subject);
      if (username == null || username.isBlank()) {
        return false;
      }
      Optional<CredentialRecord> record = store.findByUsername(username);
      return record.isPresent()
          && lifecycle.decide(record.get().status())
              instanceof CredentialLifecycleDecision.Proceed;
    } catch (RuntimeException failure) {
      // SB08: fail closed - a renewal that cannot be judged is refused.
      logger().warn("authentication/sign-in-gate-failed: the account of subject '{}' could "
          + "not be read; the token is refused: {}",
          LogFieldScrubber.scrub(subject.value()), failure.toString());
      return false;
    }
  }
}
