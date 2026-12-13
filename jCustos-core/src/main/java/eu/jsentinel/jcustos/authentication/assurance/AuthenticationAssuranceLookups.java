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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The process-wide {@link AuthenticationAssuranceLookup} and the resolution behind
 * {@code PolicyContext.authenticationAssurance()} (00.86.00, S5a).
 *
 * <p>{@link #find(AccessContext)} answers, in this order:
 * <ol>
 *   <li>the {@link AuthenticationAssurance} an adapter put into the access attributes under
 *       {@link #ATTRIBUTE_KEY} - for an adapter that resolved the session itself, and for
 *       tests;</li>
 *   <li>otherwise the answer of the registered lookup;</li>
 *   <li>otherwise empty.</li>
 * </ol>
 * A lookup that throws is logged with its exception class only (the message may name the
 * session, CWE-532) and reads as empty - the fail-closed answer: no proof.
 *
 * <p><strong>Subject binding (CWE-384, CWE-863).</strong> Whichever source answers, the
 * assurance counts only when it belongs to the subject of the request: a context without a
 * subject, or an assurance of another subject id than {@code context.subject()}, reads as
 * empty. Where the core can establish the tenant of that subject - a subject with the same id
 * is bound in the {@code SubjectStore} - the assurance's tenant must be that subject's tenant
 * ({@link SubjectIdResolver#tenantFor(Object)}, {@link TenantId#DEFAULT} without a resolver);
 * a failure while establishing it reads as empty as well. So neither an attribute map a caller
 * filled nor a lookup that breaks its contract can lend the proofs of one subject to another.
 *
 * <p>{@code JCustosServiceResolver.resetAll()} clears the holder through {@link #reset()}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class AuthenticationAssuranceLookups {

  /** Access attribute under which an adapter may hand over the session's assurance. */
  public static final String ATTRIBUTE_KEY = "jcustos.authenticationAssurance";

  private static final AtomicReference<AuthenticationAssuranceLookup> LOOKUP =
      new AtomicReference<>();

  private AuthenticationAssuranceLookups() {
    throw new AssertionError("no instances");
  }

  /**
   * Registers the process-wide lookup, replacing the previous one.
   *
   * @param lookup the lookup; non-null
   */
  public static void use(AuthenticationAssuranceLookup lookup) {
    LOOKUP.set(Objects.requireNonNull(lookup, "lookup must not be null"));
  }

  /**
   * The registered lookup.
   *
   * @return the lookup, or empty when none is registered
   */
  public static Optional<AuthenticationAssuranceLookup> current() {
    return Optional.ofNullable(LOOKUP.get());
  }

  /** Removes the registered lookup. */
  public static void reset() {
    LOOKUP.set(null);
  }

  /**
   * The assurance of the session an access decision is made for; never throws.
   *
   * @param context the access context; non-null
   * @return the assurance, or empty (fail closed)
   */
  public static Optional<AuthenticationAssurance> find(AccessContext context) {
    Objects.requireNonNull(context, "context must not be null");
    Optional<AuthenticationAssurance> candidate = candidateOf(context);
    if (candidate.isEmpty() || belongsToRequestSubject(candidate.get(), context)) {
      return candidate;
    }
    // CWE-384 / CWE-863: the proofs of one subject never count for another
    HasLogger.staticLogger().warn("An authentication assurance of another subject or tenant "
        + "than the request's was ignored; the request counts as holding no proof");
    return Optional.empty();
  }

  /**
   * Whether {@code assurance} belongs to the subject of {@code context}: the same subject id
   * and, where the tenant of that subject can be established, the same tenant. Never throws;
   * a failure answers {@code false}.
   *
   * @param assurance the assurance; non-null
   * @param context   the access context; non-null
   * @return {@code true} when the assurance may count for the request
   */
  static boolean belongsToRequestSubject(AuthenticationAssurance assurance,
                                         AccessContext context) {
    Optional<JCustosSubject> subject = context.subject();
    if (subject.isEmpty() || !assurance.subject().value().equals(subject.get().subjectId())) {
      return false;
    }
    try {
      return boundTenantOf(subject.get().subjectId())
          .map(tenant -> tenant.equals(assurance.tenant()))
          .orElse(Boolean.TRUE);
    } catch (RuntimeException unresolvable) {
      return false;
    }
  }

  /**
   * The tenant of the subject bound in the {@code SubjectStore}, when its id is
   * {@code subjectId}; empty when no such subject is bound, so the subject id decides alone.
   */
  private static Optional<TenantId> boundTenantOf(String subjectId) {
    Optional<Object> bound = CurrentSubject.current();
    if (bound.isEmpty() || !subjectId.equals(CurrentSubject.subjectIdOf(bound.get()))) {
      return Optional.empty();
    }
    Optional<SubjectIdResolver<Object>> resolver = JCustosServiceResolver.findSubjectIdResolver();
    TenantId tenant = resolver.isPresent()
        ? resolver.get().tenantFor(bound.get())
        : TenantId.DEFAULT;
    if (tenant == null) {
      throw new IllegalStateException("the subject id resolver reported no tenant");
    }
    return Optional.of(tenant);
  }

  private static Optional<AuthenticationAssurance> candidateOf(AccessContext context) {
    if (context.attributes().get(ATTRIBUTE_KEY) instanceof AuthenticationAssurance handedOver) {
      return Optional.of(handedOver);
    }
    AuthenticationAssuranceLookup lookup = LOOKUP.get();
    if (lookup == null) {
      return Optional.empty();
    }
    try {
      Optional<AuthenticationAssurance> found = lookup.find(context);
      return found == null ? Optional.empty() : found;
    } catch (RuntimeException lookupFailure) {
      HasLogger.staticLogger().warn("The authentication assurance lookup failed ({}); the "
          + "session counts as holding no proof", lookupFailure.getClass().getName());
      return Optional.empty();
    }
  }
}
