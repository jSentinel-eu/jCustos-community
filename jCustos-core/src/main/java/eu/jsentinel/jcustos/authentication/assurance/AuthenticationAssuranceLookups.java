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

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;

/**
 * The process-wide registry of {@link AuthenticationAssuranceLookup}s and the resolution behind
 * {@code PolicyContext.authenticationAssurance()} (00.86.00, S5a).
 *
 * <p>{@link #find(AccessContext)} answers, in this order:
 * <ol>
 *   <li>the {@link AuthenticationAssurance} an adapter put into the access attributes under
 *       {@link #ATTRIBUTE_KEY} - for an adapter that resolved the session itself, and for
 *       tests;</li>
 *   <li>otherwise the first non-empty answer of the registered lookups, asked in the order they
 *       were registered;</li>
 *   <li>otherwise empty.</li>
 * </ol>
 * A lookup that throws is logged with its exception class only (the message may name the
 * session, CWE-532) and reads as empty - the fail-closed answer: no proof; the next lookup is
 * asked.
 *
 * <p><strong>Several adapters in one JVM (exit review RF03).</strong> An application that serves
 * a Vaadin UI and a REST API registers the lookup of each adapter: the Vaadin lookup answers only
 * for a request with a current {@code VaadinSession}, the REST lookup only inside
 * {@code RestAuthenticationAssurance.withRequest}, so each request finds the assurance of its
 * own session. Adapters therefore register with {@link #add(AuthenticationAssuranceLookup)} and
 * leave with {@link #remove(AuthenticationAssuranceLookup)}, both by identity. Until RF03 the
 * holder kept a single lookup, and the adapter registered last silently replaced the other one:
 * every {@code requireFreshProof} route of the other adapter then answered
 * {@code StepUpRequired} even after a successful step-up. {@link #use(AuthenticationAssuranceLookup)}
 * keeps that replacing behaviour for callers that want exactly one lookup, and logs a warning
 * when it displaces a different one.
 *
 * <p>The first non-empty answer is the candidate; a later lookup is not asked once one has
 * answered, so a lookup cannot be overruled by another one. The subject binding below applies to
 * that candidate: a foreign answer reads as empty rather than falling through to the next lookup
 * (fail closed).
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
 * <p><strong>Concurrency.</strong> The registry is an immutable list that every change
 * replaces in a single write, so {@link #find(AccessContext)} always reads a complete state:
 * while {@link #use(AuthenticationAssuranceLookup)} or
 * {@link #addReplacing(Predicate, AuthenticationAssuranceLookup)} swaps one lookup for another,
 * a concurrent request sees either the old or the new set, never an empty or partial one.
 *
 * <p>{@code JCustosServiceResolver.resetAll()} clears the registry through {@link #reset()}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class AuthenticationAssuranceLookups {

  /** Access attribute under which an adapter may hand over the session's assurance. */
  public static final String ATTRIBUTE_KEY = "jcustos.authenticationAssurance";

  /**
   * The registered lookups in asking order: an immutable list, replaced as a whole (one write)
   * and only under {@link #MUTATION}, so a reader never sees a change half done. {@code null}
   * stands for "none registered" - the state {@link #reset()} leaves, which the reset guard of
   * {@code JCustosServiceResolver.resetAll()} checks; read it through {@link #snapshot()}.
   */
  private static final AtomicReference<List<AuthenticationAssuranceLookup>> LOOKUPS =
      new AtomicReference<>();

  private static final Object MUTATION = new Object();

  private AuthenticationAssuranceLookups() {
    throw new AssertionError("no instances");
  }

  /**
   * Adds {@code lookup} to the registered lookups, behind those registered before; the lookups
   * of other adapters stay registered (RF03). Adding a lookup that is already registered (by
   * identity) changes nothing.
   *
   * @param lookup the lookup; non-null
   * @return {@code true} when the lookup was added, {@code false} when it was registered already
   * @since 00.86.00
   */
  public static boolean add(AuthenticationAssuranceLookup lookup) {
    Objects.requireNonNull(lookup, "lookup must not be null");
    synchronized (MUTATION) {
      List<AuthenticationAssuranceLookup> before = snapshot();
      if (containsIdentical(before, lookup)) {
        return false;
      }
      publish(appended(before, lookup));
      return true;
    }
  }

  /**
   * Adds {@code lookup} and removes, in the same step, every other registered lookup that
   * {@code replaced} matches - for an adapter that keeps one lookup of its own kind while the
   * lookups of other adapters stay registered. A displaced lookup is logged as a warning (with
   * its class only). When {@code lookup} is registered already it keeps its position. Removal and
   * addition are published as one change: a concurrent request sees the registry before or after
   * it, never one that holds neither the displaced lookups nor {@code lookup}.
   *
   * @param replaced matches the lookups {@code lookup} takes the place of; non-null. It is never
   *                 applied to {@code lookup} itself.
   * @param lookup   the lookup; non-null
   * @return the number of lookups displaced
   * @since 00.86.00
   */
  public static int addReplacing(Predicate<? super AuthenticationAssuranceLookup> replaced,
                                 AuthenticationAssuranceLookup lookup) {
    Objects.requireNonNull(replaced, "replaced must not be null");
    Objects.requireNonNull(lookup, "lookup must not be null");
    synchronized (MUTATION) {
      List<AuthenticationAssuranceLookup> before = snapshot();
      List<AuthenticationAssuranceLookup> displaced = before.stream()
          .filter(registered -> registered != lookup)
          .filter(replaced::test)
          .toList();
      List<AuthenticationAssuranceLookup> kept = before.stream()
          .filter(registered -> !containsIdentical(displaced, registered))
          .toList();
      publish(containsIdentical(kept, lookup) ? kept : appended(kept, lookup));
      displaced.forEach(old -> HasLogger.staticLogger().warn("An authentication assurance lookup "
          + "({}) was replaced by another of its kind; its sessions no longer count",
          old.getClass().getName()));
      return displaced.size();
    }
  }

  /**
   * Removes {@code lookup} (by identity) from the registered lookups; the others stay.
   *
   * @param lookup the lookup; non-null
   * @return {@code true} when it was registered
   * @since 00.86.00
   */
  public static boolean remove(AuthenticationAssuranceLookup lookup) {
    Objects.requireNonNull(lookup, "lookup must not be null");
    synchronized (MUTATION) {
      List<AuthenticationAssuranceLookup> before = snapshot();
      if (!containsIdentical(before, lookup)) {
        return false;
      }
      publish(before.stream().filter(registered -> registered != lookup).toList());
      return true;
    }
  }

  /**
   * The registered lookups in the order they are asked.
   *
   * @return an immutable snapshot; empty when none is registered
   * @since 00.86.00
   */
  public static List<AuthenticationAssuranceLookup> registered() {
    return snapshot();
  }

  /**
   * Registers {@code lookup} as the only lookup, replacing every registered one. An adapter
   * that may share the JVM with another adapter registers with
   * {@link #add(AuthenticationAssuranceLookup)} instead: replacing the other adapter's lookup
   * leaves its requests without a proof (RF03). Displacing a different lookup is therefore
   * logged as a warning. The swap is published as one change: a concurrent request sees either
   * the old lookups or {@code lookup}, never an empty registry.
   *
   * @param lookup the lookup; non-null
   */
  public static void use(AuthenticationAssuranceLookup lookup) {
    Objects.requireNonNull(lookup, "lookup must not be null");
    synchronized (MUTATION) {
      long displaced = snapshot().stream().filter(registered -> registered != lookup).count();
      publish(List.of(lookup));
      if (displaced > 0) {
        HasLogger.staticLogger().warn("{} registered authentication assurance lookup(s) were "
            + "replaced by use(...); requests they answered for now count as holding no proof. "
            + "Adapters that share the JVM register with add(...)", displaced);
      }
    }
  }

  /**
   * The last lookup in asking order - the one {@link #find(AccessContext)} asks last. After
   * {@link #use(AuthenticationAssuranceLookup)} it is the only lookup. With several lookups
   * registered (RF03) it is only one of them, and not necessarily the one registered most
   * recently: re-adding a registered lookup keeps its position. {@link #registered()} lists all.
   *
   * @return the lookup, or empty when none is registered
   */
  public static Optional<AuthenticationAssuranceLookup> current() {
    List<AuthenticationAssuranceLookup> snapshot = snapshot();
    return snapshot.isEmpty() ? Optional.empty() : Optional.of(snapshot.getLast());
  }

  /** Removes every registered lookup. */
  public static void reset() {
    synchronized (MUTATION) {
      LOOKUPS.set(null);
    }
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

  /** The registered lookups in asking order; an immutable list, empty when none is registered. */
  private static List<AuthenticationAssuranceLookup> snapshot() {
    List<AuthenticationAssuranceLookup> registered = LOOKUPS.get();
    return registered == null ? List.of() : registered;
  }

  /** Replaces the registry in one write; called only under {@link #MUTATION}. */
  private static void publish(List<AuthenticationAssuranceLookup> next) {
    LOOKUPS.set(next.isEmpty() ? null : List.copyOf(next));
    if (next.size() > 1) {
      HasLogger.staticLogger().info("{} authentication assurance lookups are registered; each "
          + "request counts the first non-empty answer", next.size());
    }
  }

  private static List<AuthenticationAssuranceLookup> appended(
      List<AuthenticationAssuranceLookup> before, AuthenticationAssuranceLookup lookup) {
    List<AuthenticationAssuranceLookup> next = new ArrayList<>(before);
    next.add(lookup);
    return next;
  }

  private static boolean containsIdentical(List<AuthenticationAssuranceLookup> in,
                                           AuthenticationAssuranceLookup lookup) {
    return in.stream().anyMatch(registered -> registered == lookup);
  }

  private static Optional<AuthenticationAssurance> candidateOf(AccessContext context) {
    if (context.attributes().get(ATTRIBUTE_KEY) instanceof AuthenticationAssurance handedOver) {
      return Optional.of(handedOver);
    }
    for (AuthenticationAssuranceLookup lookup : snapshot()) {
      Optional<AuthenticationAssurance> found = answerOf(lookup, context);
      if (found.isPresent()) {
        return found;
      }
    }
    return Optional.empty();
  }

  private static Optional<AuthenticationAssurance> answerOf(AuthenticationAssuranceLookup lookup,
                                                            AccessContext context) {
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
