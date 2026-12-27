/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.vaadin.routes;

import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStore;

import java.util.Objects;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.components.SessionManagementScope;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Static holder that the V00.73 Vaadin bootstrap uses to publish the
 * configured {@link SessionStore} and the optional revoke callback
 * for {@link SessionManagementRoute} to read at route construction
 * time (Vaadin instantiates {@code @Route} classes via their no-arg
 * constructor).
 *
 * <p><strong>Revocation (JS-SEC-131, CWE-613).</strong> Publishing a store
 * also registers it with {@link VaadinSessionRevocation}, so the Vaadin
 * adapter checks the record of the current session on every client
 * message and navigation, and the default revoke handler ends the live
 * session instead of merely deleting its record.
 *
 * <p>Package-private accessors are used by
 * {@link SessionManagementRoute}; the {@code set...} methods are
 * called from the bootstrap implementation.
 *
 * <p><strong>Thread-safety and conflicts (ER43, CWE-1108).</strong> The
 * holder is <strong>process-global</strong> (one per JVM). Publishing the
 * same store, revoke handler and requirement again - or ones
 * {@linkplain Object#equals(Object) equal} to them; a store or handler
 * without its own {@code equals} is compared by identity - is idempotent;
 * publishing a different one while a configuration is published throws
 * {@link IllegalStateException} and changes nothing. Until 00.87.00 a
 * second bootstrap replaced the previous configuration silently, and
 * {@code /session-management} of the first
 * application listed the sessions of the second. Run one bootstrap per JVM,
 * or call {@link #reset()} between intentional re-inits. Publishing and
 * resetting are serialised, so the check and the update cannot interleave.
 *
 * <p><strong>Access requirement (JS-SEC-068, CWE-306).</strong> Since
 * 00.84.00 the holder also carries the {@link Requirement} a subject
 * must satisfy to open {@link SessionManagementRoute} and to revoke
 * from it. {@link SessionManagementAccess} evaluates it on
 * navigation; without a published requirement the route denies
 * everyone.
 *
 * <p><strong>Scope (SC019, CWE-639).</strong> Since 00.87.00 the holder
 * also carries the {@link SessionManagementScope} of the route; without
 * one it is {@link SessionManagementScope#currentTenant()}, so a tenant's
 * administrator sees and revokes the sessions of that tenant only.
 *
 * @since 00.73.00
 */
public final class SessionManagementContext {

  private static final AtomicReference<SessionStore> STORE = new AtomicReference<>();
  private static final AtomicReference<Consumer<SessionRecord>> REVOKE = new AtomicReference<>();
  private static final AtomicReference<Requirement> REQUIREMENT = new AtomicReference<>();
  private static final AtomicReference<SessionManagementScope> SCOPE = new AtomicReference<>();

  private SessionManagementContext() {
    throw new AssertionError("no instances");
  }

  /**
   * Publishes the SessionStore + optional revoke callback that
   * {@link SessionManagementRoute} should consume.
   *
   * @param store  the configured SessionStore; never {@code null}
   * @param revoke revoke handler; {@code null} → the default, which marks the
   *               record revoked and ends the session (see {@link #revoke()})
   * @throws IllegalStateException if a different configuration is already published (ER43)
   */
  public static void publish(SessionStore store, Consumer<SessionRecord> revoke) {
    publish(store, revoke, null);
  }

  /**
   * Publishes the SessionStore, the optional revoke callback and the
   * access requirement that {@link SessionManagementRoute} enforces.
   *
   * @param store       the configured SessionStore; never {@code null}
   * @param revoke      revoke handler; {@code null} → the default, which marks
   *                    the record revoked and ends the session (see {@link #revoke()})
   * @param requirement roles and permissions a subject needs to open the
   *                    route and to revoke; {@code null} or empty publishes
   *                    no requirement, and the route then denies every
   *                    subject (JS-SEC-068)
   * @throws IllegalStateException if a different configuration is already published, or
   *                               {@link VaadinSessionRevocation} holds a different store (ER43)
   * @since 00.84.00
   */
  public static void publish(SessionStore store, Consumer<SessionRecord> revoke,
                             Requirement requirement) {
    publish(store, revoke, requirement, SessionManagementScope.currentTenant());
  }

  /**
   * Publishes the SessionStore, the optional revoke callback, the access requirement and the
   * scope that {@link SessionManagementRoute} enforces (SC019).
   *
   * @param store       the configured SessionStore; never {@code null}
   * @param revoke      revoke handler; {@code null} → the default (see {@link #revoke()})
   * @param requirement roles and permissions a subject needs; {@code null} or empty for none,
   *                    and the route then denies every subject (JS-SEC-068)
   * @param scope       whose sessions the route lists and may revoke; {@code null} for
   *                    {@link SessionManagementScope#currentTenant()}
   * @throws IllegalStateException if a different configuration is already published (ER43)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static synchronized void publish(SessionStore store, Consumer<SessionRecord> revoke,
                                          Requirement requirement, SessionManagementScope scope) {
    Requirement effective = effective(requirement);
    SessionManagementScope effectiveScope = effective(scope);
    // ER43 (CWE-1108): refuse before anything changes - this holder and the revocation holder
    requireCompatible(store, revoke, effective, effectiveScope);
    // JS-SEC-131 (CWE-613): the per-request check of the Vaadin adapter reads the same
    // store, so a record that was revoked or removed ends the session on every node.
    VaadinSessionRevocation.useSessionStore(store);
    if (STORE.get() == null) {
      // an equal configuration that is already published stays as it is
      STORE.set(store);
      REVOKE.set(revoke);
      REQUIREMENT.set(effective);
      SCOPE.set(effectiveScope);
    }
  }

  /**
   * Checks, without changing anything, that {@link #publish(SessionStore, Consumer, Requirement)}
   * would accept the given configuration: nothing is published yet, or an equal store, an equal
   * revoke handler and an equal requirement are published (see the class description),
   * and {@link VaadinSessionRevocation} holds no other store. The Vaadin bootstrap calls this
   * before it changes any process-global state, so a conflicting second bootstrap leaves the
   * first one intact (ER43, CWE-1108).
   *
   * @param store       the store about to be published; never {@code null}
   * @param revoke      the revoke handler about to be published, or {@code null} for the default
   * @param requirement the requirement about to be published; {@code null} or empty for none
   * @throws IllegalStateException if a different configuration is already published
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void requireCompatible(SessionStore store,
                                       Consumer<SessionRecord> revoke,
                                       Requirement requirement) {
    requireCompatible(store, revoke, requirement, SessionManagementScope.currentTenant());
  }

  /**
   * As {@link #requireCompatible(SessionStore, Consumer, Requirement)}, with the scope about to
   * be published compared as well (SC019).
   *
   * @param store       the store about to be published; never {@code null}
   * @param revoke      the revoke handler about to be published, or {@code null} for the default
   * @param requirement the requirement about to be published; {@code null} or empty for none
   * @param scope       the scope about to be published; {@code null} for the current tenant
   * @throws IllegalStateException if a different configuration is already published
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static synchronized void requireCompatible(SessionStore store,
                                                    Consumer<SessionRecord> revoke,
                                                    Requirement requirement,
                                                    SessionManagementScope scope) {
    Objects.requireNonNull(store, "store");
    SessionStore existing = STORE.get();
    if (existing != null && (!existing.equals(store) || !Objects.equals(REVOKE.get(), revoke)
        || !Objects.equals(REQUIREMENT.get(), effective(requirement))
        || !Objects.equals(SCOPE.get(), effective(scope)))) {
      throw new IllegalStateException(
          "SessionManagementContext already holds a different configuration (store, revoke "
              + "handler, access requirement or scope). This holder is process-global (one per "
              + "JVM); use one bootstrap per JVM, or call reset() between intentional re-inits.");
    }
    VaadinSessionRevocation.requireCompatibleSessionStore(store);
  }

  private static Requirement effective(Requirement requirement) {
    return requirement == null || requirement.isEmpty() ? null : requirement;
  }

  private static SessionManagementScope effective(SessionManagementScope scope) {
    return scope == null ? SessionManagementScope.currentTenant() : scope;
  }

  /**
   * Test helper and the deliberate re-init: clears the holder and switches the revocation
   * check of {@link VaadinSessionRevocation} off (which that class logs as a warning).
   */
  public static synchronized void reset() {
    STORE.set(null);
    REVOKE.set(null);
    REQUIREMENT.set(null);
    SCOPE.set(null);
    VaadinSessionRevocation.useSessionStore(null);
  }

  static Optional<SessionStore> store() {
    return Optional.ofNullable(STORE.get());
  }

  /**
   * Whether a configuration is published. The Vaadin bootstrap reads it before it publishes,
   * so a refused start takes back only what it published itself (SL119).
   *
   * @return {@code true} when a store is published
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static boolean isPublished() {
    return STORE.get() != null;
  }

  /**
   * @return the published access requirement, or empty when the bootstrap
   *     published none — in which case the route denies everyone
   * @since 00.84.00
   */
  public static Optional<Requirement> requirement() {
    return Optional.ofNullable(REQUIREMENT.get());
  }

  /**
   * @return the published scope; {@link SessionManagementScope#currentTenant()} when none is
   *     published (SC019)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static SessionManagementScope scope() {
    SessionManagementScope published = SCOPE.get();
    return published != null ? published : SessionManagementScope.currentTenant();
  }

  /**
   * The revoke handler {@link SessionManagementRoute} runs for a row.
   *
   * <p>Without a registered handler this is a real termination (JS-SEC-131, CWE-613):
   * {@link VaadinSessionRevocation#revoke(SessionRecord)} marks the record
   * {@code REVOKED} in the published store and ends the live session with that id on this
   * node at once - subject, security-version snapshot and token credential cleared,
   * {@code SessionInvalidated} audited, Vaadin session closed, HTTP session invalidated.
   * On any other node the per-request check of {@code SessionLifetimeListener} finds the
   * revoked record and ends the session on its next request, also on its first (exit review
   * XR09-1: until then the default deleted the record, and a node that had not seen it yet
   * let the session live on). Until 00.84.00 the default only deleted the record and the
   * revoked user kept working.
   */
  static Consumer<SessionRecord> revoke() {
    Consumer<SessionRecord> registered = REVOKE.get();
    return registered != null ? registered : SessionManagementContext::revokeAndTerminate;
  }

  private static void revokeAndTerminate(SessionRecord record) {
    // the published store is the one VaadinSessionRevocation writes to (see publish); it checks
    // no tenant - SessionManagementView.revokeIfAllowed has done so before (SC019)
    VaadinSessionRevocation.revoke(record);
  }
}
