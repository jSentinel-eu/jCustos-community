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
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionStore;

import java.time.Duration;

/**
 * Session sub-builder of the fluent bootstrap.
 *
 * <p><strong>V00.73 status:</strong> typed surface — most methods
 * are wired through existing {@code JCustosServiceResolver}
 * setters. The exception is {@link #storeBacked(SessionStore)}:
 * no global {@code setSessionStore(...)} exists in the V00.71
 * resolver, so the store stays in DX state and is consumed by
 * adapter-DX modules (Vaadin: {@code SessionManagementView} and the
 * revocation check; REST: {@code RestSessionRevocation}).
 *
 * <p>Adapter symmetry (Konzept §4.1):
 * <ul>
 *   <li>Vaadin — policy / resolver / store via SessionManagementView; the
 *       version store is enforced by {@code JCustosVersionEnforcerListener},
 *       installed by {@code VaadinJCustosStarter.serviceInit(...)} or by hand.
 *       The bootstrap alone registers the store but does not compare the
 *       login snapshot with it (SB91); a store without the listener is
 *       reported as {@code vaadin/version-enforcer-missing}.</li>
 *   <li>REST — full consumption: policy / version / resolver, and
 *       since 00.84.00 the store of {@code .storeBacked(...)}, which the
 *       REST filters read to refuse revoked sessions (JS-SEC-131).
 *       <strong>Precondition (SB60):</strong> the REST filters take the
 *       session data from the application's {@code RestSubjectResolver},
 *       whose defaults supply none. The lifetime
 *       ({@link #timeout(Duration)}, {@link #absoluteLifetime(Duration)},
 *       {@link #policy(SessionPolicy)}, the secure default of
 *       {@link #storeBacked(SessionStore)}) needs
 *       {@code resolveSessionMetadata}; {@link #securityVersion(JCustosVersionStore)}
 *       needs {@code resolveJCustosVersionContext} - since 00.87.00 (SC079)
 *       {@code RestAuthorizationFilter} and {@code RestAuthenticationFilter}
 *       refuse a drifted session themselves, a {@code RestJCustosVersionFilter}
 *       in front of them is optional; revocation
 *       needs {@code resolveSessionId}. A lambda resolver overrides none of
 *       them. Since 00.84.30 the bootstrap reports a missing method as
 *       {@code rest/session-lifetime-inert} or
 *       {@code rest/security-version-inert}, since 00.87.00 (SC081)
 *       {@code rest/session-revocation-inert} as well (WARNING in DEVELOPMENT
 *       and COMMUNITY_DEFAULTS, ERROR in PRODUCTION and STRICT);
 *       and a session whose record {@code resolveSessionId} finds is held to
 *       the absolute lifetime of the policy even without
 *       {@code resolveSessionMetadata}.</li>
 *   <li>Standalone — every selection produces
 *       {@code standalone/sessions-not-applicable} INFO; the call
 *       is accepted to keep the API symmetric.</li>
 * </ul>
 *
 * <p>{@link #subjectIdResolver(SubjectIdResolver)} lives here
 * because V00.70/V00.71 use {@code SubjectIdResolver} only for
 * {@code JCustosVersion} drift detection — a session concept
 * (Konzept §7.3).
 *
 * @since 00.72.00
 */
public interface SessionBootstrap {

  /**
   * Keeps the sessions in {@code store}, which the adapters also read to refuse revoked
   * sessions (JS-SEC-131).
   *
   * <p>{@code null} is reported as the ERROR {@code sessions/missing-store} - in
   * {@code STRICT} the start is refused (SL126, since 00.87.00; until then a {@code null} store
   * passed without a finding and the revocation check stayed unwired). In the modes that start
   * despite the ERROR only the store is skipped: a {@link #policy(SessionPolicy) policy}, the
   * {@link #securityVersion(JCustosVersionStore) version store} and the
   * {@link #subjectIdResolver(SubjectIdResolver) subject id resolver} of the same configuration
   * are still wired. A {@code .timeout(...)} without a store or policy still has nothing to be
   * composed into and is reported once.
   *
   * @param store the session store; never {@code null} in a valid configuration
   * @return this sub-builder
   */
  SessionBootstrap storeBacked(SessionStore store);

  SessionBootstrap securityVersion(JCustosVersionStore store);

  SessionBootstrap subjectIdResolver(SubjectIdResolver<?> resolver);

  SessionBootstrap timeout(Duration idleTimeout);

  SessionBootstrap absoluteLifetime(Duration absoluteTimeout);

  /**
   * Registers a custom {@link SessionPolicy}; it wins over a policy derived from
   * {@link #timeout(Duration)} / {@link #absoluteLifetime(Duration)} and replaces the
   * resolver's enforcing secure default.
   * <p>
   * The adapters check the lifetime only through
   * {@link SessionPolicy#evaluate(eu.jsentinel.jcustos.session.SessionMetadata)}, so the policy
   * must override that method (or extend / delegate to
   * {@link eu.jsentinel.jcustos.session.TimeoutSessionPolicy}). Since 00.84.30 (SB28) a policy
   * other than {@link eu.jsentinel.jcustos.session.NoopSessionPolicy} that inherits the default
   * {@code evaluate} is reported as {@code sessions/policy-without-evaluate} - an ERROR in
   * {@code PRODUCTION} and {@code STRICT}, a WARNING otherwise.
   *
   * @param policy the policy to register
   * @return this builder
   */
  SessionBootstrap policy(SessionPolicy<?> policy);

  /**
   * Declares that the application's REST tokens carry their own lifetime - a signed token with
   * {@code exp}, an opaque token whose table entry expires - so the REST filters need not check
   * the session lifetime through {@code RestSubjectResolver.resolveSessionMetadata(...)}
   * (SC015, CWE-613).
   *
   * <p>Effect in the REST bootstrap only: instead of {@code rest/session-lifetime-inert} it
   * reports the INFO {@code rest/session-lifetime-delegated}, which keeps the declaration
   * visible. The policy of {@code JCustosServiceResolver} stays as configured - the secure
   * default unless another policy is set -, so every other lifetime check keeps working; unlike
   * {@code .policy(NoopSessionPolicy.instance())}, which switches the lifetime off for every
   * adapter in the JVM. The Vaadin bootstrap, which reads the lifetime from its own session,
   * reports {@code vaadin/session-lifetime-delegation-not-applicable} (INFO); the standalone
   * bootstrap reports {@code standalone/sessions-not-applicable} as for every selection.
   *
   * @return this builder
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  SessionBootstrap lifetimeBoundByToken();
}
