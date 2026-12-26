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

import eu.jsentinel.jcustos.audit.AuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;

/**
 * Audit sub-builder of the fluent bootstrap.
 *
 * <p><strong>V00.73 status:</strong> typed surface — every selection
 * method maps to a real {@link JCustosAuditService} that is wired
 * into {@code JCustosServiceResolver.setJCustosAuditService(...)}
 * by {@code install()}.
 *
 * <h2>Composition rules</h2>
 * <ul>
 *   <li>{@code .securityAuditService(svc)} — registers {@code svc}
 *       directly; mixing it with any other selection in the same
 *       lambda yields {@code audit/conflicting-direct-service}.</li>
 *   <li>{@code .storeBacked(store)} — installs a
 *       {@code StoreBackedJCustosAuditService(store)}; the store needs a
 *       retention (see {@link #storeBacked(AuditEventStore)}).</li>
 *   <li>{@code .logging()} / {@code .ringBuffer(n)} — contribute
 *       sinks. A sinks-only setup builds a small DX-internal
 *       sink-forwarding service; combined with {@code .storeBacked(...)}
 *       the bootstrap tees both via a package-private
 *       {@code TeeingJCustosAuditService}.</li>
 * </ul>
 *
 * @since 00.72.00
 */
public interface AuditBootstrap {

  /**
   * Registers an already-constructed {@link JCustosAuditService}.
   * Must not be combined with any other selection method on the same
   * builder; doing so produces the {@code audit/conflicting-direct-service}
   * diagnostic.
   */
  AuditBootstrap securityAuditService(JCustosAuditService service);

  /**
   * Backs the audit pipeline by a {@link AuditEventStore}-based service.
   *
   * <p>The store needs a retention: the service appends every event, many of
   * them triggered by unauthenticated requests, and removes none. Schedule
   * {@code store.purgeOlderThan(...)}, or pass a store with an explicit bound.
   * An unbounded {@code InMemoryAuditEventStore} (no-argument constructor) is
   * reported as {@code audit/in-memory-store-unbounded}: a WARNING in
   * {@code PRODUCTION}, an ERROR in {@code STRICT} (which refuses the start),
   * nothing in the other modes (SB66, since 00.85.00). An
   * {@code InMemoryAuditEventStore(int maxEntries)} is not reported.</p>
   */
  AuditBootstrap storeBacked(AuditEventStore store);

  /**
   * Adds a {@code LoggingAuditSink}, which writes one line per event at
   * {@code INFO} to the SLF4J logger {@code eu.jsentinel.jcustos.audit}.
   *
   * <p>{@code INFO} must be enabled for that logger, ideally on a dedicated
   * appender with {@code additivity="false"}. With a {@code WARN} threshold the
   * sink writes nothing, and the bootstrap reports
   * {@code audit/logging-sink-disabled}: without {@code .storeBacked(...)} an
   * ERROR in {@code STRICT} (which refuses the start) and a WARNING otherwise,
   * with {@code .storeBacked(...)} a WARNING (SB67, since 00.85.00).</p>
   */
  AuditBootstrap logging();

  /**
   * Adds a {@code RingBufferAuditSink} with the given capacity, the backend of
   * audit queries.
   *
   * <p>The ring buffer is no audit trail: it is in memory, and any client can
   * fill it without signing in. Combine it with {@link #logging()} or
   * {@link #storeBacked(AuditEventStore)}. A ring buffer alone is reported as
   * {@code audit/volatile-only}: a WARNING in {@code PRODUCTION}, an ERROR in
   * {@code STRICT} (which refuses the start), nothing in the other modes (SL008,
   * since 00.87.00).</p>
   */
  AuditBootstrap ringBuffer(int capacity);

  /**
   * Switches the credential audit events {@code CredentialVerificationSucceeded},
   * {@code CredentialVerificationFailed} and {@code CredentialRehashed} on or
   * off. <strong>On by default</strong>: unless {@code credentialEvents(false)}
   * is set, the bootstrap builds a {@code CredentialAuditPublisher} over the
   * audit service in effect and registers it through
   * {@code JCustosServiceResolver.setCredentialAuditPublisher(...)}; it is
   * listed in {@code JCustosRuntime} as {@code CredentialAuditPublisher} /
   * {@code bootstrap-composed}. With {@code false} nothing is registered and
   * {@code JCustosServiceResolver.findCredentialAuditPublisher()} is empty.
   *
   * <p>The audit service in effect is the one this builder configures. Without
   * {@code .audit(...)} - an audit service from {@code META-INF/services} or
   * {@code JCustosServiceResolver.setJCustosAuditService(...)} - the bootstrap
   * registers the publisher over that service as well, so the events are on by
   * default there too. {@code .audit(a -> a.credentialEvents(false))} without a
   * selection method switches them off and keeps such a registered service; only
   * when none is registered does it compose the default ring buffer, as before.
   * Without any audit service, a publisher an earlier bootstrap registered is
   * cleared.</p>
   *
   * <p>The publisher takes the audit service as a constructor argument; it
   * does not consult the resolver. The events need the user name and the
   * client address, which only the login code knows: it obtains the publisher
   * from {@code findCredentialAuditPublisher()} and passes it to
   * {@code ConstantCostCredentialCheck.verify(storedHash, password, pipeline,
   * publisher, username, clientAddress)}, and after a successful
   * compare-and-swap of an outdated hash calls {@code publishRehash(...)}.
   * System-side verification failures are logged by the pipeline itself
   * ({@code credential/verification-system-failure}) whether this switch is on
   * or not.</p>
   *
   * <p>SB19 (CWE-778, CWE-684): from 00.73.00 to 00.84.20 this method had no
   * effect at all &mdash; nothing built the publisher, so none of the three
   * events was written &mdash; while this documentation claimed the publisher
   * routed them through the resolver, and {@code JCustosRuntime} listed the
   * flag as a marker entry {@code CredentialEventsFlag}, which is gone.</p>
   *
   * @param enabled {@code false} to publish no credential audit events
   * @return this builder
   */
  AuditBootstrap credentialEvents(boolean enabled);
}
