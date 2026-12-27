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
package eu.jsentinel.jcustos.dx.internal;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import org.slf4j.Logger;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Internal {@link JCustosAuditService} that forwards every
 * {@link #publish(AuditEvent)} call to a primary service and zero or
 * more sibling services. Queries are served by the primary service
 * only.
 *
 * <p>Used by {@link AbstractJCustosBootstrap} when the fluent
 * {@code .audit(...)} configuration mixes a
 * {@code StoreBackedJCustosAuditService} with one or more sink-only
 * services. The core {@code CompositeAuditService} signature
 * {@code (RingBufferAuditSink, AuditSink...)} cannot model that
 * mix; the workaround is documented in Konzept §6.2.
 *
 * <p>A failing primary or sibling never propagates — audit failure must not
 * interrupt the security flow. SL176 (since 00.87.00, CWE-778, CWE-755): each
 * failure is counted and logged on WARN as {@code audit/sink-failure}, naming the
 * failing service class, the event type and the exception class (no event field,
 * no exception message; see {@link SafeAuditPublisher}). Until 00.87.00 both
 * failures were dropped without a trace.
 *
 * @since 00.73.00
 */
final class TeeingJCustosAuditService implements JCustosAuditService, HasLogger {

  private final JCustosAuditService primary;
  private final List<JCustosAuditService> siblings;
  /** SL176: one publisher per target, so the WARN line names the service that failed. */
  private final List<SafeAuditPublisher> publishers;

  TeeingJCustosAuditService(JCustosAuditService primary, JCustosAuditService... siblings) {
    this(null, primary, siblings);
  }

  /**
   * Test seam (SL176): routes the {@code audit/sink-failure} lines through {@code logger};
   * {@code null} uses this class's own logger.
   */
  TeeingJCustosAuditService(Logger logger, JCustosAuditService primary,
                            JCustosAuditService... siblings) {
    this.primary = Objects.requireNonNull(primary, "primary");
    this.siblings = siblings == null
        ? List.of()
        : List.copyOf(Arrays.asList(siblings));
    Logger target = logger != null ? logger : logger();
    List<SafeAuditPublisher> all = new ArrayList<>();
    all.add(new SafeAuditPublisher(this.primary.getClass(), target));
    for (JCustosAuditService sibling : this.siblings) {
      all.add(new SafeAuditPublisher(sibling.getClass(), target));
    }
    this.publishers = List.copyOf(all);
  }

  @Override
  public void publish(AuditEvent event) {
    if (event == null) {
      return;
    }
    publishers.getFirst().publish(primary, event);
    for (int i = 0; i < siblings.size(); i++) {
      publishers.get(i + 1).publish(siblings.get(i), event);
    }
  }

  /** @return publications lost on the primary and all siblings since construction */
  long failures() {
    return publishers.stream().mapToLong(SafeAuditPublisher::failures).sum();
  }

  @Override
  public List<AuditEvent> query(AuditQuery query) {
    Objects.requireNonNull(query, "query");
    return new ArrayList<>(primary.query(query));
  }

  /** Test/diagnostics helper. */
  JCustosAuditService primary() {
    return primary;
  }

  /** Test/diagnostics helper. */
  List<JCustosAuditService> siblings() {
    return siblings;
  }
}
