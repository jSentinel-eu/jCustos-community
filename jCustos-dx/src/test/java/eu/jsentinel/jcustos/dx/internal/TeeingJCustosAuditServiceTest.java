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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL176 (CWE-778, CWE-755): a failing primary or sibling service of the tee neither breaks the
 * caller nor disappears without a trace. Real services - a real {@link RingBufferAuditSink}
 * behind a real {@link CompositeAuditService} - and a hand-written SLF4J logger; no mocking
 * framework.
 */
@DisplayName("TeeingJCustosAuditService - failing services are reported (SL176)")
class TeeingJCustosAuditServiceTest {

  private static final String SECRET_DETAIL = "secret-detail";

  @Test
  @DisplayName("a throwing primary and sibling are logged once each; the healthy sibling keeps the event")
  void failingServicesAreReported() {
    RingBufferAuditSink ring = new RingBufferAuditSink();
    CompositeAuditService healthy = new CompositeAuditService(ring);
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    TeeingJCustosAuditService tee = new TeeingJCustosAuditService(logger,
        new ThrowingPrimary(), new ThrowingSibling(), healthy);
    AuditEvent event = new LoginSucceeded(Instant.parse("2026-12-27T10:00:00Z"), "alice",
        "10.0.0.1", null);

    assertDoesNotThrow(() -> tee.publish(event));

    assertEquals(List.of(event), ring.query(AuditQuery.all()),
        "the healthy sibling still receives the event");
    assertEquals(2, tee.failures());
    assertEquals(2, logger.messages.size(), logger.messages.toString());
    assertTrue(logger.messages.get(0).contains(ThrowingPrimary.class.getSimpleName()),
        logger.messages.get(0));
    assertTrue(logger.messages.get(1).contains(ThrowingSibling.class.getSimpleName()),
        logger.messages.get(1));
    for (String line : logger.messages) {
      assertTrue(line.contains(SafeAuditPublisher.SINK_FAILURE_CODE), line);
      assertTrue(line.contains("LoginSucceeded"), line);
      assertTrue(line.contains(IllegalStateException.class.getName()), line);
      assertFalse(line.contains("alice"), "no event field in the line: " + line);
      assertFalse(line.contains(SECRET_DETAIL), "no exception message in the line: " + line);
    }
  }

  @Test
  @DisplayName("healthy services log nothing")
  void healthyServicesLogNothing() {
    RingBufferAuditSink ring = new RingBufferAuditSink();
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    TeeingJCustosAuditService tee =
        new TeeingJCustosAuditService(logger, new CompositeAuditService(ring));

    tee.publish(new LoginSucceeded(Instant.parse("2026-12-27T10:00:00Z"), "bob", null, null));

    assertEquals(0, tee.failures());
    assertTrue(logger.messages.isEmpty(), logger.messages.toString());
    assertEquals(1, ring.query(AuditQuery.all()).size());
  }

  /** A real audit service whose backend refuses every write. */
  private static class ThrowingPrimary implements JCustosAuditService {
    @Override
    public void publish(AuditEvent event) {
      throw new IllegalStateException(SECRET_DETAIL);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.of();
    }
  }

  /** A second failing service, told apart from the primary by its class. */
  private static final class ThrowingSibling extends ThrowingPrimary {
  }
}
