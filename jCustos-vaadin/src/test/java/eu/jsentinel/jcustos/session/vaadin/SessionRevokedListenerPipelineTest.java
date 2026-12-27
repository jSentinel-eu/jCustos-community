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
package eu.jsentinel.jcustos.session.vaadin;

import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.bus.DefaultJCustosEventBus;
import eu.jsentinel.jcustos.events.bus.JCustosEventBus;
import eu.jsentinel.jcustos.events.bus.PublishPipeline;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.keys.InMemoryKeyManagement;
import eu.jsentinel.jcustos.events.producer.AllowListProducerPolicy;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.types.SessionRevokedEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.Exchange;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL166 (CWE-613): jCustos ships no component that ends a session on a
 * {@link SessionRevokedEvent}; the event-bus guide documents the listener a
 * Vaadin host registers instead (section 3, "Ending revoked sessions is the
 * host's job"). This test subscribes that listener, as the guide prints it, on
 * a real {@link DefaultJCustosEventBus} and lets it end a real Vaadin session
 * through the real {@link VaadinSessionRevocation} - the session is driven
 * through {@code VaadinService.handleRequest} by {@link RequestPipeline}. Real
 * Ed25519 keys and pipelines; no mocks.
 */
@DisplayName("SL166 — the documented SessionRevokedEvent listener ends the session")
class SessionRevokedListenerPipelineTest {

  private static final EventProducerId PRODUCER = EventProducerId.of("vaadin-node-1");
  private static final Instant T0 = Instant.parse("2026-12-27T10:00:00Z");

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final VaadinSessionSubjectStore subjects = new VaadinSessionSubjectStore();

  private RequestPipeline pipeline;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession bobSession;
  private UserView view;
  private JCustosEventBus bus;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    SubjectStores.reset();
    VaadinSessionRevocation.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    SubjectStores.setSubjectStore(subjects);
    UserView.ACTIONS.set(0);

    pipeline = RequestPipeline.start(Clock.systemUTC(), UserView.class);
    bobSession = pipeline.session();
    view = pipeline.navigate(UserView.class);
    subjects.setCurrentSubject("bob", String.class);

    bus = new DefaultJCustosEventBus(new PublishPipeline(
        new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(), KeyId.of(PRODUCER.value())),
        new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
        PayloadHashAlgorithm.SHA_256, PRODUCER, new InMemorySequenceStore(),
        new InMemoryReplayStore(),
        AllowListProducerPolicy.builder().allow(PRODUCER, SessionRevokedEvent.TYPE).build(),
        Duration.ofMinutes(5), () -> T0));
    subscribeTheDocumentedListener(bus);
    audit.clear();
  }

  @AfterEach
  void stop() {
    try {
      pipeline.close();
    } finally {
      JCustosServiceResolver.resetAll();
      LoginListeners.reset();
      SubjectStores.reset();
      VaadinSessionRevocation.reset();
    }
  }

  /** The listener of the event-bus guide, section 3, character for character. */
  private static void subscribeTheDocumentedListener(JCustosEventBus bus) {
    bus.subscribe(eu.jsentinel.jcustos.events.types.SessionRevokedEvent.class, e -> {
      if (e.sessionId() != null) {
        eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation.terminate(
            eu.jsentinel.jcustos.session.SessionId.of(e.sessionId()), null);
      }
    });
  }

  private static SessionRevokedEvent revoked(String sessionId) {
    return new SessionRevokedEvent(EventMetadata.create(TenantId.DEFAULT, SubjectId.of("bob"),
        T0, JCustosEventSeverity.WARNING), sessionId, "admin-revoked");
  }

  @Test
  @DisplayName("a published SessionRevokedEvent ends the live session it names; the next RPC is refused")
  void documentedListenerEndsTheSession() {
    assertFalse(pipeline.fire(view, "work").sessionExpired());
    assertEquals(1, UserView.ACTIONS.get());
    String liveId = pipeline.httpSessionId();
    SessionRevokedEvent event = revoked(liveId);
    assertEquals(SessionRef.of(liveId), event.sessionId(), "the event carries the reference only");

    // the revocation arrives on another thread than the user's request
    pipeline.releaseLock();
    bus.publish(event);
    pipeline.reacquireLock();

    assertNotEquals(VaadinSessionState.OPEN, bobSession.getState(),
        "the documented listener must end the session");
    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(SessionRef.of(liveId), invalidated.sessionId(),
        "the audit carries the reference, never the session id");
    Exchange refused = pipeline.fire(view, "work");
    assertTrue(refused.sessionExpired(), refused.body());
    assertEquals(1, UserView.ACTIONS.get(), "the revoked user's RPC must not run");
  }

  @Test
  @DisplayName("an event for a reference no live session carries ends nothing")
  void unknownReferenceEndsNothing() {
    pipeline.releaseLock();
    bus.publish(revoked("some-other-session"));
    pipeline.reacquireLock();

    assertEquals(VaadinSessionState.OPEN, bobSession.getState());
    assertTrue(audit.events().stream().noneMatch(SessionInvalidated.class::isInstance));
    assertFalse(pipeline.fire(view, "work").sessionExpired());
    assertEquals(1, UserView.ACTIONS.get());
  }

  @Test
  @DisplayName("an event without a session ends nothing")
  void eventWithoutSessionEndsNothing() {
    pipeline.releaseLock();
    bus.publish(revoked(null));
    pipeline.reacquireLock();

    assertEquals(VaadinSessionState.OPEN, bobSession.getState());
    assertFalse(pipeline.fire(view, "work").sessionExpired());
    assertEquals(1, UserView.ACTIONS.get());
  }

  @Route("sl166-user")
  public static class UserView extends Div {
    static final AtomicInteger ACTIONS = new AtomicInteger();

    public UserView() {
      getElement().addEventListener("work", event -> ACTIONS.incrementAndGet());
    }
  }
}
