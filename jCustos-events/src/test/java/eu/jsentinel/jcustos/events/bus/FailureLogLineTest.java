package eu.jsentinel.jcustos.events.bus;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.StdErrCapture;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.types.EventBusSelfObservabilityEvent;
import eu.jsentinel.jcustos.events.types.ListenerFailedEvent;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER58 (CWE-117): the bus logs the text of a listener's or a tap's exception,
 * and that text may quote attacker-influenced input. Each WARN line must stay
 * one line. Real bus, real pipeline, real throwing listeners — no mocks.
 */
@DisplayName("DefaultJCustosEventBus — failure WARN lines stay one line (ER58)")
class FailureLogLineTest {

  private static final String SCRUBBED_FAILURE =
      "IllegalStateException: boom a??FORGED level=INFO";

  private static DefaultJCustosEventBus bus() {
    return new DefaultJCustosEventBus(new BusFixtures().publishPipeline(), null,
        ListenerErrorStrategy.ISOLATE_AND_CONTINUE, Runnable::run, () -> BusFixtures.T0);
  }

  private static IllegalStateException hostileFailure() {
    return new IllegalStateException("boom " + StdErrCapture.HOSTILE);
  }

  @Test
  @DisplayName("a throwing listener is logged on one line")
  void listenerFailure() {
    DefaultJCustosEventBus bus = bus();
    bus.subscribe(LoginSucceededEvent.class, event -> {
      throw hostileFailure();
    });

    String output = StdErrCapture.capture(() -> bus.publish(BusFixtures.event()));

    String line = StdErrCapture.assertOneSafeLine(output, "events/listener-failed");
    assertTrue(line.contains(SCRUBBED_FAILURE), line);
  }

  @Test
  @DisplayName("a throwing observability listener is logged on one line")
  void observabilityListenerFailure() {
    DefaultJCustosEventBus bus = bus();
    bus.subscribe(EventBusSelfObservabilityEvent.class, event -> {
      throw hostileFailure();
    });
    ListenerFailedEvent event = new ListenerFailedEvent(EventMetadata.create(TenantId.DEFAULT,
        JCustosEvent.SYSTEM_SUBJECT, BusFixtures.T0, JCustosEventSeverity.ERROR),
        "some.Listener", "IllegalStateException");

    String output = StdErrCapture.capture(() -> bus.publishObservability(event));

    String line = StdErrCapture.assertOneSafeLine(output,
        "events/observability-listener-failed");
    assertTrue(line.contains(SCRUBBED_FAILURE), line);
  }

  @Test
  @DisplayName("a throwing envelope publisher is logged on one line")
  void envelopePublisherFailure() {
    DefaultJCustosEventBus bus = bus();
    bus.subscribeEnvelope(envelope -> {
      throw hostileFailure();
    });

    String output = StdErrCapture.capture(() -> bus.publish(BusFixtures.event()));

    String line = StdErrCapture.assertOneSafeLine(output, "events/envelope-publisher-failed");
    assertTrue(line.contains(SCRUBBED_FAILURE), line);
  }
}
