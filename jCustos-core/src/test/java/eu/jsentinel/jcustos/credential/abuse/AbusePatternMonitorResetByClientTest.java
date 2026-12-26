/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential.abuse;

import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static com.svenruppert.dependencies.core.net.HttpStatus.ACCEPTED;
import static com.svenruppert.dependencies.core.net.HttpStatus.TOO_MANY_REQUESTS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL049 (CWE-778, CWE-693): {@link AbusePatternMonitor} raises {@link AbusePattern#RESET_ABUSE}
 * for one client that requests resets for many distinct usernames, as the class description,
 * {@link AbusePattern#RESET_ABUSE} and the playbook {@code reset-abuse.md} promise. Until
 * 00.87.00 it counted per username only: a client that asked once for each of many accounts
 * raised no signal. Real monitor, a collecting sink, fixed instants; the integration test runs a
 * reset endpoint on a JDK {@link HttpServer} on loopback with the real abuse detection; no mocks.
 */
@DisplayName("SL049 - AbusePatternMonitor detects reset abuse per client")
class AbusePatternMonitorResetByClientTest {

  private static final Instant T0 = Instant.parse("2026-12-26T09:00:00Z");
  private static final int PER_CLIENT =
      AbusePatternMonitor.Config.DEFAULT_RESET_ABUSE_DISTINCT_USERS_PER_CLIENT;

  private static AbuseAttemptContext reset(Optional<String> user, String ip, Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST, user, Optional.of(ip),
        TenantId.DEFAULT, at);
  }

  private static AbuseAttemptContext reset(String user, String ip, Instant at) {
    return reset(Optional.of(user), ip, at);
  }

  private static List<AbusePatternSignal> resetSignals(List<AbusePatternSignal> signals) {
    return signals.stream().filter(s -> s.pattern() == AbusePattern.RESET_ABUSE).toList();
  }

  @Test
  @DisplayName("ten requests from 127.0.0.1 for u0 to u9: exactly one RESET_ABUSE with distinctTargets 10")
  void oneClientManyAccounts() {
    List<AbusePatternSignal> signals = new ArrayList<>();
    AbusePatternMonitor monitor = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add);
    for (int i = 0; i < 10; i++) {
      monitor.observe(reset("u" + i, "127.0.0.1", T0), AttemptOutcome.SUCCESS);
    }

    List<AbusePatternSignal> reset = resetSignals(signals);
    assertEquals(1, reset.size(), reset.toString());
    assertEquals(10, reset.getFirst().distinctTargets());
    assertEquals(10, reset.getFirst().attempts());
    assertEquals(Duration.ofHours(1), reset.getFirst().windowSize());
  }

  @Test
  @DisplayName("the same ten requests from ten loopback addresses raise no client signal")
  void tenClientsNoSignal() {
    List<AbusePatternSignal> signals = new ArrayList<>();
    AbusePatternMonitor monitor = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add);
    for (int i = 0; i < 10; i++) {
      monitor.observe(reset("u" + i, "127.0.0." + (i + 1), T0), AttemptOutcome.SUCCESS);
    }
    assertTrue(signals.isEmpty(), signals.toString());
    assertEquals(10, monitor.trackedResetClients());
  }

  @Test
  @DisplayName("IPv6 sources rotated within one /64 count as one client")
  void ipv6PrefixIsOneClient() {
    List<AbusePatternSignal> signals = new ArrayList<>();
    AbusePatternMonitor monitor = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add);
    for (int i = 0; i < 10; i++) {
      monitor.observe(reset("u" + i, "2001:db8:0:1::" + Integer.toHexString(i + 1), T0),
          AttemptOutcome.SUCCESS);
    }
    assertEquals(1, resetSignals(signals).size(), signals.toString());
    assertEquals(1, monitor.trackedResetClients());
  }

  @Test
  @DisplayName("five requests for alice from one client: one signal with distinctTargets 1, as before")
  void perUsernameSignalUnchanged() {
    List<AbusePatternSignal> signals = new ArrayList<>();
    AbusePatternMonitor monitor = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add);
    for (int i = 0; i < 5; i++) {
      monitor.observe(reset("alice", "127.0.0.1", T0.plusSeconds(i * 60L)),
          AttemptOutcome.SUCCESS);
    }
    List<AbusePatternSignal> reset = resetSignals(signals);
    assertEquals(1, reset.size(), reset.toString());
    assertEquals(1, reset.getFirst().distinctTargets());
    assertEquals(5, reset.getFirst().attempts());
  }

  @Test
  @DisplayName("threshold 0 disables the client detector; without it, requests without a user name count per client")
  void disabledAndAnonymous() {
    AbusePatternMonitor.Config off = new AbusePatternMonitor.Config(
        8, Duration.ofMinutes(5), 5, Duration.ofMinutes(15), 5, Duration.ofHours(1),
        0, Duration.ofHours(1));
    List<AbusePatternSignal> silent = new ArrayList<>();
    AbusePatternMonitor disabled = new AbusePatternMonitor(off, silent::add);
    for (int i = 0; i < 10; i++) {
      disabled.observe(reset("u" + i, "127.0.0.1", T0), AttemptOutcome.SUCCESS);
    }
    assertTrue(silent.isEmpty(), silent.toString());
    assertEquals(0, disabled.trackedResetClients());

    List<AbusePatternSignal> signals = new ArrayList<>();
    AbusePatternMonitor monitor = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add);
    for (int i = 0; i < 9; i++) {
      monitor.observe(reset(Optional.empty(), "127.0.0.1", T0), AttemptOutcome.SUCCESS);
    }
    assertTrue(signals.isEmpty(), "nine requests stay below the threshold: " + signals);
    monitor.observe(reset("named", "127.0.0.1", T0), AttemptOutcome.SUCCESS);
    List<AbusePatternSignal> reset = resetSignals(signals);
    assertEquals(1, reset.size(), "nine anonymous requests and one named one: " + reset);
    assertEquals(10, reset.getFirst().distinctTargets());
  }

  @Test
  @DisplayName("the window of the client detector expires its requests")
  void windowExpires() {
    List<AbusePatternSignal> signals = new ArrayList<>();
    AbusePatternMonitor monitor = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add);
    for (int i = 0; i < 5; i++) {
      monitor.observe(reset("u" + i, "127.0.0.1", T0), AttemptOutcome.SUCCESS);
    }
    Instant later = T0.plus(Duration.ofHours(2));
    for (int i = 5; i < 14; i++) {
      monitor.observe(reset("u" + i, "127.0.0.1", later), AttemptOutcome.SUCCESS);
    }
    assertTrue(signals.isEmpty(), "only nine distinct users inside the window: " + signals);
    monitor.purgeIdle(later);
    assertEquals(1, monitor.trackedResetClients(), "the client is still active");
    monitor.purgeIdle(later.plus(Duration.ofHours(2)));
    assertEquals(0, monitor.trackedResetClients());
  }

  @Test
  @DisplayName("with maxTrackedKeys 2, three client addresses leave two in the client table")
  void clientTableIsBounded() {
    AbusePatternMonitor monitor = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), s -> { }, 2);
    monitor.observe(reset("a", "198.51.100.1", T0), AttemptOutcome.SUCCESS);
    monitor.observe(reset("b", "198.51.100.2", T0), AttemptOutcome.SUCCESS);
    monitor.observe(reset("c", "198.51.100.3", T0), AttemptOutcome.SUCCESS);
    assertEquals(2, monitor.trackedResetClients());
    assertTrue(monitor.arrivalOrderSizes().stream().allMatch(size -> size <= 2),
        monitor.arrivalOrderSizes().toString());
  }

  @Test
  @DisplayName("Config: the six-component constructor enables the client detector with its defaults; negative thresholds and a null window are refused")
  void configDefaults() {
    AbusePatternMonitor.Config legacy = new AbusePatternMonitor.Config(
        8, Duration.ofMinutes(5), 5, Duration.ofMinutes(15), 5, Duration.ofHours(1));
    assertEquals(PER_CLIENT, legacy.resetAbuseDistinctUsersPerClient());
    assertEquals(AbusePatternMonitor.Config.DEFAULT_RESET_ABUSE_CLIENT_WINDOW,
        legacy.resetAbuseClientWindow());
    assertEquals(legacy, AbusePatternMonitor.Config.defaults());
    assertThrows(IllegalArgumentException.class, () -> new AbusePatternMonitor.Config(
        8, Duration.ofMinutes(5), 5, Duration.ofMinutes(15), 5, Duration.ofHours(1),
        -1, Duration.ofHours(1)));
    assertThrows(NullPointerException.class, () -> new AbusePatternMonitor.Config(
        8, Duration.ofMinutes(5), 5, Duration.ofMinutes(15), 5, Duration.ofHours(1),
        10, null));
  }

  @Test
  @DisplayName("over HTTP: ten reset requests for ten names from one loopback client raise the signal before the address throttle reacts")
  void loopbackResetEndpoint() throws IOException, InterruptedException {
    CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
    InMemoryAbuseDetectionService abuse =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit);
    List<AbusePatternSignal> signals = new CopyOnWriteArrayList<>();
    AbusePatternMonitor monitor =
        new AbusePatternMonitor(AbusePatternMonitor.Config.defaults(), signals::add);
    List<AbuseDecision> decisions = new CopyOnWriteArrayList<>();
    List<Integer> signalledAt = new CopyOnWriteArrayList<>();
    AtomicInteger seen = new AtomicInteger();
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/reset", exchange -> {
      try (exchange) {
        int request = seen.incrementAndGet();
        String user = exchange.getRequestURI().getQuery().substring("user=".length());
        AbuseAttemptContext context = reset(user,
            exchange.getRemoteAddress().getAddress().getHostAddress(),
            T0.plusSeconds(request));
        AbuseDecision decision = abuse.admit(context);
        decisions.add(decision);
        if (decision instanceof AbuseDecision.Block) {
          exchange.sendResponseHeaders(TOO_MANY_REQUESTS.code(), -1);
          return;
        }
        if (!monitor.observe(context, AttemptOutcome.SUCCESS).isEmpty()) {
          signalledAt.add(request);
        }
        abuse.complete(context, AttemptOutcome.SUCCESS);
        exchange.sendResponseHeaders(ACCEPTED.code(), -1);
      }
    });
    server.start();
    try (HttpClient http = HttpClient.newHttpClient()) {
      for (int i = 0; i < 10; i++) {
        HttpResponse<Void> response = http.send(HttpRequest.newBuilder(URI.create(
                "http://127.0.0.1:" + server.getAddress().getPort() + "/reset?user=u" + i))
                .POST(HttpRequest.BodyPublishers.noBody()).build(),
            HttpResponse.BodyHandlers.discarding());
        assertEquals(ACCEPTED.code(), response.statusCode(), "request " + (i + 1));
      }
    } finally {
      server.stop(0);
    }

    assertEquals(List.of(10), signalledAt, "the tenth request raises the client signal");
    assertEquals(10, resetSignals(signals).getFirst().distinctTargets());
    for (AbuseDecision decision : decisions) {
      assertSame(AbuseDecision.Allow.INSTANCE, decision,
          "the address throttle has not reacted yet: " + decisions);
    }
    assertInstanceOf(AbuseDecision.Delay.class, abuse.evaluate(
            reset("u10", "127.0.0.1", T0.plusSeconds(11))),
        "the eleventh request would be delayed by the address throttle");
  }
}
