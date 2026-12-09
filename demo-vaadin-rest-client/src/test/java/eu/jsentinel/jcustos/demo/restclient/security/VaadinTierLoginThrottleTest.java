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
package eu.jsentinel.jcustos.demo.restclient.security;

import com.sun.net.httpserver.HttpServer;
import com.vaadin.flow.internal.CurrentInstance;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendConfig;
import eu.jsentinel.jcustos.demo.restclient.backend.Credentials;
import eu.jsentinel.jcustos.demo.restclient.backend.HttpDemoBackendClient;
import eu.jsentinel.jcustos.demo.restclient.backend.LoginResult;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ServiceLoader;
import java.util.concurrent.atomic.AtomicInteger;

import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB34 (CWE-307, CWE-645): the Vaadin tier throttles per browser address itself, so one
 * browser spraying sign-ins with changing user names is locked after
 * {@value DemoPolicyInitListener#ADDRESS_FAILURE_THRESHOLD} failures in a row. This is a brake,
 * not a bound below the backend's block threshold - the count restarts after each lockout -
 * so the shared backend counter is closed only by the backend trusting the tier's
 * {@code X-Forwarded-For} (see {@code BackendClientAddressForwardingTest}). Before the fix
 * the module registered {@code InMemoryLoginAttemptPolicy} through {@code META-INF/services},
 * whose no-argument constructor has no address counter: every attempt reached the backend.
 * <p>
 * The protocol below is the one the library {@code LoginView} runs around
 * {@code checkCredentials}; a JDK {@link HttpServer} on loopback stands in for the backend and
 * counts the sign-in requests that reach it.
 */
@DisplayName("SB34 — the Vaadin tier locks a spraying browser address")
class VaadinTierLoginThrottleTest {

  private static final String SPRAYER = "203.0.113.7";

  private final AtomicInteger backendLogins = new AtomicInteger();
  private HttpServer backend;
  private HttpDemoBackendClient client;

  @BeforeEach
  void startBackend() throws IOException {
    backend = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    backend.createContext(DemoEndpoints.LOGIN, exchange -> {
      backendLogins.incrementAndGet();
      exchange.getRequestBody().readAllBytes();
      exchange.sendResponseHeaders(UNAUTHORIZED.code(), -1);
      exchange.close();
    });
    backend.start();
    client = new HttpDemoBackendClient(new BackendConfig(
        "http://127.0.0.1:" + backend.getAddress().getPort(),
        Duration.ofSeconds(2), Duration.ofSeconds(5)));
  }

  @AfterEach
  void stopBackend() {
    backend.stop(0);
  }

  /**
   * The bootstrap installs authentication, authorisation, policies, propagation and more into
   * JVM-wide registries; wipe them before and after so nothing leaks into or out of this class.
   */
  @BeforeEach
  @AfterEach
  void resetSecurity() {
    CurrentInstance.clearAll();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    LoginListeners.reset();
    VaadinRouteContext.reset();
    SessionManagementContext.reset();
  }

  @Test
  @DisplayName("30 failures with changing names lock the address before the 31st backend call")
  void sprayingStopsAtTheAddressThreshold() {
    LoginAttemptPolicy policy = DemoPolicyInitListener.newLoginAttemptPolicy();

    int attempts = 0;
    LoginAttemptDecision decision;
    while (true) {
      decision = signIn(policy, "sprayed-" + attempts, SPRAYER);
      if (decision instanceof LoginAttemptDecision.LockedOut) break;
      attempts++;
      assertTrue(attempts <= DemoPolicyInitListener.ADDRESS_FAILURE_THRESHOLD,
          "the address must be locked after " + DemoPolicyInitListener.ADDRESS_FAILURE_THRESHOLD
              + " failures");
    }

    assertEquals(DemoPolicyInitListener.ADDRESS_FAILURE_THRESHOLD, attempts);
    assertEquals(DemoPolicyInitListener.ADDRESS_FAILURE_THRESHOLD, backendLogins.get(),
        "a locked-out attempt never reaches the backend");
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        signIn(policy, "someone-else", "198.51.100.9"),
        "another browser is not locked by the sprayer");
  }

  @Test
  @DisplayName("the module registers no LoginAttemptPolicy; the bootstrap installs the address-limited one")
  void bootstrapInstallsTheAddressLimitedPolicy() {
    assertTrue(ServiceLoader.load(LoginAttemptPolicy.class).findFirst().isEmpty(),
        "META-INF/services must not register a LoginAttemptPolicy: its no-argument "
            + "constructor carries no address counter");

    // the bootstrap that serviceInit runs, without its once-per-JVM guard; resetSecurity() wipes
    // everything it installs before and after
    JCustosRuntime runtime = DemoPolicyInitListener.installSecurity();

    LoginAttemptPolicy installed = JCustosServiceResolver.loginAttemptPolicy();
    InMemoryLoginAttemptPolicy inMemory =
        assertInstanceOf(InMemoryLoginAttemptPolicy.class, installed);
    LoginAttemptLimits limits = inMemory.limits();
    LoginAttemptLimits.AddressLimit address = limits.perAddress().orElseThrow(
        () -> new AssertionError("the installed policy has no address counter"));
    assertEquals(DemoPolicyInitListener.ADDRESS_FAILURE_THRESHOLD, address.failureThreshold());
    assertEquals(Duration.ofMinutes(15), address.window());
    assertEquals(DemoPolicyInitListener.MAX_CONCURRENT_CREDENTIAL_CHECKS,
        limits.maxConcurrentCredentialChecks());
    // without a registered resolver the listener confirms the connection peer explicitly, so
    // the bootstrap reports no address counter without a resolver
    assertTrue(runtime.services().stream().anyMatch(service ->
            service.spi() == ClientAddressResolver.class
                && "bootstrap-explicit".equals(service.source())),
        "the listener passes .clientAddress(...) when no resolver is registered");
    assertTrue(runtime.warnings().stream().noneMatch(warning ->
            "bruteforce/address-limit-without-resolver".equals(warning.code())),
        "the address counter has a resolver");
  }

  /** One sign-in as the library {@code LoginView} runs it; the password is always wrong. */
  private LoginAttemptDecision signIn(LoginAttemptPolicy policy, String username, String address) {
    LoginAttemptContext attempt = LoginAttemptContext.now(username, address, null);
    CredentialCheckGate gate = policy.credentialCheckGate();
    LoginAttemptDecision decision = policy.beforeAttempt(attempt);
    if (decision instanceof LoginAttemptDecision.LockedOut) {
      return decision;
    }
    switch (gate.enter()) {
      case CredentialCheckGate.Admission.Deferred deferred -> {
        policy.abandonAttempt(attempt);
        throw new AssertionError("a sequential sign-in is never deferred");
      }
      case CredentialCheckGate.Admission.Entered permit -> {
        try {
          LoginResult result = client.login(new Credentials(username, "wrong"), address);
          assertInstanceOf(LoginResult.InvalidCredentials.class, result);
        } finally {
          permit.close();
        }
      }
    }
    policy.recordFailure(attempt);
    return decision;
  }
}
