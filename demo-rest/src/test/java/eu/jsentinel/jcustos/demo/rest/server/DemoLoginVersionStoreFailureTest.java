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
package eu.jsentinel.jcustos.demo.rest.server;

import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.rest.domain.DemoDocumentStore;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRole;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStore;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF06 (CWE-367, CWE-613, CWE-772): the login reads the token's security-version snapshot
 * after it has reserved the attempt, admitted it with abuse detection and entered the
 * credential-check gate. A version store that throws at that point - a closed or failing
 * persistent store - must not leak the gate permit: with one permit, a single leaked
 * permit would defer every later login with {@code 429}, even after the store recovered.
 * The failure is closed out like any other failed check (XR09-6): {@code 401}, counted and
 * audited as a failed attempt, the permit released.
 * <p>
 * Real {@link DemoHandlers}, the real {@link InMemoryLoginAttemptPolicy} with a bounded gate
 * and the real {@link InMemoryJCustosVersionStore} behind a JDK dynamic proxy that throws from
 * {@code current} while the test says so. No mocks.
 */
@DisplayName("RF06 — a version store that fails during the login releases the credential-check permit")
class DemoLoginVersionStoreFailureTest {

  private static final String CLIENT = "203.0.113.61";
  private static final String USER = "rf06-store-user";
  private static final String PASSWORD = "correct horse rf06";

  private final AtomicBoolean failing = new AtomicBoolean();

  @BeforeEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a throwing snapshot is a counted 401 and frees the only permit: the login after recovery is 200")
  void throwingSnapshotReleasesThePermit() {
    DemoUserStore users = new DemoUserStore(PasswordHashingServices.defaults());
    users.create(USER, PASSWORD, "RF06 Store User", DemoRole.ROLE_VIEWER);
    InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy(
        LoginAttemptLimits.defaults()
            .withMaxConcurrentCredentialChecks(1)
            .withGateWait(Duration.ofMillis(50))
            .withGateRetryAfter(Duration.ofSeconds(1)),
        Clock.systemUTC(), null);
    DemoHandlers handlers = handlers(users, policy, failingWhenAsked(
        new InMemoryJCustosVersionStore()));

    failing.set(true);
    assertEquals(UNAUTHORIZED.code(), login(handlers, PASSWORD).status(),
        "a failing version store is answered like a failed check");
    assertEquals(0, policy.credentialCheckGate().inUse(), "the permit was released");
    assertTrue(JCustosServiceResolver.securityAuditService().query(AuditQuery.all()).stream()
            .anyMatch(e -> e instanceof LoginFailed failed
                && DemoHandlers.CHECK_FAILED_REASON.equals(failed.reason())),
        "the failure is counted and audited as a failed check");

    failing.set(false);
    assertEquals(OK.code(), login(handlers, PASSWORD).status(),
        "the store recovered: the only permit is free again, the login succeeds");
    assertEquals(0, policy.credentialCheckGate().inUse());
  }

  private JCustosVersionStore failingWhenAsked(JCustosVersionStore delegate) {
    return (JCustosVersionStore) Proxy.newProxyInstance(
        JCustosVersionStore.class.getClassLoader(), new Class<?>[]{JCustosVersionStore.class},
        (proxy, method, args) -> {
          if ("current".equals(method.getName()) && failing.get()) {
            throw new IllegalStateException("the version store is closed");
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }

  private static DemoHandlers handlers(DemoUserStore users, InMemoryLoginAttemptPolicy policy,
                                       JCustosVersionStore versions) {
    DemoTokenStore tokens = new DemoTokenStore();
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());
    return new DemoHandlers(users, tokens, new DemoDocumentStore(), new DemoOperationRegistry(),
        resolver, policy, versions, null, null);
  }

  private static DemoHttpResponse login(DemoHandlers handlers, String password) {
    DemoHttpRequest request = new DemoHttpRequest("POST", "/api/login", Map.of(), Map.of(),
        "{\"username\":\"" + USER + "\",\"password\":\"" + password + "\"}", CLIENT);
    DemoHttpResponse response = new DemoHttpResponse();
    handlers.login(request, response);
    return response;
  }
}
