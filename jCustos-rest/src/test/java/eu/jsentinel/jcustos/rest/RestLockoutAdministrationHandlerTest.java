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
package eu.jsentinel.jcustos.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.UnlockError;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB07 (CWE-645): the protocol of {@link RestLockoutAdministrationHandler} against a real
 * {@link StoreBackedLoginAttemptPolicy} of tenant {@code acme} - the error mapping, the tenant
 * filter of the listing and the permission the class carries. The HTTP path through
 * {@code RestSecurity.bootstrap()} is {@code RestLockoutAdministrationHttpTest} in
 * {@code jCustos-dx-rest}.
 */
@DisplayName("SB07 - RestLockoutAdministrationHandler: protocol and error mapping")
class RestLockoutAdministrationHandlerTest {

  private static final Instant T0 = Instant.parse("2026-12-08T09:00:00Z");
  private static final TenantId ACME = TenantId.of("acme");

  private final StoreBackedLoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(
      new InMemoryLoginAttemptStore(), LoginAttemptLimits.defaults(), ACME,
      Clock.fixed(T0, ZoneOffset.UTC), SubjectKeyCanonicalizer.defaults(),
      NoopJCustosAuditService.INSTANCE);
  // SC013: the operator console over every tenant - the protocol of the tenant parameter; the
  // tenant scope is RestLockoutAdministrationTenantScopeTest
  private final RestLockoutAdministrationHandler handler = RestLockoutAdministrationHandler.allTenants(
      policy, request -> Optional.of(new JCustosSubject("operator", "Operator", Set.of(), Set.of())));

  private void lock(String user) {
    for (int i = 0; i < LoginAttemptLimits.defaults().perAccount().failureThreshold(); i++) {
      LoginAttemptContext guess = new LoginAttemptContext(user, "198.51.100." + (i + 1), null, T0);
      policy.beforeAttempt(guess);
      policy.recordFailure(guess);
    }
  }

  private Recorded call(String method, Map<String, String> query) {
    Recorded response = new Recorded();
    handler.handle(new Request(method, query), response);
    return response;
  }

  @Test
  @DisplayName("the class carries @RequiresPermission(admin:lockouts) for the filter")
  void classCarriesThePermission() {
    RequiresPermission permission =
        RestLockoutAdministrationHandler.class.getAnnotation(RequiresPermission.class);
    assertArrayEquals(new String[] {LoginAttemptAdministration.PERMISSION}, permission.value());
  }

  @Test
  @DisplayName("a foreign tenant is 404 and lifts nothing; the own tenant is 200")
  void foreignTenantIsNotFound() {
    lock("admin");

    Recorded foreign = call("POST", Map.of("user", "admin", "tenant", "globex"));
    assertEquals(HttpStatus.NOT_FOUND.code(), foreign.status);
    assertTrue(foreign.body.contains("\"code\":\"lockout/foreign-tenant\""), foreign.body);
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.peek(new LoginAttemptContext("admin", "192.0.2.10", null, T0)));

    Recorded own = call("POST", Map.of("user", "admin", "tenant", "acme"));
    assertEquals(HttpStatus.OK.code(), own.status, own.body);
    assertTrue(own.body.startsWith("{\"tenant\":\"acme\",\"userName\":\"admin\""), own.body);
    assertEquals(LoginAttemptDecision.allowed(),
        policy.peek(new LoginAttemptContext("admin", "192.0.2.10", null, T0)));
  }

  @Test
  @DisplayName("GET filters by the tenant asked for; a blank tenant is 400")
  void listingFiltersByTenant() {
    lock("admin");

    assertTrue(call("GET", Map.of("tenant", "acme")).body.contains("\"userName\":\"admin\""));
    assertEquals("[]", call("GET", Map.of("tenant", "globex")).body);
    assertEquals(HttpStatus.BAD_REQUEST.code(), call("GET", Map.of("tenant", " ")).status);
    assertEquals("[]", call("GET", Map.of("user", "bob")).body);
    assertTrue(call("GET", Map.of("user", "ADMIN", "tenant", "acme")).body
        .contains("\"lockedUntil\":\"2026-12-08T09:15:00Z\""), "lockoutOf canonicalises");
  }

  @Test
  @DisplayName("every UnlockError maps onto its status")
  void errorMapping() {
    assertEquals(HttpStatus.BAD_REQUEST,
        RestLockoutAdministrationHandler.statusOf(new UnlockError.InvalidTarget("m")));
    assertEquals(HttpStatus.NOT_FOUND,
        RestLockoutAdministrationHandler.statusOf(new UnlockError.ForeignTenant("m")));
    assertEquals(HttpStatus.UNAUTHORIZED,
        RestLockoutAdministrationHandler.statusOf(new UnlockError.MissingActor("m")));
    assertEquals(HttpStatus.SERVICE_UNAVAILABLE,
        RestLockoutAdministrationHandler.statusOf(new UnlockError.StoreFailed("m")));
  }

  @Test
  @DisplayName("without a resolvable subject the unlock is 401 lockout/missing-actor")
  void unattributedUnlockIsRefused() {
    lock("admin");
    RestLockoutAdministrationHandler anonymous =
        new RestLockoutAdministrationHandler(policy, request -> Optional.empty());
    Recorded response = new Recorded();

    anonymous.handle(new Request("POST", Map.of("user", "admin")), response);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.status);
    assertTrue(response.body.contains("\"code\":\"lockout/missing-actor\""), response.body);
  }

  @Test
  @DisplayName("JSON escaping covers quotes, backslashes, control and markup characters")
  void escaping() {
    StringBuilder json = new StringBuilder();
    RestLockoutAdministrationHandler.escape(json, "a\"b\\c\n<&>' \u0001");
    assertEquals("a\\\"b\\\\c\\n\\u003c\\u0026\\u003e\\u0027\\u2028\\u0001", json.toString());
  }

  @Test
  @DisplayName("null arguments are refused")
  void nullArguments() {
    assertThrows(NullPointerException.class,
        () -> new RestLockoutAdministrationHandler(null, request -> Optional.empty()));
    assertThrows(NullPointerException.class,
        () -> new RestLockoutAdministrationHandler(policy, null));
    assertThrows(NullPointerException.class, () -> handler.guardedBy(null));
  }

  private record Request(String method, Map<String, String> queryParameters)
      implements RestRequest {
    @Override
    public String path() {
      return "/admin/lockouts";
    }

    @Override
    public Map<String, String> headers() {
      return Map.of();
    }
  }

  private static final class Recorded implements RestResponse {
    private int status = HttpStatus.OK.code();
    private String body = "";
    private final Map<String, String> headers = new LinkedHashMap<>();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String value) {
      this.body = value;
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }
  }
}
