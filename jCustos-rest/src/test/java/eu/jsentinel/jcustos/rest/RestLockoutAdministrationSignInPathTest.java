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
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S3 (WebAuthn-6, Architecture 7.2 of 00.86.00): the {@code path} parameter of
 * {@link RestLockoutAdministrationHandler} over the combined administration of
 * {@link SignInPathPolicies} - listing and lifting one path, every path, and the fields that name
 * the paths. Real policies; no mocks.
 */
@DisplayName("S3 - RestLockoutAdministrationHandler: the path parameter")
class RestLockoutAdministrationSignInPathTest {

  private static final Instant T0 = Instant.parse("2026-12-13T09:00:00Z");
  private static final Clock CLOCK = Clock.fixed(T0, ZoneOffset.UTC);
  private static final int THRESHOLD = LoginAttemptConfiguration.defaults().failureThreshold();

  private final SignInPathPolicies policies = SignInPathPolicies.builder(
          new InMemoryLoginAttemptPolicy(LoginAttemptConfiguration.defaults(), CLOCK,
              NoopJCustosAuditService.INSTANCE))
      .clock(CLOCK)
      .auditService(NoopJCustosAuditService.INSTANCE)
      .build();
  private final RestLockoutAdministrationHandler handler = new RestLockoutAdministrationHandler(
      policies.administration(),
      request -> Optional.of(new JCustosSubject("operator", "Operator", Set.of(), Set.of())));

  private void lock(String user, SignInPath path) {
    for (int i = 0; i < THRESHOLD; i++) {
      LoginAttemptContext guess = new LoginAttemptContext(user, "198.51.100." + (i + 1), null, T0);
      assertTrue(policies.admit(path, guess, TenantId.DEFAULT, SubjectId.of(user)).admitted());
      policies.recordFailure(path, guess);
    }
  }

  private boolean locked(String user, SignInPath path) {
    LoginAttemptContext attempt = new LoginAttemptContext(user, "192.0.2.10", null, T0);
    SignInPathDecision decision =
        policies.admit(path, attempt, TenantId.DEFAULT, SubjectId.of(user));
    if (decision.admitted()) {
      policies.abandonAttempt(path, attempt);
      return false;
    }
    assertInstanceOf(SignInPathDecision.LockedOut.class, decision);
    return true;
  }

  private Recorded call(String method, Map<String, String> query) {
    Recorded response = new Recorded();
    handler.handle(new Request(method, query), response);
    return response;
  }

  @Test
  @DisplayName("GET names the path of every lockout; path narrows the list and the user lookup")
  void listingNamesThePath() {
    lock("alice", SignInPath.PASSWORD);
    lock("alice", SignInPath.TOTP);

    Recorded all = call("GET", Map.of());
    assertEquals(HttpStatus.OK.code(), all.status, all.body);
    assertTrue(all.body.contains("\"path\":\"password\""), all.body);
    assertTrue(all.body.contains("\"path\":\"totp\""), all.body);

    Recorded totp = call("GET", Map.of("path", "totp"));
    assertTrue(totp.body.contains("\"path\":\"totp\""), totp.body);
    assertFalse(totp.body.contains("\"path\":\"password\""), totp.body);
    assertEquals("[]", call("GET", Map.of("path", "security-key")).body);

    Recorded user = call("GET", Map.of("user", "ALICE"));
    assertTrue(user.body.startsWith("[{\"scope\":\"ACCOUNT\""), user.body);
    assertTrue(user.body.contains("\"path\":\"password\"}") && user.body.contains(
        "\"path\":\"totp\"}"), "the account on every locked path: " + user.body);
    Recorded userTotp = call("GET", Map.of("user", "alice", "path", "TOTP"));
    assertFalse(userTotp.body.contains("\"path\":\"password\""), userTotp.body);
    assertTrue(userTotp.body.contains("\"path\":\"totp\""), userTotp.body);
  }

  @Test
  @DisplayName("GET with path applies the limit to that path: other paths cannot crowd it out")
  void pathIsNarrowedBeforeTheLimit() {
    lock("dave", SignInPath.SECURITY_KEY);
    lock("alice", SignInPath.PASSWORD);
    lock("bob", SignInPath.PASSWORD);
    lock("carol", SignInPath.PASSWORD);

    Recorded merged = call("GET", Map.of("limit", "2"));
    assertFalse(merged.body.contains("security-key"), "the merged list is full: " + merged.body);

    Recorded key = call("GET", Map.of("path", "security-key", "limit", "2"));
    assertEquals(HttpStatus.OK.code(), key.status, key.body);
    assertTrue(key.body.contains("\"userName\":\"dave\"") && key.body.contains(
        "\"path\":\"security-key\""), key.body);
    assertFalse(key.body.contains("\"path\":\"password\""), key.body);

    Recorded password = call("GET", Map.of("path", "password", "limit", "2"));
    assertEquals(2, password.body.split("\"path\":\"password\"", -1).length - 1,
        password.body);
  }

  @Test
  @DisplayName("POST with path lifts that path only and names it")
  void unlockOnePath() {
    lock("alice", SignInPath.PASSWORD);
    lock("alice", SignInPath.TOTP);

    Recorded lifted = call("POST", Map.of("user", "alice", "path", "totp"));

    assertEquals(HttpStatus.OK.code(), lifted.status, lifted.body);
    assertTrue(lifted.body.startsWith("{\"tenant\":\"default\",\"userName\":\"alice\""),
        lifted.body);
    assertTrue(lifted.body.endsWith(",\"paths\":[\"totp\"]}"), lifted.body);
    assertFalse(locked("alice", SignInPath.TOTP));
    assertTrue(locked("alice", SignInPath.PASSWORD), "the password path stays locked");
  }

  @Test
  @DisplayName("POST without path lifts every path")
  void unlockEveryPath() {
    lock("alice", SignInPath.PASSWORD);
    lock("alice", SignInPath.SECURITY_KEY);

    Recorded lifted = call("POST", Map.of("user", "alice"));

    assertEquals(HttpStatus.OK.code(), lifted.status, lifted.body);
    assertTrue(lifted.body.endsWith(",\"paths\":[\"password\",\"security-key\",\"totp\","
        + "\"recovery-code\",\"enrolment-link\"]}"), lifted.body);
    for (SignInPath path : SignInPath.values()) {
      assertFalse(locked("alice", path), path.name());
    }
  }

  @Test
  @DisplayName("POST of an address with path lifts the address on that path")
  void unlockAddressOnOnePath() {
    Recorded lifted = call("POST", Map.of("address", "203.0.113.9", "path", "recovery-code"));
    assertEquals(HttpStatus.OK.code(), lifted.status, lifted.body);
    assertTrue(lifted.body.contains("\"address\":\"203.0.113.9\""), lifted.body);
    assertTrue(lifted.body.endsWith(",\"paths\":[\"recovery-code\"]}"), lifted.body);
  }

  @Test
  @DisplayName("an unknown path is 400 lockout/invalid-request and changes nothing")
  void unknownPathIsRefused() {
    lock("alice", SignInPath.TOTP);
    for (String method : List.of("GET", "POST")) {
      Recorded refused = call(method, Map.of("user", "alice", "path", "sms"));
      assertEquals(HttpStatus.BAD_REQUEST.code(), refused.status, refused.body);
      assertTrue(refused.body.contains("\"code\":\"lockout/invalid-request\""), refused.body);
      assertTrue(refused.body.contains("unknown sign-in path"), refused.body);
    }
    assertTrue(locked("alice", SignInPath.TOTP));
  }

  @Test
  @DisplayName("over a single password policy: path=totp finds nothing and cannot unlock")
  void singlePolicyAndAnotherPath() {
    InMemoryLoginAttemptPolicy single = new InMemoryLoginAttemptPolicy(
        LoginAttemptConfiguration.defaults(), CLOCK, NoopJCustosAuditService.INSTANCE);
    RestLockoutAdministrationHandler plain = new RestLockoutAdministrationHandler(single,
        request -> Optional.of(new JCustosSubject("operator", "Operator", Set.of(), Set.of())));
    for (int i = 0; i < THRESHOLD; i++) {
      LoginAttemptContext guess = new LoginAttemptContext("bob", "198.51.100." + i, null, T0);
      single.beforeAttempt(guess);
      single.recordFailure(guess);
    }

    Recorded list = new Recorded();
    plain.handle(new Request("GET", Map.of("user", "bob", "path", "totp")), list);
    assertEquals("[]", list.body);
    Recorded passwordList = new Recorded();
    plain.handle(new Request("GET", Map.of("user", "bob")), passwordList);
    assertTrue(passwordList.body.contains("\"path\":\"password\""), passwordList.body);

    Recorded refused = new Recorded();
    plain.handle(new Request("POST", Map.of("user", "bob", "path", "totp")), refused);
    assertEquals(HttpStatus.BAD_REQUEST.code(), refused.status, refused.body);
    assertTrue(refused.body.contains("\"code\":\"lockout/invalid-target\""), refused.body);

    Recorded lifted = new Recorded();
    plain.handle(new Request("POST", Map.of("user", "bob", "path", "password")), lifted);
    assertEquals(HttpStatus.OK.code(), lifted.status, lifted.body);
    assertTrue(lifted.body.endsWith(",\"paths\":[\"password\"]}"), lifted.body);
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
