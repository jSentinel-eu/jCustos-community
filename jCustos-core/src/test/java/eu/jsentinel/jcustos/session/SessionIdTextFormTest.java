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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.logout.LogoutOutcome;
import eu.jsentinel.jcustos.oidc.api.BackChannelLogoutOutcome;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC058 (JS-SEC-117, CWE-532): the records of jCustos-core that may hold a live session id print
 * its {@link SessionRef}, never the id; a value that already is a reference prints unchanged.
 */
@DisplayName("SC058 - session ids print as references")
class SessionIdTextFormTest {

  private static final String RAW = "JSESSIONID-raw-1";
  private static final String OTHER_REF = SessionRef.of("other");
  private static final Instant T0 = Instant.parse("2026-12-28T10:00:00Z");

  @Test
  @DisplayName("BackChannelLogoutOutcome.Accepted: references only, an existing reference unchanged")
  void accepted() {
    BackChannelLogoutOutcome.Accepted accepted =
        new BackChannelLogoutOutcome.Accepted(Set.of(RAW, OTHER_REF));

    String text = accepted.toString();

    assertFalse(text.contains(RAW), text);
    assertTrue(text.contains(SessionRef.of(RAW)), text);
    assertTrue(text.contains(OTHER_REF), "SessionRef.of is idempotent: " + text);
    assertEquals(Set.of(RAW, OTHER_REF), accepted.terminatedSessionIds(), "the accessor is unchanged");
  }

  @Test
  @DisplayName("SessionContext: the reference, the class of the subject, the number of attributes")
  void sessionContext() {
    SessionContext<String> context = new SessionContext<>("alice-the-subject", RAW, T0, T0,
        "203.0.113.7", Map.of("secret-attribute", "attribute-value"));

    String text = context.toString();

    assertFalse(text.contains(RAW), text);
    assertTrue(text.contains(SessionRef.of(RAW)), text);
    assertFalse(text.contains("alice-the-subject"), "R14: never subject.toString(): " + text);
    assertTrue(text.contains(String.class.getName()), text);
    assertFalse(text.contains("attribute-value"), text);
    assertTrue(new SessionContext<>(null, null, T0, null, null, null).toString()
        .contains("sessionRef=null"));
  }

  @Test
  @DisplayName("LoginAttemptContext: the reference of the session id; a reference prints unchanged")
  void loginAttemptContext() {
    String text = new LoginAttemptContext("alice", "203.0.113.7", RAW, T0, TenantId.DEFAULT)
        .toString();

    assertFalse(text.contains(RAW), text);
    assertTrue(text.contains(SessionRef.of(RAW)), text);
    assertTrue(new LoginAttemptContext("alice", null, OTHER_REF, T0).toString()
        .contains(OTHER_REF));
  }

  @Test
  @DisplayName("LogoutOutcome: the references of the ended and the incomplete sessions")
  void logoutOutcome() {
    String text = new LogoutOutcome(List.of(RAW), List.of("JSESSIONID-raw-2"), 1).toString();

    assertFalse(text.contains(RAW), text);
    assertFalse(text.contains("JSESSIONID-raw-2"), text);
    assertTrue(text.contains(SessionRef.of(RAW)), text);
    assertTrue(text.contains(SessionRef.of("JSESSIONID-raw-2")), text);
    assertTrue(text.contains("listenerFailures=1"), text);
  }
}
