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
package eu.jsentinel.jcustos.authorization.api;

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SC096 (CWE-778, CWE-223): the one reason vocabulary of every adapter.
 */
@DisplayName("SC096 - AuthorizationAuditReasons maps every decision to one reason key")
class AuthorizationAuditReasonsTest {

  private static final Instant NOW = Instant.parse("2026-12-28T10:00:00Z");

  @Test
  @DisplayName("the four decisions map to the REST keys")
  void reasonOf_fourVariants() {
    assertEquals("Granted", AuthorizationAuditReasons.reasonOf(AuthorizationDecision.granted()));
    assertEquals("Unauthenticated:No authenticated subject",
        AuthorizationAuditReasons.reasonOf(AuthorizationDecision.unauthenticated("No authenticated subject")));
    assertEquals("Forbidden:missing-role",
        AuthorizationAuditReasons.reasonOf(AuthorizationDecision.forbidden("missing-role")));
    assertEquals("StepUpRequired:TOTP:fresh-proof",
        AuthorizationAuditReasons.reasonOf(AuthorizationDecision.stepUpRequired("fresh-proof", "TOTP")));
    assertEquals("StepUpRequired:TOTP",
        AuthorizationAuditReasons.reasonOf(AuthorizationDecision.stepUpRequired("", "TOTP")));
  }

  @Test
  @DisplayName("an empty and a null reason both keep the colon")
  void reasonOf_emptyAndNull() {
    assertEquals("Forbidden:", AuthorizationAuditReasons.reasonOf(AuthorizationDecision.forbidden("")));
    assertEquals("Forbidden:", AuthorizationAuditReasons.reasonOf(new AuthorizationDecision.Forbidden(null)));
    assertEquals("Unauthenticated:",
        AuthorizationAuditReasons.reasonOf(new AuthorizationDecision.Unauthenticated(null)));
    assertThrows(NullPointerException.class, () -> AuthorizationAuditReasons.reasonOf(null));
  }

  @Test
  @DisplayName("deny-by-default separates a bound subject from an anonymous visitor")
  void denyByDefault() {
    assertEquals("Forbidden:deny-by-default:no-security-annotation",
        AuthorizationAuditReasons.reasonOf(AuthorizationAuditReasons.denyByDefault(true)));
    assertEquals("Unauthenticated:deny-by-default:no-security-annotation",
        AuthorizationAuditReasons.reasonOf(AuthorizationAuditReasons.denyByDefault(false)));
  }

  @Test
  @DisplayName("a decision that could not be taken names the exception class only")
  void misconfigured() {
    assertEquals("Misconfigured:java.lang.IllegalStateException",
        AuthorizationAuditReasons.misconfigured(new IllegalStateException("jdbc:secret")));
  }

  @Test
  @DisplayName("eventsOf: AccessGranted, AccessDenied, and StepUpChallenged after a step-up denial")
  void eventsOf() {
    List<AuditEvent> granted = AuthorizationAuditReasons.eventsOf(
        AuthorizationDecision.granted(), "alice", "route", NOW);
    assertEquals(1, granted.size());
    assertInstanceOf(AccessGranted.class, granted.getFirst());

    List<AuditEvent> forbidden = AuthorizationAuditReasons.eventsOf(
        AuthorizationDecision.forbidden(null), "alice", "route", NOW);
    assertEquals(1, forbidden.size());
    assertEquals("Forbidden:", assertInstanceOf(AccessDenied.class, forbidden.getFirst()).reason());

    List<AuditEvent> stepUp = AuthorizationAuditReasons.eventsOf(
        AuthorizationDecision.stepUpRequired("fresh-proof", "TOTP"), "alice", "route", NOW);
    assertEquals(2, stepUp.size());
    assertEquals("StepUpRequired:TOTP:fresh-proof",
        assertInstanceOf(AccessDenied.class, stepUp.get(0)).reason());
    StepUpChallenged challenged = assertInstanceOf(StepUpChallenged.class, stepUp.get(1));
    assertEquals("TOTP", challenged.method());
    assertEquals("fresh-proof", challenged.reason());
    assertEquals("alice", challenged.subjectId());
    assertEquals(NOW, challenged.timestamp());
  }
}
