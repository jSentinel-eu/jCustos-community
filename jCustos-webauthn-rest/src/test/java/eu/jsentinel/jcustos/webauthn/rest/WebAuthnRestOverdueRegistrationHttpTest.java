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
package eu.jsentinel.jcustos.webauthn.rest;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.OFFICE;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.RP_ID;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_CREDENTIALS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_REGISTRATION_OPTIONS;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SC004 over REST (CWE-287, CWE-841): after the enrolment period of a required rule - or
 * without a recorded one - a session that proved only the password is answered
 * {@code 403 webauthn/enrolment-period-ended}, and the own-keys answer reports
 * {@code "mayAddKeys":false} beside {@code ENROLMENT_OVERDUE}; an account with a key adds the
 * missing one after a step-up with it. Real loopback HTTP server and client, real services,
 * emulated authenticators; no mocks.
 */
@DisplayName("SC004 - registration over REST after the enrolment period")
class WebAuthnRestOverdueRegistrationHttpTest {

  private RestFixture fixture;

  @BeforeEach
  void start() throws Exception {
    fixture = RestFixture.withManagement();
  }

  @AfterEach
  void stop() {
    fixture.close();
  }

  private void periodEnded(String user) {
    SecurityKeyAccountState created = fixture.accounts.createIfAbsent(
        SecurityKeyAccountState.initial(TenantId.DEFAULT, SubjectId.of(user), RP_ID,
            UserHandle.random(new SecureRandom()))).getOrThrow();
    Instant ended = Instant.now().minus(Duration.ofDays(30));
    fixture.accounts.update(created, created.withRequirement(ended.minus(Duration.ofDays(7)),
        ended)).getOrThrow();
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> standing(String token) {
    HttpResponse<String> listed = fixture.request("GET", PATH_CREDENTIALS, null, token);
    assertEquals(HttpStatus.OK.code(), listed.statusCode(), listed.body());
    return json(listed);
  }

  private static int number(Object value) {
    return ((Number) value).intValue();
  }

  @Test
  @DisplayName("never enrolled, period ended: 403 enrolment-period-ended, mayAddKeys false")
  void overdue_passwordSession_isForbidden() {
    periodEnded("dave");
    fixture.grant("dave", OFFICE);
    String token = fixture.session("dave");

    assertProblem(fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token), HttpStatus.FORBIDDEN,
        CeremonyError.EnrolmentPeriodEnded.CODE);
    assertEquals(SecurityKeyRequirementUnmet.Reason.ENROLMENT_OVERDUE,
        fixture.audit.all(SecurityKeyRequirementUnmet.class).getLast().reason());

    Map<String, Object> page = standing(token);
    assertEquals(Boolean.FALSE, page.get("mayAddKeys"));
    @SuppressWarnings("unchecked")
    Map<String, Object> standing = (Map<String, Object>) page.get("standing");
    assertEquals("ENROLMENT_OVERDUE", standing.get("state"));
    assertEquals(0, number(standing.get("active")));
    assertEquals(2, number(standing.get("minimum")));
  }

  @Test
  @DisplayName("no deadline recorded: refused as well (fail closed)")
  void noDeadline_passwordSession_isForbidden() {
    fixture.grant("dave", OFFICE);

    assertProblem(fixture.post(PATH_REGISTRATION_OPTIONS, "{}", fixture.session("dave")),
        HttpStatus.FORBIDDEN, CeremonyError.EnrolmentPeriodEnded.CODE);
  }

  @Test
  @DisplayName("one of two keys, period ended: the password is refused, a step-up with the key "
      + "opens the registration")
  void overdueWithOneKey_stepUpWithTheKey_opens() {
    EmulatedBrowser first = newKey();
    fixture.register("alice", first);
    fixture.grant("alice", OFFICE);
    String token = fixture.session("alice");

    assertProblem(fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token), HttpStatus.FORBIDDEN,
        CeremonyError.EnrolmentPeriodEnded.CODE);
    assertEquals(Boolean.TRUE, standing(token).get("mayAddKeys"));

    fixture.stepUp(token, first);
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}", token);
    assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
  }

  @Test
  @DisplayName("control: an account without a required rule registers with the password")
  void notRequired_passwordSession_opens() {
    HttpResponse<String> options = fixture.post(PATH_REGISTRATION_OPTIONS, "{}",
        fixture.session("erin"));
    assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
  }
}
