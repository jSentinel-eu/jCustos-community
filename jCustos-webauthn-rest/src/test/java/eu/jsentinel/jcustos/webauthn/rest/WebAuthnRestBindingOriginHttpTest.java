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
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.util.Map;

import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.answer;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.assertProblem;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.ceremonyId;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.json;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.publicKey;
import static eu.jsentinel.jcustos.webauthn.rest.RestFixture.withInterim;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_AUTHENTICATION;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_AUTHENTICATION_OPTIONS;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PATH_REGISTRATION_OPTIONS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF10: the handler's origin is compared with the configured origins after the same
 * canonicalisation the configuration applies. A handler built with
 * {@code https://Example.com:443/} against a configuration of {@code https://example.com} runs
 * a full registration and sign-in; a handler built with an origin that is not configured is
 * still refused with 403 {@code webauthn/origin-rejected}. Real HTTP, real services, emulated
 * authenticator. No mocks.
 */
@DisplayName("RF10 - the handler's origin is compared in canonical form")
class WebAuthnRestBindingOriginHttpTest {

  @Test
  @DisplayName("a handler origin spelt with upper case, default port and trailing slash runs registration and sign-in")
  void canonicalSpellingRunsTheCeremonies() throws Exception {
    try (RestFixture fixture = RestFixture.withHandlerOrigin("https://Example.com:443/")) {
      EmulatedBrowser key = newKey();
      fixture.register("alice", key);
      assertEquals(1, fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
          RestFixture.RP_ID).size());

      String interim = fixture.interimFor("alice");
      HttpResponse<String> options = fixture.post(PATH_AUTHENTICATION_OPTIONS,
          "{\"interimToken\":\"" + interim + "\"}", null);
      assertEquals(HttpStatus.OK.code(), options.statusCode(), options.body());
      HttpResponse<String> signedIn = fixture.post(PATH_AUTHENTICATION,
          withInterim(answer(ceremonyId(options), key.get(publicKey(options))), interim), null);
      assertEquals(HttpStatus.OK.code(), signedIn.statusCode(), signedIn.body());
      assertEquals("alice", json(signedIn).get("subjectId"));
    }
  }

  @Test
  @DisplayName("a handler origin that is not configured is still refused with 403 origin-rejected")
  void unconfiguredOriginIsRefused() throws Exception {
    for (String origin : new String[]{"https://login.example.com", "https://example.com:8443"}) {
      try (RestFixture fixture = RestFixture.withHandlerOrigin(origin)) {
        String token = fixture.session("alice");
        // the request names the handler's origin, so the CSRF guard lets it through and the
        // ceremony service decides
        HttpResponse<String> options = fixture.send("POST",
            WebAuthnRestHandler.DEFAULT_MOUNT_PATH + PATH_REGISTRATION_OPTIONS, "{}",
            Map.of("Origin", origin, "Content-Type", MediaType.APPLICATION_JSON.mime(),
                "Authorization", "Bearer " + token));
        assertProblem(options, HttpStatus.FORBIDDEN, "webauthn/origin-rejected");
        assertTrue(fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
            RestFixture.RP_ID).isEmpty(), origin);
      }
    }
  }
}
