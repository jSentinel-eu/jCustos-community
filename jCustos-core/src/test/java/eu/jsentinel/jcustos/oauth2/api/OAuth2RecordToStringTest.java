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
package eu.jsentinel.jcustos.oauth2.api;

import eu.jsentinel.jcustos.jwt.api.JoseHeader;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.oidc.api.BackChannelLogoutToken;
import eu.jsentinel.jcustos.oidc.api.LogoutRequest;
import eu.jsentinel.jcustos.oidc.api.UserInfoResponse;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL190 and SL194 at the level of the records: the foreign {@code error} value of an
 * {@link OAuth2Error} is kept only in the RFC 6749 §5.2 grammar and bounded, the free detail
 * texts are printed on one line, and the request, callback, logout and OIDC result records print
 * neither state, nonce, session-binding values nor personal data. Real instances with synthetic
 * values; the loopback paths are covered in {@code jCustos-oauth2} and
 * {@code jCustos-identity-oidc}.
 */
@DisplayName("SL190/SL194 — foreign error values and masked record descriptions")
class OAuth2RecordToStringTest {

  private static final String STATE = "STATE-synthetic-0123456789";
  private static final String NONCE = "NONCE-synthetic-0123456789";
  private static final String BREAK = "detail\r\nFORGED line";

  private static void assertSingleLine(String text) {
    assertFalse(text.contains("\r") || text.contains("\n") || text.contains(" "),
        "line break in: " + text);
  }

  @Test
  @DisplayName("SL190: the standard codes are kept, everything outside the grammar is replaced")
  void errorValuesFollowTheGrammar() {
    for (String standard : List.of("invalid_grant", "access_denied", "authorization_pending",
        "slow_down", "login_required", "interaction_required")) {
      assertEquals(standard, new OAuth2Error.ProtocolError(standard).oauthError());
      assertEquals(standard, new OAuth2Error.AuthorizationDenied(standard).oauthError());
    }
    String longest = "a".repeat(OAuth2Error.MAX_ERROR_CODE_LENGTH);
    assertEquals(longest, new OAuth2Error.ProtocolError(longest).oauthError());
    for (String invalid : List.of("", "a".repeat(OAuth2Error.MAX_ERROR_CODE_LENGTH + 1),
        "invalid grant", "quote\"", "back\\slash", "tab\t", "line\nbreak", "umlautä",
        " ")) {
      assertEquals(OAuth2Error.INVALID_ERROR_CODE, new OAuth2Error.ProtocolError(invalid).oauthError(),
          invalid);
      assertEquals(OAuth2Error.INVALID_ERROR_CODE,
          new OAuth2Error.AuthorizationDenied(invalid).oauthError(), invalid);
    }
    assertThrows(NullPointerException.class, () -> new OAuth2Error.AuthorizationDenied(null));
    assertThrows(NullPointerException.class, () -> new OAuth2Error.ProtocolError(null));
  }

  @Test
  @DisplayName("SL190: code, message and toString of a protocol error stay single-line")
  void protocolErrorIsSingleLine() {
    OAuth2Error.ProtocolError error = new OAuth2Error.ProtocolError("invalid_grant\r\nFORGED");
    assertEquals("oauth2/protocol-error:invalid_error_code", error.code());
    assertSingleLine(error.message());
    assertEquals("ProtocolError[oauthError=invalid_error_code]", error.toString());
  }

  @Test
  @DisplayName("SL190 (e): the detail of StateInvalid, NetworkError and MalformedResponse is scrubbed")
  void detailTextsAreScrubbed() {
    for (OAuth2Error error : List.<OAuth2Error>of(new OAuth2Error.StateInvalid(BREAK),
        new OAuth2Error.NetworkError(BREAK), new OAuth2Error.MalformedResponse(BREAK))) {
      assertSingleLine(error.toString());
      assertSingleLine(error.message());
      assertTrue(error.toString().contains("FORGED"), "the detail stays readable: " + error);
    }
    assertEquals("StateInvalid[detail=callback-without-state]",
        new OAuth2Error.StateInvalid("callback-without-state").toString());
    assertEquals("NetworkError[kind=timeout]", new OAuth2Error.NetworkError("timeout").toString());
    assertEquals("MalformedResponse[detail=<none>]",
        new OAuth2Error.MalformedResponse(null).toString());
  }

  @Test
  @DisplayName("SL194: StartRequestParams masks the nonce and the values of further parameters")
  void startRequestParamsMaskTheNonce() {
    AuthorizationCodeFlow.StartRequestParams params = new AuthorizationCodeFlow.StartRequestParams(
        Set.of("email"), Map.of("login_hint", "jane.synthetic@example.org"), Optional.of(NONCE),
        Optional.of(URI.create("/dashboard")))
        .withAcrValues("urn:mfa")
        .withMaxAge(Duration.ofMinutes(5));

    String text = params.toString();

    assertFalse(text.contains(NONCE), text);
    assertFalse(text.contains("jane.synthetic@example.org"), text);
    assertTrue(text.contains("nonce=***"), text);
    assertTrue(text.contains("login_hint"), text);
    assertTrue(text.contains("urn:mfa") && text.contains("PT5M") && text.contains("/dashboard"),
        text);
    assertTrue(AuthorizationCodeFlow.StartRequestParams.empty().toString().contains("nonce=<none>"));
  }

  @Test
  @DisplayName("SL194: AuthorizationRequest shows scheme, host and path only")
  void authorizationRequestMasksStateAndQuery() {
    AuthorizationCodeFlow.AuthorizationRequest request = new AuthorizationCodeFlow.AuthorizationRequest(
        URI.create("https://op.example/authorize?state=" + STATE + "&nonce=" + NONCE
            + "&code_challenge=abc"), STATE);
    assertEquals("AuthorizationRequest[redirectTo=https://op.example/authorize, stateKey=***]",
        request.toString());
  }

  @Test
  @DisplayName("SL194: CallbackResult masks the nonce and keeps the tokens masked")
  void callbackResultMasksTheNonce() {
    TokenResponse tokens = new TokenResponse("AT-synthetic", Optional.empty(),
        Optional.of("ID-synthetic"), "Bearer", Optional.empty(), Set.of());
    String text = new CallbackResult(tokens, Optional.of(NONCE), Optional.empty()).toString();
    assertFalse(text.contains(NONCE) || text.contains("AT-synthetic") || text.contains("ID-synthetic"),
        text);
    assertTrue(text.contains("nonce=***"), text);
  }

  @Test
  @DisplayName("SL194: LogoutRequest masks the state as well as the id_token_hint")
  void logoutRequestMasksTheState() {
    String text = new LogoutRequest("ID-TOKEN-synthetic", Optional.of(URI.create("https://app.example/bye")),
        Optional.of(STATE)).toString();
    assertEquals("LogoutRequest[idTokenHint=***, postLogoutRedirectUri=https://app.example/bye, "
        + "state=***]", text);
  }

  @Test
  @DisplayName("SL194: UserInfoResponse prints the claim names, never their values")
  void userInfoPrintsClaimNamesOnly() {
    String text = new UserInfoResponse("subject-1", Map.of("sub", "subject-1",
        "email", "jane.synthetic@example.org", "birthdate", "1980-01-01")).toString();
    assertEquals("UserInfoResponse[subject=subject-1, claimNames=[birthdate, email, sub]]", text);
  }

  @Test
  @DisplayName("SL194: IntrospectionResult shows user name, client id and jti as present only")
  void introspectionMasksTheHolder() {
    String text = new IntrospectionResult(true, Set.of("read"), Optional.of("client-synthetic"),
        Optional.of("jane.synthetic"), Optional.of(Instant.EPOCH), Optional.empty(),
        Optional.of("Bearer"), Set.of("rs"), Optional.of("https://op.example"),
        Optional.of("jti-synthetic")).toString();
    assertFalse(text.contains("client-synthetic") || text.contains("jane.synthetic")
        || text.contains("jti-synthetic"), text);
    assertTrue(text.contains("username=***") && text.contains("issuer=https://op.example"), text);
  }

  @Test
  @DisplayName("SL194: ValidatedIdToken and BackChannelLogoutToken mask the session-binding values")
  void oidcTokensMaskSessionValues() {
    ValidatedJwt jwt = new ValidatedJwt("aaa.bbb.ccc",
        new JoseHeader("RS256", Optional.of("k1"), Optional.of("JWT")),
        Map.of("iss", "https://op.example", "sub", "subject-1"), Instant.EPOCH);
    String idToken = new ValidatedIdToken(jwt, Optional.of(NONCE), Optional.empty(),
        Optional.of("urn:mfa"), List.of("pwd"), Optional.empty(),
        Optional.of("session-state-synthetic")).toString();
    assertFalse(idToken.contains(NONCE) || idToken.contains("session-state-synthetic")
        || idToken.contains("aaa.bbb.ccc"), idToken);
    assertTrue(idToken.contains("acr=urn:mfa"), idToken);

    String logout = new BackChannelLogoutToken("https://op.example", Optional.of("subject-synthetic"),
        Optional.of("sid-synthetic"), "jti-synthetic").toString();
    assertEquals("BackChannelLogoutToken[issuer=https://op.example, subject=***, sid=***, "
        + "jwtId=***]", logout);
  }
}
