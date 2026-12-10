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
package eu.jsentinel.jcustos.identity.oidc;

/*-
 * #%L
 * jCustos OIDC — Relying-Party identity layer
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("OidcAuthenticatedEvaluator — OIDC login + issuer + acr step-up mapping")
class OidcAuthenticatedEvaluatorTest {

  private static final String ISSUER = "https://idp.a";

  private final OidcAuthenticatedEvaluator evaluator = new OidcAuthenticatedEvaluator();

  @OidcAuthenticated
  private static final class AnyAuth {
  }

  @OidcAuthenticated(acrValues = {"mfa"})
  private static final class MfaRequired {
  }

  @OidcAuthenticated(acrValues = {"hwk"})
  private static final class HwkRequired {
  }

  @OidcAuthenticated(acrValues = {"loa3"})
  private static final class StrongRequired {
  }

  @OidcAuthenticated(issuers = {ISSUER})
  private static final class IssuerA {
  }

  private static OidcAuthenticated annotation(Class<?> holder) {
    return holder.getAnnotation(OidcAuthenticated.class);
  }

  private static AccessContext context(Optional<JCustosSubject> subject, Map<String, Object> attrs) {
    return new AccessContext(subject, "route", "Secure", "view", attrs);
  }

  /** The attributes the adapters derive from the facts of an OIDC login. */
  private static Map<String, Object> oidcLogin(String issuer, String acr) {
    return new FederatedLoginFacts(issuer, Optional.ofNullable(acr), List.of(), Optional.empty())
        .toAttributes();
  }

  private static final JCustosSubject SUBJECT =
      new JCustosSubject("alice", "Alice", Set.of(), Set.of());

  @Test
  @DisplayName("no subject is unauthenticated")
  void noSubjectUnauthenticated() {
    AuthorizationDecision d = evaluator.evaluate(
        context(Optional.empty(), Map.of()), annotation(AnyAuth.class));
    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, d);
  }

  @Test
  @DisplayName("SB82: a subject without an OIDC login (no oidc.issuer) is not granted")
  void subjectWithoutOidcLoginIsRefused() {
    AuthorizationDecision d = evaluator.evaluate(
        context(Optional.of(SUBJECT), Map.of()), annotation(AnyAuth.class));
    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, d);

    // an acr alone does not make a login an OIDC login
    AuthorizationDecision acrOnly = evaluator.evaluate(
        context(Optional.of(SUBJECT), Map.of(OidcAuthenticatedEvaluator.ACR_ATTRIBUTE, "mfa")),
        annotation(MfaRequired.class));
    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, acrOnly);

    AuthorizationDecision blankIssuer = evaluator.evaluate(
        context(Optional.of(SUBJECT), Map.of(OidcAuthenticatedEvaluator.ISSUER_ATTRIBUTE, " ")),
        annotation(AnyAuth.class));
    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, blankIssuer);
  }

  @Test
  @DisplayName("an OIDC-authenticated subject with no acr requirement is granted")
  void oidcLoginNoAcrGranted() {
    AuthorizationDecision d = evaluator.evaluate(
        context(Optional.of(SUBJECT), oidcLogin(ISSUER, null)), annotation(AnyAuth.class));
    assertInstanceOf(AuthorizationDecision.Granted.class, d);
  }

  @Test
  @DisplayName("issuers: the login's issuer must be listed")
  void issuerMustBeListed() {
    assertInstanceOf(AuthorizationDecision.Granted.class, evaluator.evaluate(
        context(Optional.of(SUBJECT), oidcLogin(ISSUER, null)), annotation(IssuerA.class)));
    AuthorizationDecision other = evaluator.evaluate(
        context(Optional.of(SUBJECT), oidcLogin("https://idp.b", null)), annotation(IssuerA.class));
    assertInstanceOf(AuthorizationDecision.Unauthenticated.class, other);
  }

  @Test
  @DisplayName("a matching acr is granted")
  void matchingAcrGranted() {
    AuthorizationDecision d = evaluator.evaluate(
        context(Optional.of(SUBJECT), oidcLogin(ISSUER, "mfa")),
        annotation(MfaRequired.class));
    assertInstanceOf(AuthorizationDecision.Granted.class, d);
  }

  @Test
  @DisplayName("a missing/weaker acr requires step-up with the method derived from the requested acr")
  void weakerAcrStepsUp() {
    AuthorizationDecision mfa = evaluator.evaluate(
        context(Optional.of(SUBJECT), oidcLogin(ISSUER, "pwd")),
        annotation(MfaRequired.class));
    assertEquals("MFA", assertInstanceOf(AuthorizationDecision.StepUpRequired.class, mfa).method());

    AuthorizationDecision hwk = evaluator.evaluate(
        context(Optional.of(SUBJECT), oidcLogin(ISSUER, "pwd")),
        annotation(HwkRequired.class));
    assertEquals("HARDWARE", assertInstanceOf(AuthorizationDecision.StepUpRequired.class, hwk).method());

    AuthorizationDecision strong = evaluator.evaluate(
        context(Optional.of(SUBJECT), oidcLogin(ISSUER, null)), annotation(StrongRequired.class));
    assertEquals("STRONG", assertInstanceOf(AuthorizationDecision.StepUpRequired.class, strong).method());
  }

  @Test
  @DisplayName("the attribute keys of the evaluator are those of FederatedLoginFacts")
  void attributeKeysAreShared() {
    assertEquals(FederatedLoginFacts.ACR_ATTRIBUTE, OidcAuthenticatedEvaluator.ACR_ATTRIBUTE);
    assertEquals("oidc.acr", OidcAuthenticatedEvaluator.ACR_ATTRIBUTE);
    assertEquals(FederatedLoginFacts.ISSUER_ATTRIBUTE, OidcAuthenticatedEvaluator.ISSUER_ATTRIBUTE);
  }
}
