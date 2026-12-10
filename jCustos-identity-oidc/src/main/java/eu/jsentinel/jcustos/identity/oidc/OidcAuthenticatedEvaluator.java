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

import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;

import java.util.Arrays;
import java.util.Locale;
import java.util.Set;

/**
 * Evaluates {@link OidcAuthenticated} (V00.78): requires a subject whose session was
 * established by an OIDC login - the {@link AccessContext} carries the issuer under
 * {@link #ISSUER_ATTRIBUTE} - and, when {@code issuers} are given, that issuer among them.
 * When {@code acrValues} are given, the {@code acr} of that login ({@link #ACR_ATTRIBUTE}) must
 * be among them - otherwise a step-up is required. The step-up method is derived from the
 * requested acr: hardware ({@code hwk}) beats MFA beats a generic strong re-auth
 * (OIDC Core §7.4 mapping).
 *
 * <p>SB82 (CWE-863): the {@code oidc.*} attributes are the {@link FederatedLoginFacts} the
 * adapters take from the session of the login - see {@link OidcAuthenticated}. Until 00.85.00
 * the evaluator checked only for a subject, so any login method satisfied the annotation, and
 * no shipped adapter supplied the {@code acr}.
 */
public final class OidcAuthenticatedEvaluator implements AuthorizationEvaluator<OidcAuthenticated> {

  /**
   * The {@link AccessContext} attribute holding the {@code acr} of the OIDC login; the same key
   * as {@link FederatedLoginFacts#ACR_ATTRIBUTE}.
   */
  public static final String ACR_ATTRIBUTE = FederatedLoginFacts.ACR_ATTRIBUTE;

  /**
   * The {@link AccessContext} attribute holding the issuer of the OIDC login; the same key as
   * {@link FederatedLoginFacts#ISSUER_ATTRIBUTE}.
   *
   * @since 00.85.00
   */
  public static final String ISSUER_ATTRIBUTE = FederatedLoginFacts.ISSUER_ATTRIBUTE;

  /** Deny reason when the subject's session carries no OIDC login. */
  static final String REASON_OIDC_REQUIRED = "OIDC authentication required";

  /** Deny reason when the OIDC login came from an issuer the annotation does not accept. */
  static final String REASON_ISSUER_NOT_ACCEPTED = "OIDC issuer not accepted";

  public OidcAuthenticatedEvaluator() {
  }

  @Override
  public AuthorizationDecision evaluate(AccessContext context, OidcAuthenticated annotation) {
    if (context.subject().isEmpty()) {
      return AuthorizationDecision.unauthenticated(REASON_OIDC_REQUIRED);
    }
    // SB82 (CWE-863): a subject of any other login method carries no issuer
    if (!(context.attributes().get(ISSUER_ATTRIBUTE) instanceof String issuer)
        || issuer.isBlank()) {
      return AuthorizationDecision.unauthenticated(REASON_OIDC_REQUIRED);
    }
    if (annotation.issuers().length > 0
        && !Arrays.asList(annotation.issuers()).contains(issuer)) {
      return AuthorizationDecision.unauthenticated(REASON_ISSUER_NOT_ACCEPTED);
    }
    if (annotation.acrValues().length == 0) {
      return AuthorizationDecision.granted();
    }
    Set<String> required = Set.of(annotation.acrValues());
    if (context.attributes().get(ACR_ATTRIBUTE) instanceof String present
        && required.contains(present)) {
      return AuthorizationDecision.granted();
    }
    return AuthorizationDecision.stepUpRequired(
        "acr " + required + " required", stepUpMethod(required));
  }

  private static String stepUpMethod(Set<String> required) {
    if (containsToken(required, "hwk")) {
      return "HARDWARE";
    }
    if (containsToken(required, "mfa")) {
      return "MFA";
    }
    return "STRONG";
  }

  private static boolean containsToken(Set<String> values, String token) {
    return values.stream().anyMatch(v -> v.toLowerCase(Locale.ROOT).contains(token));
  }
}
