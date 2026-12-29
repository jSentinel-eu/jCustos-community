/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.internal;

import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER47 acceptance: iterates every {@link FindingCode} and checks the severity in every
 * {@link JCustosBootstrapMode} against an explicit table, and the wire code against the literal
 * the bootstrap wrote before 00.87.00. The table is written out by hand on purpose - deriving
 * it from the enum would test nothing.
 */
@DisplayName("ER47 - FindingCode: wire code and mode gate of every bootstrap finding")
class FindingCodeGateTableTest {

  /**
   * One row: the wire code, the severities in COMMUNITY_DEFAULTS, DEVELOPMENT, PRODUCTION and
   * STRICT (E, W, I, or - for no finding), and the same for the milder form, or {@code null}
   * when the finding has none.
   */
  private record Row(String code, String severities, String relaxed) {
  }

  private static final Map<FindingCode, Row> TABLE = new LinkedHashMap<>();

  private static void row(FindingCode finding, String code, String severities) {
    row(finding, code, severities, null);
  }

  private static void row(FindingCode finding, String code, String severities, String relaxed) {
    if (TABLE.put(finding, new Row(code, severities, relaxed)) != null) {
      throw new IllegalStateException("two rows for " + finding);
    }
  }

  static {
    row(FindingCode.AMBIGUOUS_AUDIT_SERVICE, "ambiguous-audit-service", "EEEE");
    row(FindingCode.AMBIGUOUS_LOGIN_ATTEMPT_POLICY, "ambiguous-login-attempt-policy", "EEEE");
    row(FindingCode.AMBIGUOUS_SESSION_POLICY, "ambiguous-session-policy", "EEEE");
    row(FindingCode.AMBIGUOUS_PASSWORD_HASHER, "ambiguous-password-hasher", "EEEE");
    row(FindingCode.AMBIGUOUS_CREDENTIAL_HASHING_SERVICE,
        "ambiguous-credential-hashing-service", "EEEE");
    row(FindingCode.AMBIGUOUS_CLIENT_ADDRESS_RESOLVER, "ambiguous-client-address-resolver",
        "EEEE");
    row(FindingCode.AMBIGUOUS_LOGOUT_SERVICE, "ambiguous-logout-service", "EEEE");
    row(FindingCode.AMBIGUOUS_POLICY_REGISTRY, "ambiguous-policy-registry", "EEEE");
    row(FindingCode.AMBIGUOUS_RESOURCE_RESOLVER_REGISTRY, "ambiguous-resource-resolver-registry",
        "EEEE");
    row(FindingCode.AMBIGUOUS_ROLE_HIERARCHY, "ambiguous-role-hierarchy", "EEEE");
    row(FindingCode.AMBIGUOUS_SUBJECT_ID_RESOLVER, "ambiguous-subject-id-resolver", "EEEE");
    row(FindingCode.AMBIGUOUS_VERSION_STORE, "ambiguous-version-store", "EEEE");
    row(FindingCode.AMBIGUOUS_AUTHENTICATION_SERVICE, "ambiguous-authentication-service", "EEEE");
    row(FindingCode.AMBIGUOUS_AUTHORIZATION_SERVICE, "ambiguous-authorization-service", "EEEE");
    row(FindingCode.MISSING_AUTHENTICATION_SERVICE, "missing-authentication-service", "EEEE");
    row(FindingCode.MISSING_AUTHORIZATION_SERVICE, "missing-authorization-service", "EEEE");
    // SL120: reported in every mode, WARNING without .mode(...)
    row(FindingCode.AUTHORIZATION_ALLOW_BY_OMISSION, "authorization/allow-by-omission", "WIWE");
    row(FindingCode.BOOTSTRAP_MODE_DEFAULTED, "bootstrap/mode-defaulted", "WWWW");
    row(FindingCode.PROPAGATION_CREDENTIAL_STORE_AMBIGUOUS,
        "propagation/credential-store-ambiguous", "WWWE");
    // SC042 (00.87.00): a store with one slot for the whole process
    row(FindingCode.PROPAGATION_STORE_PROCESS_WIDE, "propagation/store-process-wide", "WIWE");
    row(FindingCode.JWT_EXPECTATIONS_IGNORED_WITH_VALIDATOR,
        "jwt/expectations-ignored-with-validator", "EEEE");
    row(FindingCode.JWT_MISSING_JWKS_URI_OR_VALIDATOR, "jwt/missing-jwks-uri-or-validator",
        "EEEE");
    row(FindingCode.JWT_CUSTOM_PROFILE_NEEDS_ALLOW_LIST, "jwt/custom-profile-needs-allow-list",
        "EEEE");
    row(FindingCode.JWT_NO_ALGORITHM_ALLOW_LIST, "jwt/no-algorithm-allow-list", "EEEE");
    row(FindingCode.JWKS_URI_NOT_HTTPS, "jwks/uri-not-https", "EEEE", "EIEE");
    row(FindingCode.JWT_ISSUER_MISSING, "jwt/issuer-missing", "IIII");
    row(FindingCode.CLAIMS_AUDIENCE_EMPTY, "claims/audience-empty", "IIII");
    row(FindingCode.JWT_FACTORY_MISSING, "jwt/factory-missing", "EEEE");
    row(FindingCode.JWT_FACTORY_AMBIGUOUS, "jwt/factory-ambiguous", "EEEE");
    row(FindingCode.JWT_FACTORY_UNLOADABLE, "jwt/factory-unloadable", "EEEE");
    row(FindingCode.JWT_TOKEN_TYPE_UNSET, "jwt/token-type-unset", "IIII");
    row(FindingCode.JWT_AUDIENCE_IS_CLIENT_ID, "jwt/audience-is-client-id", "WWWE");
    row(FindingCode.OAUTH2_RECORDED_NOT_WIRED, "dx/oauth2-recorded-not-wired", "WWWE");
    row(FindingCode.OAUTH2_MISSING_CLIENT_ID, "oauth2/missing-client-id", "EEEE");
    row(FindingCode.OAUTH2_MISSING_TOKEN_ENDPOINT, "oauth2/missing-token-endpoint", "EEEE");
    row(FindingCode.OAUTH2_ENDPOINT_NOT_HTTPS, "oauth2/endpoint-not-https", "EEEE", "EIEE");
    row(FindingCode.OAUTH2_REDIRECT_URI_NOT_HTTPS, "oauth2/redirect-uri-not-https", "EEEE");
    row(FindingCode.OAUTH2_SCOPE_EMPTY, "oauth2/scope-empty", "IIII");
    row(FindingCode.OAUTH2_PUBLIC_CLIENT_WITHOUT_PKCE, "oauth2/public-client-without-pkce",
        "EIEE");
    row(FindingCode.OIDC_RECORDED_NOT_WIRED, "dx/oidc-recorded-not-wired", "WWWE");
    row(FindingCode.OIDC_MISSING_ISSUER, "oidc/missing-issuer", "EEEE");
    row(FindingCode.OIDC_MISSING_CLIENT_ID, "oidc/missing-client-id", "EEEE");
    row(FindingCode.OIDC_ISSUER_NOT_HTTPS, "oidc/issuer-not-https", "EEEE", "EIEE");
    row(FindingCode.OIDC_SCOPE_WITHOUT_OPENID, "oidc/scope-without-openid", "EEEE");
    row(FindingCode.OIDC_REDIRECT_URI_NOT_HTTPS, "oidc/redirect-uri-not-https", "EEEE");
    row(FindingCode.OIDC_LOGOUT_WITHOUT_POST_LOGOUT_REDIRECT_URI,
        "oidc/logout-without-post-logout-redirect-uri", "EEEE");
    row(FindingCode.OIDC_NONCE_DISABLED, "oidc/nonce-disabled", "EIEE");
    row(FindingCode.AUDIT_NOOP_FALLBACK, "audit/noop-fallback", "WWWE");
    // SL121
    row(FindingCode.AUDIT_NOOP_SERVICE, "audit/noop-service", "WWEE");
    row(FindingCode.AUDIT_MISSING_SERVICE, "audit/missing-service", "EEEE");
    row(FindingCode.AUDIT_CONFLICTING_DIRECT_SERVICE, "audit/conflicting-direct-service", "EEEE");
    row(FindingCode.AUDIT_STORE_BACKED_WITHOUT_STORE, "audit/store-backed-without-store", "EEEE");
    row(FindingCode.AUDIT_INVALID_RING_BUFFER_CAPACITY, "audit/invalid-ring-buffer-capacity",
        "EEEE");
    row(FindingCode.AUDIT_IN_MEMORY_STORE_UNBOUNDED, "audit/in-memory-store-unbounded", "--WE");
    row(FindingCode.AUDIT_LOGGING_SINK_DISABLED, "audit/logging-sink-disabled", "WWWE", "WWWW");
    row(FindingCode.AUDIT_VOLATILE_ONLY, "audit/volatile-only", "--WE");
    // SL068
    row(FindingCode.AUDIT_REGISTERED_SERVICE_DISPLACED, "audit/registered-service-displaced",
        "WWWE");
    row(FindingCode.STANDALONE_SESSIONS_NOT_APPLICABLE, "standalone/sessions-not-applicable",
        "IIII");
    row(FindingCode.SESSIONS_INVALID_TIMEOUT, "sessions/invalid-timeout", "EEEE");
    row(FindingCode.SESSIONS_MISSING_STORE, "sessions/missing-store", "EEEE");
    row(FindingCode.SESSIONS_NO_TIMEOUT_POLICY, "sessions/no-timeout-policy", "IIII");
    // SL121
    row(FindingCode.SESSIONS_NOOP_POLICY, "sessions/noop-policy", "WWEE");
    row(FindingCode.SESSIONS_POLICY_WITHOUT_EVALUATE, "sessions/policy-without-evaluate", "WWEE");
    row(FindingCode.SECURITY_VERSION_WITHOUT_SUBJECT_ID_RESOLVER,
        "security-version-without-subject-id-resolver", "EEEE");
    row(FindingCode.SECURITY_KEYS_WITHHOLDING_WITHOUT_ASSURANCE,
        "webauthn/withholding-without-assurance", "WWWW");
    row(FindingCode.SECURITY_KEYS_NO_VERSION_STORE, "webauthn/no-version-store", "WWWE");
    row(FindingCode.ROLES_MISSING_HIERARCHY, "roles/missing-hierarchy", "IIII");
    row(FindingCode.ROLES_HIERARCHY_CYCLE, "roles/hierarchy-cycle", "EEEE");
    row(FindingCode.POLICIES_DUPLICATE_POLICY, "policies/duplicate-policy", "WWEE");
    row(FindingCode.POLICIES_DUPLICATE_RESOURCE_RESOLVER, "policies/duplicate-resource-resolver",
        "WWEE");
    row(FindingCode.CREDENTIALS_MODERN_WITHOUT_BC, "credentials/modern-without-bc", "EEEE");
    row(FindingCode.CREDENTIALS_MISSING_HASHING, "credentials/missing-hashing", "EEEE");
    row(FindingCode.CREDENTIAL_PEPPER_RECORDED_NOT_WIRED,
        "dx/credential-pepper-recorded-not-wired", "WWWE");
    row(FindingCode.CREDENTIAL_STORE_RECORDED_NOT_WIRED, "dx/credential-store-recorded-not-wired",
        "WWWE");
    row(FindingCode.CREDENTIAL_CHANGE_RECORDED_NOT_WIRED,
        "dx/credential-change-recorded-not-wired", "WWWE");
    row(FindingCode.CREDENTIAL_RESET_RECORDED_NOT_WIRED, "dx/credential-reset-recorded-not-wired",
        "WWWE");
    row(FindingCode.CREDENTIALS_NO_PEPPER, "credentials/no-pepper", "IIWW");
    row(FindingCode.CREDENTIALS_PEPPER_ACTIVE_KEY_UNRESOLVABLE,
        "credentials/pepper-active-key-unresolvable", "EEEE");
    row(FindingCode.CREDENTIALS_KDF_BUDGET_EXCEEDS_HEAP, "credentials/kdf-budget-exceeds-heap",
        "WWWE", "WWWW");
    row(FindingCode.BRUTEFORCE_NOOP_POLICY, "bruteforce/noop-policy", "WWEE");
    row(FindingCode.LOGOUT_MISSING_SERVICE, "logout/missing-service", "WWEE");
    row(FindingCode.BRUTEFORCE_IN_MEMORY_STANDALONE, "bruteforce/in-memory-standalone", "IIWW");
    row(FindingCode.BRUTEFORCE_IN_MEMORY_WITH_SHARED_SESSIONS,
        "bruteforce/in-memory-with-shared-sessions", "--WW");
    row(FindingCode.BRUTEFORCE_ADDRESS_LIMIT_WITHOUT_RESOLVER,
        "bruteforce/address-limit-without-resolver", "WWWW");
    row(FindingCode.BRUTEFORCE_CONFIG_KEYS_IGNORED, "bruteforce/config-keys-ignored", "WWWW");
    row(FindingCode.BRUTEFORCE_STORE_NOT_ATOMIC, "bruteforce/store-not-atomic", "WWWE");
    row(FindingCode.RATE_LIMIT_RECORDED_NOT_WIRED, "dx/rate-limit-recorded-not-wired", "WWWE");
    row(FindingCode.API_KEYS_RECORDED_NOT_WIRED, "dx/api-keys-recorded-not-wired", "WWWE");
    row(FindingCode.API_KEYS_WITHOUT_ACCOUNT_CHECK, "dx/api-keys-without-account-check",
        "WWWW");
    row(FindingCode.REFRESH_TOKENS_RECORDED_NOT_WIRED, "dx/refresh-tokens-recorded-not-wired",
        "WWWE");
    row(FindingCode.REFRESH_TOKENS_WITHOUT_ACCOUNT_CHECK,
        "dx/refresh-tokens-without-account-check", "WWWW");
    row(FindingCode.REFRESH_TOKENS_STORE_NOT_ATOMIC, "dx/refresh-tokens-store-not-atomic",
        "WWWE");
    row(FindingCode.EXTENSION_LOAD_FAILURE, "bootstrap/extension-load-failure", "WWEE");
    row(FindingCode.EXTENSION_FAILED, "bootstrap/extension-failed", "WWEE");
    row(FindingCode.EXTENSION_REFUSED, "bootstrap/extension-refused", "EEEE");
  }

  @Test
  @DisplayName("the table has a row for every constant and no row for anything else")
  void tableCoversEveryConstant() {
    assertEquals(Set.of(FindingCode.values()), TABLE.keySet());
  }

  @Test
  @DisplayName("every finding has the severity of its row in every mode")
  void severityPerModeMatchesTheTable() {
    for (FindingCode finding : FindingCode.values()) {
      Row row = TABLE.get(finding);
      for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
        Optional<Severity> want = GateClassTest.expected(row.severities(), mode);
        assertEquals(want, finding.severityIn(mode), finding + " in " + mode);
        assertEquals(want, finding.warningIn(mode, "message", "fix")
            .map(JCustosBootstrapWarning::severity), finding + " in " + mode);
      }
    }
  }

  @Test
  @DisplayName("a milder form exists exactly where the table names one, with its severities")
  void relaxedFormMatchesTheTable() {
    for (FindingCode finding : FindingCode.values()) {
      Row row = TABLE.get(finding);
      assertEquals(row.relaxed() != null, finding.relaxedGate().isPresent(), finding.name());
      for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
        if (row.relaxed() == null) {
          assertThrows(IllegalStateException.class,
              () -> finding.relaxedWarningIn(mode, "message", "fix"), finding.name());
          continue;
        }
        assertEquals(GateClassTest.expected(row.relaxed(), mode),
            finding.relaxedWarningIn(mode, "message", "fix")
                .map(JCustosBootstrapWarning::severity), finding + " relaxed in " + mode);
      }
    }
  }

  @Test
  @DisplayName("a milder form is never graver than the finding itself in any mode")
  void relaxedFormIsNeverGraver() {
    List<Severity> order = List.of(Severity.INFO, Severity.WARNING, Severity.ERROR);
    for (FindingCode finding : FindingCode.values()) {
      finding.relaxedGate().ifPresent(relaxed -> {
        for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
          int mild = relaxed.severityIn(mode).map(order::indexOf).orElse(-1);
          int grave = finding.gate().severityIn(mode).map(order::indexOf).orElse(-1);
          assertTrue(mild <= grave, finding + " in " + mode);
        }
      });
    }
  }

  @Test
  @DisplayName("every wire code is the literal of 00.86.00, byte for byte, and unique")
  void codesAreUnchangedAndUnique() {
    Set<String> seen = new HashSet<>();
    for (FindingCode finding : FindingCode.values()) {
      assertEquals(TABLE.get(finding).code(), finding.code(), finding.name());
      assertTrue(seen.add(finding.code()), "duplicate code " + finding.code());
    }
  }

  @Test
  @DisplayName("a finding carries its code, the message and the fix unchanged")
  void warningCarriesTheTexts() {
    JCustosBootstrapWarning warning = FindingCode.OAUTH2_MISSING_CLIENT_ID
        .warningIn(JCustosBootstrapMode.DEVELOPMENT, "the message", "the fix").orElseThrow();
    assertEquals(new JCustosBootstrapWarning(Severity.ERROR, "oauth2/missing-client-id",
        "the message", "the fix"), warning);
    assertNotNull(FindingCode.AUDIT_IN_MEMORY_STORE_UNBOUNDED.gate());
    assertFalse(FindingCode.AUDIT_IN_MEMORY_STORE_UNBOUNDED
        .warningIn(JCustosBootstrapMode.COMMUNITY_DEFAULTS, "m", "f").isPresent());
    assertThrows(NullPointerException.class,
        () -> FindingCode.OAUTH2_MISSING_CLIENT_ID.warningIn(null, "m", "f"));
    assertThrows(NullPointerException.class,
        () -> FindingCode.OAUTH2_MISSING_CLIENT_ID.warningIn(JCustosBootstrapMode.STRICT, null,
            "f"));
  }
}
