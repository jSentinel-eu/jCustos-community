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

import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapExtension;
import eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.Severity;

import java.util.Objects;
import java.util.Optional;

/**
 * ER47: the findings of the shared bootstrap ({@link AbstractJCustosBootstrap} and
 * {@link BootstrapExtensions}), each with its stable wire code and its {@link GateClass}.
 * {@link JCustosBootstrapWarning#code()} stays a {@code String} (stable since 00.73); the
 * constants only supply the value, byte for byte the literal the bootstrap used before 00.87.00.
 *
 * <p>A finding with a milder form names a second class, the {@linkplain #relaxedGate() relaxed
 * gate}: plain {@code http} to a loopback host with {@code -Djcustos.dev=true} instead of a
 * refused endpoint, an ineffective logging sink beside a store that keeps a durable record, a KDF
 * budget that sheds load instead of exhausting the heap. Only the call site that has established
 * that situation asks for it ({@link #relaxedWarningIn}); everything else is reported with
 * {@link #gate()}.</p>
 *
 * <p>The findings of the security-key checks other than the two the bootstrap reports itself
 * stay in {@link SecurityKeyChecks}, which judges the gravity per situation; the adapter
 * bootstraps keep their own codes.</p>
 *
 * <p><strong>Internal API.</strong></p>
 *
 * @since 00.87.00
 */
public enum FindingCode {

  // ---- ER32: optional services registered more than once through META-INF/services ----------

  /** Several {@code JCustosAuditService} registrations. */
  AMBIGUOUS_AUDIT_SERVICE("ambiguous-audit-service", GateClass.FATAL),
  /** Several {@code LoginAttemptPolicy} registrations. */
  AMBIGUOUS_LOGIN_ATTEMPT_POLICY("ambiguous-login-attempt-policy", GateClass.FATAL),
  /** Several {@code SessionPolicy} registrations. */
  AMBIGUOUS_SESSION_POLICY("ambiguous-session-policy", GateClass.FATAL),
  /** Several {@code PasswordHasher} registrations. */
  AMBIGUOUS_PASSWORD_HASHER("ambiguous-password-hasher", GateClass.FATAL),
  /** Several {@code PasswordHashingService} registrations. */
  AMBIGUOUS_CREDENTIAL_HASHING_SERVICE("ambiguous-credential-hashing-service", GateClass.FATAL),
  /** Several {@code ClientAddressResolver} registrations. */
  AMBIGUOUS_CLIENT_ADDRESS_RESOLVER("ambiguous-client-address-resolver", GateClass.FATAL),
  /** Several {@code LogoutService} registrations. */
  AMBIGUOUS_LOGOUT_SERVICE("ambiguous-logout-service", GateClass.FATAL),
  /** Several {@code PolicyRegistry} registrations. */
  AMBIGUOUS_POLICY_REGISTRY("ambiguous-policy-registry", GateClass.FATAL),
  /** Several {@code ResourceResolverRegistry} registrations. */
  AMBIGUOUS_RESOURCE_RESOLVER_REGISTRY("ambiguous-resource-resolver-registry", GateClass.FATAL),
  /** Several {@code RoleHierarchy} registrations. */
  AMBIGUOUS_ROLE_HIERARCHY("ambiguous-role-hierarchy", GateClass.FATAL),
  /** Several {@code SubjectIdResolver} registrations. */
  AMBIGUOUS_SUBJECT_ID_RESOLVER("ambiguous-subject-id-resolver", GateClass.FATAL),
  /** Several {@code JCustosVersionStore} registrations. */
  AMBIGUOUS_VERSION_STORE("ambiguous-version-store", GateClass.FATAL),

  // ---- authentication and authorisation services ---------------------------------------------

  /** Several {@code AuthenticationService} registrations and none passed explicitly. */
  AMBIGUOUS_AUTHENTICATION_SERVICE("ambiguous-authentication-service", GateClass.FATAL),
  /** Several {@code AuthorizationService} registrations and none passed explicitly. */
  AMBIGUOUS_AUTHORIZATION_SERVICE("ambiguous-authorization-service", GateClass.FATAL),
  /** No {@code AuthenticationService} at all. */
  MISSING_AUTHENTICATION_SERVICE("missing-authentication-service", GateClass.FATAL),
  /** No {@code AuthorizationService} at all. */
  MISSING_AUTHORIZATION_SERVICE("missing-authorization-service", GateClass.FATAL),
  /**
   * JS-SEC-085: deny-by-default is off. SL120 (00.87.00): reported in every mode, WARNING
   * without {@code .mode(...)} (was no finding outside STRICT and PRODUCTION).
   */
  AUTHORIZATION_ALLOW_BY_OMISSION("authorization/allow-by-omission",
      GateClass.SECURE_DEFAULT_OFF),
  /** SL120 (00.87.00): {@code .mode(...)} was never called; the mode is the default one. */
  BOOTSTRAP_MODE_DEFAULTED("bootstrap/mode-defaulted", GateClass.ADVISORY),

  // ---- propagation ---------------------------------------------------------------------------

  /** ER50: several {@code TokenCredentialStore} registrations and none passed explicitly. */
  PROPAGATION_CREDENTIAL_STORE_AMBIGUOUS("propagation/credential-store-ambiguous",
      GateClass.UNSAFE),
  /**
   * SC042: the token credential store holds one credential for the whole process
   * ({@code ProcessWideTokenCredentialStore}), so every user sends the last bound token. A
   * secure default - the adapter's session- or thread-bound store - is replaced: ERROR in
   * STRICT, where the store is not installed, WARNING in PRODUCTION and without
   * {@code .mode(...)}, INFO in DEVELOPMENT.
   */
  PROPAGATION_STORE_PROCESS_WIDE("propagation/store-process-wide",
      GateClass.SECURE_DEFAULT_OFF),

  // ---- JWT -----------------------------------------------------------------------------------

  /** SB42: a pre-built validator beside values of the {@code .jwksUri(...)} shape. */
  JWT_EXPECTATIONS_IGNORED_WITH_VALIDATOR("jwt/expectations-ignored-with-validator",
      GateClass.FATAL),
  /** Neither a JWKS URI nor a validator. */
  JWT_MISSING_JWKS_URI_OR_VALIDATOR("jwt/missing-jwks-uri-or-validator", GateClass.FATAL),
  /** The CUSTOM algorithm profile without an explicit allow list. */
  JWT_CUSTOM_PROFILE_NEEDS_ALLOW_LIST("jwt/custom-profile-needs-allow-list", GateClass.FATAL),
  /** Neither an algorithm profile nor an allow list. */
  JWT_NO_ALGORITHM_ALLOW_LIST("jwt/no-algorithm-allow-list", GateClass.FATAL),
  /**
   * A JWKS URI the JWKS client refuses; relaxed: plain {@code http} to a loopback host, accepted
   * only with {@code -Djcustos.dev=true}. Also the error code passed to
   * {@code EndpointSecurity.requireHttps}.
   */
  JWKS_URI_NOT_HTTPS("jwks/uri-not-https", GateClass.FATAL, GateClass.DEVELOPMENT_ONLY),
  /** No issuer expectation. */
  JWT_ISSUER_MISSING("jwt/issuer-missing", GateClass.NOTE),
  /** JS-SEC-005: no audience expectation. */
  CLAIMS_AUDIENCE_EMPTY("claims/audience-empty", GateClass.NOTE),
  /** No {@code JwtValidatorFactory} on the class path. */
  JWT_FACTORY_MISSING("jwt/factory-missing", GateClass.FATAL),
  /**
   * SC076 (since 00.87.00): more than one {@code JwtValidatorFactory} on the class path; none
   * is chosen.
   */
  JWT_FACTORY_AMBIGUOUS("jwt/factory-ambiguous", GateClass.FATAL),
  /**
   * SC100 (since 00.87.00): a {@code META-INF/services} entry for {@code JwtValidatorFactory}
   * names a class that cannot be loaded or instantiated, or the factory cannot build the
   * validator because a class it needs is missing ({@code ServiceConfigurationError} or a
   * {@code LinkageError} such as {@code NoClassDefFoundError}); no validator is installed.
   */
  JWT_FACTORY_UNLOADABLE("jwt/factory-unloadable", GateClass.FATAL),
  /**
   * SC101 (since 00.87.00): no {@code .tokenType(...)}; the {@code typ} header is not checked,
   * so ID tokens and access tokens of the same issuer are told apart by the audience alone.
   */
  JWT_TOKEN_TYPE_UNSET("jwt/token-type-unset", GateClass.NOTE),
  /**
   * SC101 (since 00.87.00, decision SC101-D1): an accepted audience equals the client id of the
   * recorded {@code .oidc(...)} or {@code .oauth2(...)} block and no {@code .tokenType(...)} is
   * set, so the ID tokens issued to that client pass as bearer tokens for this API.
   */
  JWT_AUDIENCE_IS_CLIENT_ID("jwt/audience-is-client-id", GateClass.UNSAFE),

  // ---- OAuth2 --------------------------------------------------------------------------------

  /** SB41: {@code .oauth2(...)} is recorded, but no shipped module consumes it. */
  OAUTH2_RECORDED_NOT_WIRED("dx/oauth2-recorded-not-wired", GateClass.UNSAFE),
  /** No client id. */
  OAUTH2_MISSING_CLIENT_ID("oauth2/missing-client-id", GateClass.FATAL),
  /** No token endpoint. */
  OAUTH2_MISSING_TOKEN_ENDPOINT("oauth2/missing-token-endpoint", GateClass.FATAL),
  /**
   * SB41: an endpoint the jCustos HTTP clients refuse; relaxed: plain {@code http} to a loopback
   * host, accepted only with {@code -Djcustos.dev=true}.
   */
  OAUTH2_ENDPOINT_NOT_HTTPS("oauth2/endpoint-not-https", GateClass.FATAL,
      GateClass.DEVELOPMENT_ONLY),
  /** A redirect URI that is neither {@code https} nor loopback {@code http}. */
  OAUTH2_REDIRECT_URI_NOT_HTTPS("oauth2/redirect-uri-not-https", GateClass.FATAL),
  /** No scopes requested. */
  OAUTH2_SCOPE_EMPTY("oauth2/scope-empty", GateClass.NOTE),
  /** JS-SEC-056: a public client with PKCE disabled. */
  OAUTH2_PUBLIC_CLIENT_WITHOUT_PKCE("oauth2/public-client-without-pkce",
      GateClass.DEVELOPMENT_ONLY),

  // ---- OIDC ----------------------------------------------------------------------------------

  /** SB41: {@code .oidc(...)} is recorded, but no shipped module consumes it. */
  OIDC_RECORDED_NOT_WIRED("dx/oidc-recorded-not-wired", GateClass.UNSAFE),
  /** No issuer. */
  OIDC_MISSING_ISSUER("oidc/missing-issuer", GateClass.FATAL),
  /** No client id. */
  OIDC_MISSING_CLIENT_ID("oidc/missing-client-id", GateClass.FATAL),
  /**
   * SB41: an issuer that is no valid URI or that the jCustos HTTP clients refuse; relaxed: plain
   * {@code http} to a loopback host, accepted only with {@code -Djcustos.dev=true}.
   */
  OIDC_ISSUER_NOT_HTTPS("oidc/issuer-not-https", GateClass.FATAL, GateClass.DEVELOPMENT_ONLY),
  /** A scope without {@code openid}. */
  OIDC_SCOPE_WITHOUT_OPENID("oidc/scope-without-openid", GateClass.FATAL),
  /** A redirect URI that is neither {@code https} nor loopback {@code http}. */
  OIDC_REDIRECT_URI_NOT_HTTPS("oidc/redirect-uri-not-https", GateClass.FATAL),
  /** Logout enabled without a post-logout redirect URI. */
  OIDC_LOGOUT_WITHOUT_POST_LOGOUT_REDIRECT_URI("oidc/logout-without-post-logout-redirect-uri",
      GateClass.FATAL),
  /** JS-SEC-056: the nonce is disabled. */
  OIDC_NONCE_DISABLED("oidc/nonce-disabled", GateClass.DEVELOPMENT_ONLY),

  // ---- audit ---------------------------------------------------------------------------------

  /** JS-SEC-080: no audit service anywhere; security events are discarded. */
  AUDIT_NOOP_FALLBACK("audit/noop-fallback", GateClass.UNSAFE),
  /**
   * SL121 (00.87.00): the audit service passed to {@code .audit(a -> a.securityAuditService(...))}
   * is a {@code NoopJCustosAuditService}; security events are discarded.
   */
  AUDIT_NOOP_SERVICE("audit/noop-service", GateClass.BROKEN),
  /** {@code .audit(...)} without a selection method. */
  AUDIT_MISSING_SERVICE("audit/missing-service", GateClass.FATAL),
  /** A direct service combined with a composition. */
  AUDIT_CONFLICTING_DIRECT_SERVICE("audit/conflicting-direct-service", GateClass.FATAL),
  /** {@code .storeBacked(null)}. */
  AUDIT_STORE_BACKED_WITHOUT_STORE("audit/store-backed-without-store", GateClass.FATAL),
  /** A ring buffer capacity that is not positive. */
  AUDIT_INVALID_RING_BUFFER_CAPACITY("audit/invalid-ring-buffer-capacity", GateClass.FATAL),
  /** SB66: an unbounded {@code InMemoryAuditEventStore} behind {@code .storeBacked(...)}. */
  AUDIT_IN_MEMORY_STORE_UNBOUNDED("audit/in-memory-store-unbounded", GateClass.PRODUCTION_RISK),
  /**
   * SB67: a logging sink whose logger has {@code INFO} disabled; relaxed: a store-backed audit
   * service keeps a durable record beside it.
   */
  AUDIT_LOGGING_SINK_DISABLED("audit/logging-sink-disabled", GateClass.UNSAFE,
      GateClass.ADVISORY),
  /**
   * SL008: a composed audit service with neither a logging sink nor a store - the in-memory
   * ring buffer, which any client can flush, is its only record.
   */
  AUDIT_VOLATILE_ONLY("audit/volatile-only", GateClass.PRODUCTION_RISK),
  /**
   * SL068 (00.87.00): {@code .audit(...)} composes or passes an audit service of another type
   * than the one registered through {@code META-INF/services}, which is displaced silently
   * otherwise.
   */
  AUDIT_REGISTERED_SERVICE_DISPLACED("audit/registered-service-displaced", GateClass.UNSAFE),

  // ---- sessions ------------------------------------------------------------------------------

  /** {@code .sessions(...)} on the standalone adapter, which has no session model. */
  STANDALONE_SESSIONS_NOT_APPLICABLE("standalone/sessions-not-applicable", GateClass.NOTE),
  /** An idle timeout or absolute lifetime that is not a positive, finite duration. */
  SESSIONS_INVALID_TIMEOUT("sessions/invalid-timeout", GateClass.FATAL),
  /** A timeout without a session store or policy. */
  SESSIONS_MISSING_STORE("sessions/missing-store", GateClass.FATAL),
  /** JS-SEC-065: store-backed sessions without a lifetime; the secure default applies. */
  SESSIONS_NO_TIMEOUT_POLICY("sessions/no-timeout-policy", GateClass.NOTE),
  /**
   * SL121 (00.87.00): the effective session policy is a {@code NoopSessionPolicy} - passed to
   * {@code .sessions(s -> s.policy(...))}, set on the resolver or registered through
   * {@code META-INF/services}; sessions never expire.
   */
  SESSIONS_NOOP_POLICY("sessions/noop-policy", GateClass.BROKEN),
  /** SB28: a custom policy that inherits the default {@code evaluate(SessionMetadata)}. */
  SESSIONS_POLICY_WITHOUT_EVALUATE("sessions/policy-without-evaluate", GateClass.BROKEN),
  /** A security version store without a subject id resolver. */
  SECURITY_VERSION_WITHOUT_SUBJECT_ID_RESOLVER("security-version-without-subject-id-resolver",
      GateClass.FATAL),

  // ---- security keys (the two findings the bootstrap reports itself) -------------------------

  /** A requiring rule without a source of the session assurance. */
  SECURITY_KEYS_WITHHOLDING_WITHOUT_ASSURANCE(
      SecurityKeyDiagnosticCodes.WITHHOLDING_WITHOUT_ASSURANCE, GateClass.ADVISORY),
  /** No single {@code JCustosVersionStore}: a role change ends no session. */
  SECURITY_KEYS_NO_VERSION_STORE(SecurityKeyDiagnosticCodes.NO_VERSION_STORE, GateClass.UNSAFE),

  // ---- roles ---------------------------------------------------------------------------------

  /** {@code .roles(...)} without a hierarchy. */
  ROLES_MISSING_HIERARCHY("roles/missing-hierarchy", GateClass.NOTE),
  /** A role hierarchy with a cycle. */
  ROLES_HIERARCHY_CYCLE("roles/hierarchy-cycle", GateClass.FATAL),

  // ---- policies (SL024) ----------------------------------------------------------------------

  /**
   * SL024: a policy name configured twice in {@code .policies(...)}, or already held by the
   * active registry; the first policy stays and the second is not registered. An ERROR (STRICT,
   * PRODUCTION) refuses the start before anything is registered (SL024-D2).
   */
  POLICIES_DUPLICATE_POLICY("policies/duplicate-policy", GateClass.BROKEN),
  /**
   * SL024: a resource type with two resolvers in {@code .policies(...)}, or one the active
   * registry already resolves; the first resolver stays and the second is not registered. An
   * ERROR (STRICT, PRODUCTION) refuses the start before anything is registered (SL024-D2).
   */
  POLICIES_DUPLICATE_RESOURCE_RESOLVER("policies/duplicate-resource-resolver", GateClass.BROKEN),

  // ---- credentials ---------------------------------------------------------------------------

  /** {@code .modern()} without {@code jCustos-crypto-bc} on the class path. */
  CREDENTIALS_MODERN_WITHOUT_BC("credentials/modern-without-bc", GateClass.FATAL),
  /** Password change or reset without a hashing service. */
  CREDENTIALS_MISSING_HASHING("credentials/missing-hashing", GateClass.FATAL),
  /** JS-SEC-073: a pepper that could not be composed into a pipeline. */
  CREDENTIAL_PEPPER_RECORDED_NOT_WIRED("dx/credential-pepper-recorded-not-wired",
      GateClass.UNSAFE),
  /** JS-SEC-073: {@code .credentialStore(...)} is recorded, but nothing consumes it. */
  CREDENTIAL_STORE_RECORDED_NOT_WIRED("dx/credential-store-recorded-not-wired", GateClass.UNSAFE),
  /** JS-SEC-073: {@code .passwordChange(...)} is recorded, but nothing consumes it. */
  CREDENTIAL_CHANGE_RECORDED_NOT_WIRED("dx/credential-change-recorded-not-wired",
      GateClass.UNSAFE),
  /** JS-SEC-073: {@code .passwordReset(...)} is recorded, but nothing consumes it. */
  CREDENTIAL_RESET_RECORDED_NOT_WIRED("dx/credential-reset-recorded-not-wired", GateClass.UNSAFE),
  /**
   * SC171 (CWE-916): {@code .modern()} or {@code .pbkdf2Defaults()} builds the password pipeline
   * without {@code .pepper(...)}, so every hash is written without the secret salt of ASVS 4.0.3
   * V2.4.5. Running without a pepper is allowed, so the finding never refuses the start; an
   * explicit {@code .pepper(NoOpPepperService.INSTANCE)} is the deliberate opt-out and stays
   * silent, as does a pipeline handed over through {@code .hashing(...)}.
   *
   * @since 00.87.00
   */
  CREDENTIALS_NO_PEPPER("credentials/no-pepper", GateClass.PRODUCTION_NOTICE),
  /** A composed pepper whose active key does not resolve. */
  CREDENTIALS_PEPPER_ACTIVE_KEY_UNRESOLVABLE("credentials/pepper-active-key-unresolvable",
      GateClass.FATAL),
  /**
   * SB21: the KDF derivations the limiter admits need more than half of the heap; relaxed: the
   * memory budget binds and the limiter sheds load instead.
   */
  CREDENTIALS_KDF_BUDGET_EXCEEDS_HEAP("credentials/kdf-budget-exceeds-heap", GateClass.UNSAFE,
      GateClass.ADVISORY),

  // ---- brute force and logout ----------------------------------------------------------------

  /** Login throttling is disabled. */
  BRUTEFORCE_NOOP_POLICY("bruteforce/noop-policy", GateClass.BROKEN),
  /** No logout service. */
  LOGOUT_MISSING_SERVICE("logout/missing-service", GateClass.BROKEN),
  /** SB80: a standalone application whose login throttle counts in process memory. */
  BRUTEFORCE_IN_MEMORY_STANDALONE("bruteforce/in-memory-standalone",
      GateClass.PRODUCTION_NOTICE),
  /** Store-backed sessions beside a login throttle that counts in process memory. */
  BRUTEFORCE_IN_MEMORY_WITH_SHARED_SESSIONS("bruteforce/in-memory-with-shared-sessions",
      GateClass.PRODUCTION_ADVISORY),
  /** A per-address limit without a client address resolver. */
  BRUTEFORCE_ADDRESS_LIMIT_WITHOUT_RESOLVER("bruteforce/address-limit-without-resolver",
      GateClass.ADVISORY),
  /**
   * SL014: a store-backed login throttle over a store that extends {@code LegacyLoginAttemptStore}
   * and therefore reserves no attempt.
   */
  BRUTEFORCE_STORE_NOT_ATOMIC(StoreBackedLoginAttemptPolicy.STORE_NOT_ATOMIC_CODE,
      GateClass.UNSAFE),
  /** SB68: login throttle keys a registered policy does not read. */
  BRUTEFORCE_CONFIG_KEYS_IGNORED("bruteforce/config-keys-ignored", GateClass.ADVISORY),

  // ---- JS-SEC-055: recorded, but not wired ---------------------------------------------------

  /** {@code .rateLimit(...)} is recorded, but nothing consumes it. */
  RATE_LIMIT_RECORDED_NOT_WIRED("dx/rate-limit-recorded-not-wired", GateClass.UNSAFE),
  /** {@code .apiKeys(...)} is recorded, but nothing consumes it. */
  API_KEYS_RECORDED_NOT_WIRED("dx/api-keys-recorded-not-wired", GateClass.UNSAFE),
  /** SC007: API keys without an account check. */
  API_KEYS_WITHOUT_ACCOUNT_CHECK("dx/api-keys-without-account-check", GateClass.ADVISORY),
  /** {@code .refreshTokens(...)} is recorded, but nothing consumes it. */
  REFRESH_TOKENS_RECORDED_NOT_WIRED("dx/refresh-tokens-recorded-not-wired", GateClass.UNSAFE),
  /** Refresh tokens without an account check. */
  REFRESH_TOKENS_WITHOUT_ACCOUNT_CHECK("dx/refresh-tokens-without-account-check",
      GateClass.ADVISORY),
  /**
   * SC055: refresh tokens over a store that extends {@code LegacyRefreshTokenStore} and keeps a
   * non-atomic rotation or revocation.
   */
  REFRESH_TOKENS_STORE_NOT_ATOMIC("dx/refresh-tokens-store-not-atomic", GateClass.UNSAFE),

  // ---- SA12-2-D1: bootstrap extensions -------------------------------------------------------

  /** A bootstrap extension could not be loaded. */
  EXTENSION_LOAD_FAILURE(JCustosBootstrapExtension.LOAD_FAILURE_CODE, GateClass.BROKEN),
  /** A bootstrap extension threw or answered without a result. */
  EXTENSION_FAILED(JCustosBootstrapExtension.FAILED_CODE, GateClass.BROKEN),
  /** A bootstrap extension refused the start without naming a finding. */
  EXTENSION_REFUSED(JCustosBootstrapExtension.REFUSED_CODE, GateClass.FATAL);

  private final String code;
  private final GateClass gate;
  private final GateClass relaxedGate;

  FindingCode(String code, GateClass gate) {
    this(code, gate, null);
  }

  FindingCode(String code, GateClass gate, GateClass relaxedGate) {
    this.code = Objects.requireNonNull(code, "code");
    this.gate = Objects.requireNonNull(gate, "gate");
    this.relaxedGate = relaxedGate;
  }

  /**
   * @return the stable wire code, as {@link JCustosBootstrapWarning#code()} carries it
   */
  public String code() {
    return code;
  }

  /**
   * @return the class of the finding
   */
  public GateClass gate() {
    return gate;
  }

  /**
   * @return the class of the milder form of the finding, or empty when it has none
   */
  public Optional<GateClass> relaxedGate() {
    return Optional.ofNullable(relaxedGate);
  }

  /**
   * @param mode the bootstrap mode; non-null
   * @return the severity of the finding in {@code mode}, or empty when it is not reported there
   */
  public Optional<Severity> severityIn(JCustosBootstrapMode mode) {
    return gate.severityIn(mode);
  }

  /**
   * The finding with the severity of its {@link #gate()}.
   *
   * @param mode         the bootstrap mode; non-null
   * @param message      what is wrong, without secrets; non-null
   * @param suggestedFix how to fix it, without secrets; non-null
   * @return the finding, or empty when it is not reported in {@code mode}
   */
  public Optional<JCustosBootstrapWarning> warningIn(JCustosBootstrapMode mode, String message,
                                                     String suggestedFix) {
    return gate.warningIn(mode, code, message, suggestedFix);
  }

  /**
   * The milder form of the finding, with the severity of its {@link #relaxedGate()}. Only the
   * call site that has established the milder situation asks for it.
   *
   * @param mode         the bootstrap mode; non-null
   * @param message      what is wrong, without secrets; non-null
   * @param suggestedFix how to fix it, without secrets; non-null
   * @return the finding, or empty when it is not reported in {@code mode}
   * @throws IllegalStateException when the finding has no milder form - a programming error
   */
  public Optional<JCustosBootstrapWarning> relaxedWarningIn(JCustosBootstrapMode mode,
                                                            String message,
                                                            String suggestedFix) {
    if (relaxedGate == null) {
      throw new IllegalStateException("the finding " + code + " has no milder form");
    }
    return relaxedGate.warningIn(mode, code, message, suggestedFix);
  }
}
