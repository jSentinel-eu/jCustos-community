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
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.authentication.ApiKeyAuthenticationService;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.audit.CorrelationIdResolver;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.ratelimiting.RateLimitPolicy;

import java.util.function.Consumer;

/**
 * Common fluent contract shared by every adapter-specific bootstrap
 * facade ({@code VaadinSecurity.bootstrap()}, {@code RestSecurity.bootstrap()},
 * {@code StandaloneSecurity.bootstrap()}).
 * <p>
 * The recursive self-type parameter {@code B} keeps the chain typed: a
 * Vaadin-specific call still returns a {@code VaadinJCustosBootstrap},
 * not the bare common type.
 *
 * @param <B> the concrete builder type (recursive)
 *
 * @since 00.72.00
 */
public interface CommonJCustosBootstrap<B extends CommonJCustosBootstrap<B>> {

  B authentication(AuthenticationService<?, ?> service);

  B authorization(AuthorizationService<?> service);

  B audit(Consumer<AuditBootstrap> config);

  B sessions(Consumer<SessionBootstrap> config);

  B policies(Consumer<PolicyBootstrap> config);

  B roles(Consumer<RoleBootstrap> config);

  B credentials(Consumer<CredentialBootstrap> config);

  /**
   * V00.74: declarative token-propagation sub-builder. The Konzept §10
   * sub-builder shape — adapter-symmetric (Vaadin / REST / Standalone
   * each install the recorded state in their {@code install()} pass).
   *
   * @param config non-null lambda recording into a
   *               {@link PropagationBootstrap}
   * @return this builder
   * @since 00.74.00
   */
  B propagation(Consumer<PropagationBootstrap> config);

  /**
   * V00.76: declarative JWT-validation sub-builder. Adapter-symmetric — each
   * adapter installs the recorded state in its {@code install()} pass via the
   * ServiceLoader-discovered {@code JwtValidatorFactory} (or the explicit
   * {@code .validator(...)}). JWT validation is format work, not UI work, so all
   * three facades share it.
   *
   * @param config non-null lambda recording into a {@link JwtBootstrap}
   * @return this builder
   * @since 00.76.00
   */
  B jwt(Consumer<JwtBootstrap> config);

  /**
   * V00.77: declarative OAuth2 Relying-Party sub-builder, inherited by all three facades.
   * It records and validates only: no adapter installs a route, callback handler or device
   * grant from it, and no {@code jCustos-oauth2-*} module builds a client or a flow from it.
   * {@code install()} therefore reports {@code dx/oauth2-recorded-not-wired} - a WARNING, an
   * ERROR in STRICT, so STRICT refuses to boot - and lists nothing in
   * {@code JCustosRuntime.services()} (SB41, since 00.84.30; until then the state appeared there
   * as source {@code bootstrap-oauth2}). Build the flow yourself from {@code OAuth2ClientConfig}
   * and {@code HttpAuthorizationCodeFlow}, or drop the call. The facade stays JOSE-free.
   *
   * @param config non-null lambda recording into an {@link OAuth2Bootstrap}
   * @return this builder
   * @since 00.77.00
   */
  B oauth2(Consumer<OAuth2Bootstrap> config);

  /**
   * V00.78: declarative OIDC Relying-Party sub-builder (identity layer over the
   * V00.77 OAuth2 flows), inherited by all three facades. It records and validates only: no
   * adapter and no {@code jCustos-identity-oidc(-*)} module builds a client or a login flow from
   * it, so the nonce flag, {@code max_age}, {@code acr_values}, the mappers of
   * {@code .vendor(...)} and the post-logout redirect URI take no effect. {@code install()}
   * reports {@code dx/oidc-recorded-not-wired} - a WARNING, an ERROR in STRICT - and lists
   * nothing in {@code JCustosRuntime.services()} (SB41, since 00.84.30; until then the state
   * appeared there as source {@code bootstrap-oidc}). Build the callback from
   * {@code AbstractOAuth2CallbackView}, {@code HttpAuthorizationCodeFlow} and
   * {@code DefaultIdTokenValidator}, or drop the call. The facade stays JOSE-free.
   *
   * @param config non-null lambda recording into an {@link OidcBootstrap}
   * @return this builder
   * @since 00.78.00
   */
  B oidc(Consumer<OidcBootstrap> config);

  /**
   * V00.86 (S9, Architecture-WebAuthn 2.4): security keys, passkeys and second factors. Unlike
   * {@code .oauth2(...)}/{@code .oidc(...)} this sub-builder <em>wires</em>; {@code install()}
   * <ul>
   *   <li>checks the bundle and reports {@code webauthn/rp-id-origin-mismatch},
   *       {@code webauthn/insecure-origin}, {@code webauthn/in-memory-store},
   *       {@code webauthn/required-role-without-allowlist}, {@code webauthn/policy-conflict}
   *       ({@code totp/policy-conflict}), {@code webauthn/sign-in-gate-allow-all} and
   *       {@code webauthn/mds-stale}, plus the codes listed in
   *       {@code SecurityKeyDiagnosticCodes}; in {@code STRICT} every one of them but
   *       {@code webauthn/mds-stale} and the advisory findings is an ERROR and refuses the
   *       start;</li>
   *   <li>puts a {@code VersionBumpingRoleAssignmentStore} in front of the bundle's role store
   *       (or keeps the one passed) and registers a {@code SecurityKeyRequirementTracker} on it,
   *       so a role change ends the subject's sessions and a new requirement starts the
   *       enrolment period;</li>
   *   <li>wraps the registered {@code AuthorizationService} in a
   *       {@code WithholdingAuthorizationService} when the policy has a role with a
   *       requirement, so that such a role applies only to a session that proved an accepted
   *       factor of an account that meets the rule;</li>
   *   <li>registers the bundle - with the decorated role store, through which every role change
   *       must go - for {@code WebAuthnServices.registered()};</li>
   *   <li>in Vaadin, publishes the assurance store to {@code VaadinAuthenticationAssurance}
   *       (the bundle's, the one already published, or a new in-memory store).</li>
   * </ul>
   *
   * @param services the security-key services; non-null
   * @param config   non-null lambda recording into a {@link SecurityKeyBootstrap}
   * @return this builder
   * @since 00.86.00
   */
  @eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi
  default B securityKeys(eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices services,
                         Consumer<SecurityKeyBootstrap> config) {
    throw new UnsupportedOperationException(getClass().getName()
        + " does not support .securityKeys(...); extend AbstractJCustosBootstrap");
  }

  /**
   * {@link #securityKeys(eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices, Consumer)}
   * without further settings.
   *
   * @param services the security-key services; non-null
   * @return this builder
   * @since 00.86.00
   */
  @eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi
  default B securityKeys(eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices services) {
    return securityKeys(services, config -> { });
  }

  /**
   * V00.74: registers a logout service. Wired through
   * {@code JCustosServiceResolver.setLogoutService(...)} by
   * {@code install()}.
   *
   * <p>JS-SEC-124: when neither this call nor {@code META-INF/services}
   * supplies one, {@code install()} reports {@code logout/missing-service}
   * - a WARNING, an ERROR in PRODUCTION and STRICT.
   *
   * @param service non-null logout service
   * @return this builder
   * @since 00.74.00
   */
  B logout(LogoutService service);

  /**
   * V00.74: registers the brute-force / login-attempt policy.
   * Wired through {@code JCustosServiceResolver.setLoginAttemptPolicy(...)}
   * by {@code install()}.
   *
   * <p>JS-SEC-124: without this call the resolver's default applies, which
   * since 00.84.00 is a throttling {@code InMemoryLoginAttemptPolicy}.
   * Passing a {@code NoopLoginAttemptPolicy} switches throttling off;
   * {@code install()} reports that as {@code bruteforce/noop-policy} - a
   * WARNING, an ERROR in PRODUCTION and STRICT.
   *
   * <p>JS-SEC-166: an {@code InMemoryLoginAttemptPolicy} - also the default -
   * counts on one node only. With store-backed sessions
   * ({@code .sessions(s -> s.storeBacked(...))}) PRODUCTION and STRICT report
   * {@code bruteforce/in-memory-with-shared-sessions} (WARNING); several nodes
   * share a {@code StoreBackedLoginAttemptPolicy} over one
   * {@code LoginAttemptStore} instead. JS-SEC-062: a policy with an address limit
   * ({@code LoginAttemptLimits.perAddress()}) and no
   * {@link #clientAddress(ClientAddressResolver) client-address resolver} is
   * reported as {@code bruteforce/address-limit-without-resolver} (WARNING).
   * Neither applies to the standalone adapter. There, SB80: an
   * {@code InMemoryLoginAttemptPolicy} - also the default - ends with the
   * process, so a CLI started once per login never locks; {@code install()}
   * reports {@code bruteforce/in-memory-standalone} (WARNING in PRODUCTION and
   * STRICT, INFO otherwise). Pass a {@code StoreBackedLoginAttemptPolicy} over
   * a persistent {@code LoginAttemptStore} instead. Since 00.85.00 (exit review
   * RF02) both findings also cover a {@code StoreBackedLoginAttemptPolicy} over
   * a process-scoped store ({@code LoginAttemptStore.isProcessScoped()}), such
   * as {@code new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore())}.
   *
   * @param policy non-null login-attempt policy
   * @return this builder
   * @since 00.74.00
   */
  B bruteForce(LoginAttemptPolicy policy);

  /**
   * V00.84 (JS-SEC-061, CWE-348): registers how the client address is resolved.
   * Behind a reverse proxy pass {@code ClientAddressResolver.trustedProxies(...)}
   * with the proxy addresses so {@code X-Forwarded-For} is honoured from those
   * peers only; without this call the connection peer is the client. Each
   * proxy given there must append the address it saw to
   * {@code X-Forwarded-For} or replace the header: a proxy that passes the
   * client's header on unchanged (nginx without
   * {@code proxy_set_header X-Forwarded-For}) lets the client choose its
   * address (SB27, {@code docs/security/deployment/reverse-proxy.md}). Wired
   * through {@code JCustosServiceResolver.setClientAddressResolver(...)} by
   * {@code install()}. A login policy with an address limit makes the choice
   * mandatory: without this call or a registered resolver, {@code install()}
   * reports {@code bruteforce/address-limit-without-resolver}; an application
   * without a proxy confirms the connection peer with
   * {@code ClientAddressResolver.remoteAddress()}.
   *
   * @param resolver non-null resolver
   * @return this builder
   * @since 00.84.00
   */
  B clientAddress(ClientAddressResolver resolver);

  /**
   * V00.84 (R5, JS-SEC-066, CWE-778): registers how the correlation id of a
   * request is decided - the id that audit records and audit lines carry as
   * {@code corr=}. Without this call the resolver default applies: a
   * proxy-supplied {@code X-Request-ID} is taken only from a peer the
   * {@link #clientAddress(ClientAddressResolver) client-address resolver}
   * trusts, every other request gets a server-side UUID. Wired through
   * {@code JCustosServiceResolver.setCorrelationIdResolver(...)} by
   * {@code install()}.
   *
   * @param resolver non-null resolver, for example a
   *                 {@code TrustedPeerCorrelationIdResolver} with another header name
   * @return this builder
   * @since 00.84.00
   */
  B correlationIds(CorrelationIdResolver resolver);

  /**
   * V00.74: registers a rate-limit policy. Stored in DX state /
   * {@code JCustosRuntime} and consumed by adapter-DX modules
   * (e.g. REST handlers) — no global resolver setter exists for
   * this type.
   *
   * @param policy non-null rate-limit policy
   * @return this builder
   * @since 00.74.00
   */
  B rateLimit(RateLimitPolicy policy);

  /**
   * V00.74: registers an API-key authentication service. Stored in
   * DX state / {@code JCustosRuntime}; consumed by REST adapters
   * that wire the resolver themselves.
   *
   * @param service non-null API-key auth service
   * @return this builder
   * @since 00.74.00
   */
  B apiKeys(ApiKeyAuthenticationService service);

  /**
   * V00.74: registers a refresh-token service. Stored in DX state /
   * {@code JCustosRuntime}; consumed by REST adapters that wire
   * the rotation flow themselves.
   *
   * @param service non-null token service
   * @return this builder
   * @since 00.74.00
   */
  B refreshTokens(TokenService service);

  B mode(JCustosBootstrapMode mode);

  /**
   * Switches deny-by-default on or off for the whole application (JS-SEC-085,
   * CWE-1188): with {@code true} an element without a security annotation is
   * denied unless it carries {@code @PublicRoute}; with {@code false} it is
   * served to everyone (allow-by-omission). {@code install()} publishes the
   * value through {@code JCustosServiceResolver.setDenyByDefault}. When the
   * flag is off at install time, STRICT reports
   * {@code authorization/allow-by-omission} as an ERROR and refuses to boot,
   * PRODUCTION as a WARNING.
   *
   * @param enabled {@code true} for deny-by-default
   * @return this builder
   * @since 00.84.00
   */
  B denyByDefault(boolean enabled);

  JCustosRuntime install();
}
