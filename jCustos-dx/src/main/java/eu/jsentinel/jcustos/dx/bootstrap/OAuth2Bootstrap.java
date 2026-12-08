package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore;
import eu.jsentinel.jcustos.oauth2.api.StateStore;

import java.net.URI;
import java.time.Duration;

/**
 * V00.77 declarative OAuth2 Relying-Party sub-builder, exposed via
 * {@code .oauth2(...)} on {@link CommonJCustosBootstrap}; all three adapter
 * facades inherit it. The DX layer records and validates the configuration (Konzept §11)
 * and nothing more: no adapter and no {@code jCustos-oauth2-*} module builds a client, a
 * callback route or a device grant from it, so none of the values below - PKCE, refresh
 * rotation, the state store included - reaches a flow. {@code install()} reports
 * {@code dx/oauth2-recorded-not-wired}, a WARNING and an ERROR in STRICT (SB41, since
 * 00.84.30). Pass the values to the {@code OAuth2ClientConfig} and the flow you build yourself.
 * This layer stays free of any JOSE / HTTP-client compile dependency.
 *
 * <p>STRICT mode raises for {@code oauth2/missing-client-id},
 * {@code oauth2/missing-token-endpoint}, {@code oauth2/endpoint-not-https} (any of the five
 * endpoints, since 00.84.30), {@code oauth2/redirect-uri-not-https} and
 * {@code dx/oauth2-recorded-not-wired}; an empty {@link #scope(String...)} is an INFO finding
 * only.
 *
 * @since 00.77.00
 */
public interface OAuth2Bootstrap {

  /** The RP's {@code client_id} (required — STRICT raises {@code oauth2/missing-client-id}). */
  OAuth2Bootstrap clientId(String clientId);

  /** How the RP authenticates to the token endpoint (default: public client + PKCE). */
  OAuth2Bootstrap clientAuthentication(ClientAuthentication auth);

  /** The authorization endpoint (start of the redirect flow). */
  OAuth2Bootstrap authorizationEndpoint(URI uri);

  /** The token endpoint (required — STRICT raises {@code oauth2/missing-token-endpoint}). */
  OAuth2Bootstrap tokenEndpoint(URI uri);

  /** The RFC 7009 revocation endpoint. */
  OAuth2Bootstrap revocationEndpoint(URI uri);

  /** The RFC 7662 introspection endpoint. */
  OAuth2Bootstrap introspectionEndpoint(URI uri);

  /** The RFC 8628 device-authorization endpoint. */
  OAuth2Bootstrap deviceAuthorizationEndpoint(URI uri);

  /** The registered redirect URI (must be https or http://localhost* — STRICT-checked). */
  OAuth2Bootstrap redirectUri(URI uri);

  /** The requested scopes (empty → INFO {@code oauth2/scope-empty}). */
  OAuth2Bootstrap scope(String... scopes);

  /**
   * Whether PKCE is required (default true). Recorded only: STRICT and PRODUCTION report a
   * public client with {@code false} as {@code oauth2/public-client-without-pkce}, but no flow
   * reads the flag (SB41).
   */
  OAuth2Bootstrap pkceRequired(boolean required);

  /** Whether refresh tokens rotate with reuse-detection (default true). Recorded only (SB41). */
  OAuth2Bootstrap refreshTokenRotation(boolean rotate);

  /** The state / PKCE-verifier store (adapter default when omitted). */
  OAuth2Bootstrap stateStore(StateStore store);

  /** The TTL for bound state entries. */
  OAuth2Bootstrap stateTtl(Duration ttl);

  /** The refresh-token family store backing reuse-detection. */
  OAuth2Bootstrap refreshTokenFamilyStore(RefreshTokenFamilyStore store);

  /** The introspection-decision cache TTL. */
  OAuth2Bootstrap introspectionCacheTtl(Duration ttl);
}
