/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.credential.propagation.rest;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.OidcAccessToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.jwt.api.JoseLimits;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.rest.BearerTokenExtractor;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.util.json.BoundedJson;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

/**
 * Request-scope filter that binds the inbound Bearer token into a
 * {@link TokenCredentialStore} and clears it in the {@code finally}
 * block, so the credential is available to the handler and downstream
 * propagating wrappers for exactly the duration of the request.
 *
 * <p>Pattern parallel to {@code RestJCustosVersionFilter}.
 *
 * <p><strong>Where to wire it (SB61, CWE-488/CWE-226).</strong> The
 * recommended place is the <em>outermost</em> step of every route, after
 * {@code RestJCustosVersionFilter} and around the authorisation filter and
 * the handler. It may also run inside
 * {@code RestAuthorizationFilter.authorizeAndHandle(...)}, around the handler
 * alone - that is the nesting in which step 1 below finds the credential the
 * subject resolver bound. In that nesting a request the authorisation filter
 * refuses never reaches this filter; since 00.84.30
 * {@code RestAuthorizationFilter} (like {@code RestAuthenticationFilter})
 * therefore restores the REST credential slot
 * ({@link ThreadLocalTokenCredentialStore}) to its state on entry when it
 * returns, so a credential the resolver bound does not outlive a refused
 * request on a pooled worker thread.
 *
 * <p><strong>The scope starts on entry (SB61).</strong> A request without a
 * usable bearer token - no {@code Authorization} header, another scheme such
 * as {@code Basic}, or {@code Authorization} on more than one line
 * (JS-SEC-113) - runs its handler with an <em>empty</em> slot: whatever the
 * worker thread still carries is cleared before the handler starts. Code that
 * binds a credential from another source (a session cookie, say) must
 * therefore bind it inside the handler, not before this filter.
 *
 * <p><strong>What is bound (JS-SEC-151, CWE-441).</strong> Since 00.84.00
 * {@code PassThroughStrategy} forwards a token for a declared audience
 * ({@code @PropagateToken(audience = ...)}) only when the token is
 * <em>known</em> to be issued for that audience. A bare
 * {@link BearerToken} knows nothing about its audience, so behind a filter
 * that binds nothing else such a call forwards nothing. The filter therefore
 * binds the most informed credential it can get, in this order:
 * <ol>
 *   <li>A credential that is already bound for the very token of the
 *       request - typically an
 *       {@link OidcAccessToken#fromValidated(String, ValidatedJwt)} the
 *       subject resolver bound when it validated the token - is kept. It is
 *       not replaced by a credential that knows less.</li>
 *   <li>With a {@link JwtValidator} - the one passed to
 *       {@link #RestTokenCredentialFilter(TokenCredentialStore, JwtValidator)},
 *       otherwise the one a {@code .jwt(...)} bootstrap installed
 *       ({@link JCustosServiceResolver#findJwtValidator()}, looked up per
 *       request) - a token the validator accepts is bound as
 *       {@code OidcAccessToken.fromValidated(...)}: expiry, issuer hash and
 *       the validated {@code aud} claim are known.</li>
 *   <li>Otherwise - no validator, or the validator does not accept the
 *       token - the token is bound as a {@link BearerToken} of unknown
 *       audience, as before 00.84.00. Pass-through forwards such a token
 *       only for calls that declare no audience.</li>
 * </ol>
 * The filter never states an audience the validator did not confirm, and it
 * does not authenticate: whether the request is served at all remains the
 * decision of the authentication and authorisation filters.
 *
 * <p><strong>Only one spelling of a signed or encrypted token is bound
 * (SL189, CWE-347, CWE-20, decision SL189-D1, since 00.87.00).</strong> A
 * value with the segment count of a compact JWS or JWE (three or five
 * dot-separated parts) that is not canonical in the sense of
 * {@link JoseLimits#isCanonicalCompact(String, int)} - padding, a character
 * outside base64url, an empty segment - is not bound at all: the handler runs
 * with an empty slot, as for a request without a bearer token, with or
 * without a validator. Up to 00.86.00 such a value, which the validators
 * refuse, was bound as a {@link BearerToken}; {@code token + "!"},
 * {@code token + "!!"} and so on each reached a token-exchange strategy under
 * a raw value of their own and cost one exchange request per variant. Opaque
 * tokens of another shape are bound as before.
 *
 * <p><strong>Unused bits (RF02, decision RF02-D1).</strong> A value of
 * base64url characters only that is not canonical base64url per segment - a
 * last character with set unused bits, a segment of length 1 modulo 4 - is
 * not bound either when its first segment is a JOSE header (decodes to a JSON
 * object): it is a bit variant of a signed or encrypted token, whose header
 * cannot be altered without breaking the signature or the authentication tag.
 * A value whose first segment is no JOSE header - an opaque token that merely
 * has two or four dots, such as a PASETO {@code v4.local.…} token - is bound
 * as before.
 *
 * @since 00.74.00
 */
@ExperimentalJCustosApi
public final class RestTokenCredentialFilter implements HasLogger {

  /** Log code: a non-canonical spelling of a compact JWS or JWE is not bound (SL189). */
  static final String INBOUND_TOKEN_NOT_CANONICAL = "propagation/inbound-token-not-canonical";

  private final BearerTokenExtractor extractor = new BearerTokenExtractor();
  private final TokenCredentialStore store;
  /** Explicit validator, or {@code null} to look the installed one up per request. */
  private final JwtValidator validator;

  /**
   * Creates a filter that validates through the {@link JwtValidator} a
   * bootstrap installed, if there is one, and binds a {@link BearerToken} of
   * unknown audience otherwise.
   *
   * @param store the credential store to bind into; non-null
   */
  public RestTokenCredentialFilter(TokenCredentialStore store) {
    this.store = Objects.requireNonNull(store, "store");
    this.validator = null;
  }

  /**
   * Creates a filter that validates inbound tokens through
   * {@code validator}, so that a valid token is bound with its audience
   * (JS-SEC-151).
   *
   * @param store     the credential store to bind into; non-null
   * @param validator the validator for inbound bearer tokens; non-null
   * @since 00.84.00
   */
  public RestTokenCredentialFilter(TokenCredentialStore store, JwtValidator validator) {
    this.store = Objects.requireNonNull(store, "store");
    this.validator = Objects.requireNonNull(validator, "validator");
  }

  /**
   * Binds the Bearer token (if any) and runs the supplied handler. A request
   * without a usable Bearer token starts the handler with an empty slot
   * (SB61): a credential left on the worker thread by an earlier request is
   * never visible to it. The slot is cleared regardless of how the handler
   * returns — normal or exceptional — and also when binding itself fails.
   *
   * @param request the incoming request
   * @param handler the downstream work to run
   */
  public void runWithCredential(RestRequest request, Runnable handler) {
    Objects.requireNonNull(request, "request");
    Objects.requireNonNull(handler, "handler");
    Optional<String> bearer = extractor.extract(request);
    try {
      if (bearer.isPresent()) {
        bind(bearer.get());
      } else {
        // SB61 (CWE-488): no usable bearer - the handler starts with an empty slot, never with
        // the credential an earlier request left on this worker thread.
        store.clear();
      }
      handler.run();
    } finally {
      store.clear();
    }
  }

  private void bind(String value) {
    // SL189 (CWE-347, CWE-20, decision SL189-D1): a value shaped like a compact JWS or JWE but not
    // in its canonical spelling is a variant of a token, not a token - the validators refuse it,
    // and bound as a BearerToken it would reach the exchange strategies under a raw value of its
    // own (one exchange request per variant). Nothing is bound; the handler sees an empty slot.
    if (isNonCanonicalJose(value)) {
      logger().debug("{}: the bearer token is not bound", INBOUND_TOKEN_NOT_CANONICAL);
      store.clear();
      return;
    }
    // JS-SEC-151: a credential already bound for this very token knows at least as much as
    // anything derived here - keep it instead of downgrading it to an unknown audience.
    Optional<TokenCredential> bound = store.current();
    if (bound.isPresent()
        && bound.get().isForwardableAsSubjectToken()
        && bound.get().value().equals(value)) {
      return;
    }
    store.bind(validated(value)
        .<TokenCredential>map(jwt -> OidcAccessToken.fromValidated(value, jwt))
        .orElseGet(() -> new BearerToken(value)));
  }

  /**
   * @return {@code true} if {@code value} has the segment count of a compact JWS or JWE and is
   *         not in its canonical spelling (SL189)
   */
  static boolean isNonCanonicalJose(String value) {
    int segments = JoseLimits.countSegments(value);
    if (segments != JoseLimits.JWS_SEGMENTS && segments != JoseLimits.JWE_SEGMENTS) {
      return false;
    }
    if (JoseLimits.isCanonicalCompact(value, segments)) {
      return false;
    }
    // SL189: a character outside base64url or an empty segment. RF02 (decision RF02-D1): a
    // base64url value that is not canonical per segment is a bit variant of a token only when it
    // carries a JOSE header; an opaque value of that shape (PASETO v4.local...) stays bindable.
    return !JoseLimits.isBase64UrlCompact(value, segments) || hasJoseHeader(value);
  }

  /**
   * @return {@code true} if the first segment of {@code value} decodes, as base64url, to a JSON
   *         object - the protected header of a JWS or JWE (RFC 7515 §7.1, RFC 7516 §7.1)
   */
  private static boolean hasJoseHeader(String value) {
    String header = value.substring(0, value.indexOf('.'));
    byte[] decoded;
    try {
      decoded = Base64.getUrlDecoder().decode(header);
    } catch (IllegalArgumentException notBase64Url) {
      // a segment of length 1 modulo 4 carries no whole byte - no header of a real token
      return false;
    }
    return BoundedJson.parseObject(new String(decoded, StandardCharsets.UTF_8)).isSuccess();
  }

  /**
   * @return the validation result when a validator is available and accepts the token;
   *         empty in every other case - the audience then stays unknown
   */
  private Optional<ValidatedJwt> validated(String value) {
    JwtValidator effective = validator != null
        ? validator
        : JCustosServiceResolver.findJwtValidator().orElse(null);
    if (effective == null) {
      return Optional.empty();
    }
    try {
      Result<ValidatedJwt, JwtValidationError> result = effective.validate(value);
      if (result == null) {
        return Optional.empty();
      }
      Optional<ValidatedJwt> jwt = result.toOptional();
      if (jwt.isEmpty()) {
        // Opaque tokens and rejected JWTs end here on every request: debug, and never the token.
        logger().debug("propagation/inbound-token-not-validated: the bearer token is bound "
            + "with an unknown audience");
      }
      return jwt;
    } catch (RuntimeException validatorFailure) {
      // The exception text may quote the token: log the type only.
      logger().warn("propagation/inbound-validator-failed: {}; the bearer token is bound with "
          + "an unknown audience", validatorFailure.getClass().getName());
      return Optional.empty();
    }
  }
}
