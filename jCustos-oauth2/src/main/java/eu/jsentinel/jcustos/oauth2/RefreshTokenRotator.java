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
package eu.jsentinel.jcustos.oauth2;

/*-
 * #%L
 * jCustos OAuth2 — RP flows (token endpoint, auth-code, refresh, device)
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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore;
import eu.jsentinel.jcustos.oauth2.api.TokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.api.TokenResponse;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;

/**
 * Refresh-token rotation with reuse-detection (BCP 9700 §4.13.2, V00.77). A
 * refresh is performed against the {@link TokenEndpointClient}; the presented
 * and newly-issued refresh tokens are tracked by hash in the
 * {@link RefreshTokenFamilyStore}. A replayed (already-rotated) refresh token is
 * detected <em>before</em> it is forwarded to the authorization server
 * ({@link RefreshTokenFamilyStore#detectReuse}); on that theft signal the whole
 * family is revoked and the rotation fails with
 * {@link OAuth2Error.RefreshTokenFamilyRevoked} — independent of whether the
 * authorization server itself rejects the replayed token.
 *
 * <p>Only token hashes leave this class; raw refresh-token values are never
 * stored or logged.
 *
 * @since 00.77.00
 */
public final class RefreshTokenRotator {

  private final TokenEndpointClient endpoint;
  private final RefreshTokenFamilyStore familyStore;

  public RefreshTokenRotator(TokenEndpointClient endpoint, RefreshTokenFamilyStore familyStore) {
    this.endpoint = Objects.requireNonNull(endpoint, "endpoint");
    this.familyStore = Objects.requireNonNull(familyStore, "familyStore");
  }

  /**
   * Refreshes the access token for {@code familyId} using {@code presentedRefreshToken}
   * and rotates the family.
   *
   * @param familyId              the token-family identifier (e.g. the subject id)
   * @param presentedRefreshToken the refresh token the client presented
   * @return the new tokens on success, or an {@link OAuth2Error} (including
   *         {@link OAuth2Error.RefreshTokenFamilyRevoked} on reuse-detection)
   */
  public Result<TokenResponse, OAuth2Error> rotate(String familyId, SecretValue presentedRefreshToken) {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(presentedRefreshToken, "presentedRefreshToken");
    String presentedHash = sha256Hex(presentedRefreshToken);

    // R-EXIT-1: detect a replayed (already-rotated) token BEFORE forwarding it to
    // the AS. A correctly-rotating AS rejects a replayed token, so gating the
    // family revoke on AS success would never fire on the theft path. Revoke now,
    // and never forward a replayed token onward.
    if (familyStore.detectReuse(familyId, presentedHash)
        == RefreshTokenFamilyStore.RotationResult.REUSE_DETECTED) {
      return Result.failure(new OAuth2Error.RefreshTokenFamilyRevoked());
    }

    Result<TokenResponse, OAuth2Error> result = endpoint.refresh(presentedRefreshToken);
    Optional<TokenResponse> success = result.toOptional();
    if (success.isEmpty()) {
      // a current token the AS rejected for a non-reuse reason (e.g. expired) —
      // do not revoke the family.
      return result;
    }

    TokenResponse tokens = success.get();
    // ER54 (CWE-316): the new refresh token stays a SecretValue the caller owns; only the
    // temporary UTF-8 copy hashed here is zeroed.
    String newHash = tokens.refreshToken()
        .map(RefreshTokenRotator::sha256Hex)
        .orElse(presentedHash);

    RefreshTokenFamilyStore.RotationResult rotation =
        familyStore.consumeAndRotate(familyId, presentedHash, newHash);
    if (rotation == RefreshTokenFamilyStore.RotationResult.REUSE_DETECTED) {
      return Result.failure(new OAuth2Error.RefreshTokenFamilyRevoked());
    }
    return Result.success(tokens);
  }

  /**
   * Registers the initial refresh token of a freshly-issued family. Only its SHA-256 hash is
   * recorded; the temporary UTF-8 copy of the token is zeroed, the {@link SecretValue} itself
   * stays the caller's and is not destroyed.
   *
   * @param familyId          the token-family identifier (e.g. the subject id)
   * @param refreshTokenValue the refresh token the authorization server issued first, for
   *                          instance {@code TokenResponse.refreshToken()} of the code exchange
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public void registerInitial(String familyId, SecretValue refreshTokenValue) {
    Objects.requireNonNull(familyId, "familyId");
    Objects.requireNonNull(refreshTokenValue, "refreshTokenValue");
    familyStore.recordIssued(familyId, sha256Hex(refreshTokenValue));
  }

  /**
   * Registers the initial refresh token of a freshly-issued family.
   *
   * @param familyId          the token-family identifier (e.g. the subject id)
   * @param refreshTokenValue the refresh token as a {@code String}
   * @deprecated since 00.87.00 (ER54, CWE-316): a {@code String} cannot be zeroed. Use
   *     {@link #registerInitial(String, SecretValue)}; this overload delegates to it.
   */
  @Deprecated(since = "00.87.00")
  public void registerInitial(String familyId, String refreshTokenValue) {
    Objects.requireNonNull(refreshTokenValue, "refreshTokenValue");
    try (SecretValue secret = SecretValue.ofString(refreshTokenValue)) {
      registerInitial(familyId, secret);
    }
  }

  /** The SHA-256 hash of {@code secret}; the UTF-8 copy it is computed from is zeroed. */
  private static String sha256Hex(SecretValue secret) {
    byte[] bytes = secret.asUtf8Bytes();
    try {
      return sha256Hex(bytes);
    } finally {
      Arrays.fill(bytes, (byte) 0);
    }
  }

  private static String sha256Hex(byte[] bytes) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }
}
