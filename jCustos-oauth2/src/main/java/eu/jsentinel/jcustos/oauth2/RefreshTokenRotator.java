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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;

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
 * <p><b>Concurrent refreshes with the same token (ER52, decision ER52-D1).</b> Two requests of
 * one client (two browser tabs, say) may present the same current refresh token at the same
 * time. Both would pass {@code detectReuse}; an authorisation server that tolerates reuse within
 * a grace period (Keycloak, Auth0) would answer both, and the second
 * {@code consumeAndRotate} would see a stale hash and revoke the family - a self-inflicted
 * logout. Calls with the same family and the same presented token are therefore coalesced
 * while one of them is in flight: the first runs the pre-check, the token-endpoint call and the
 * rotation; the others wait for it and receive the same outcome, each with its own copy of the
 * new refresh token, so a caller that destroys its {@link SecretValue} does not destroy anyone
 * else's. The token endpoint is called once. If the call in flight throws, every waiting caller
 * receives the same exception; nothing is rotated.
 *
 * <p>The coalescing is not a grace period. It ends the moment the call in flight has finished:
 * a token presented again afterwards is a replay, reaches {@code detectReuse} and revokes the
 * family exactly as before. The remaining window is the duration of one token-endpoint call, in
 * which a replay is indistinguishable from a second tab. The coalescing works within one JVM and
 * one rotator instance only; relying parties running several nodes against a shared
 * {@link RefreshTokenFamilyStore} need sticky sessions (or a store-level mechanism) for
 * concurrent refreshes of one family to meet on the same node, otherwise the family is still
 * revoked.
 *
 * <p>Only token hashes leave this class; raw refresh-token values are never
 * stored or logged. The coalescing state is keyed by the family id and the token hash.
 *
 * @since 00.77.00
 */
public final class RefreshTokenRotator {

  private final TokenEndpointClient endpoint;
  private final RefreshTokenFamilyStore familyStore;
  /** ER52: the rotations in flight, keyed by family and presented-token hash. */
  private final ConcurrentHashMap<FlightKey, Flight> inFlight = new ConcurrentHashMap<>();

  public RefreshTokenRotator(TokenEndpointClient endpoint, RefreshTokenFamilyStore familyStore) {
    this.endpoint = Objects.requireNonNull(endpoint, "endpoint");
    this.familyStore = Objects.requireNonNull(familyStore, "familyStore");
  }

  /**
   * Refreshes the access token for {@code familyId} using {@code presentedRefreshToken}
   * and rotates the family.
   *
   * <p>A call that presents the same token for the same family while another such call is in
   * flight waits for that call and receives the same outcome instead of being treated as a
   * replay (see the class documentation, ER52). The refresh token in a successful outcome is
   * a {@link SecretValue} of the caller's own; the presented token is never destroyed.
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
    FlightKey key = new FlightKey(familyId, presentedHash);

    // ER52: join a rotation with the same family and token that is already in flight. The
    // join is registered inside compute(), so it cannot interleave with the owner's removal.
    Flight own = new Flight();
    Flight[] joined = new Flight[1];
    inFlight.compute(key, (k, existing) -> {
      if (existing == null) {
        return own;
      }
      existing.join();
      joined[0] = existing;
      return existing;
    });
    if (joined[0] != null) {
      return joined[0].awaitCopy();
    }

    try {
      Result<TokenResponse, OAuth2Error> result =
          rotateOnce(familyId, presentedRefreshToken, presentedHash);
      own.complete(result);
      return result;
    } catch (RuntimeException | Error e) {
      own.fail(e);
      throw e;
    } finally {
      // complete before removing: a caller that joins in between still receives the outcome;
      // one that arrives after the removal is a replay and meets detectReuse.
      inFlight.remove(key, own);
      own.release();
    }
  }

  private Result<TokenResponse, OAuth2Error> rotateOnce(String familyId,
                                                        SecretValue presentedRefreshToken,
                                                        String presentedHash) {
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

  /** A copy of {@code tokens} whose refresh token is a {@link SecretValue} of its own. */
  private static TokenResponse copyOf(TokenResponse tokens) {
    return new TokenResponse(tokens.accessToken(),
        tokens.refreshToken().map(RefreshTokenRotator::copyOf),
        tokens.idToken(), tokens.tokenType(), tokens.expiresAt(), tokens.scopes());
  }

  /** A copy of {@code secret}; the temporary {@code char[]} is zeroed. */
  private static SecretValue copyOf(SecretValue secret) {
    char[] chars = secret.asChars();
    try {
      return SecretValue.ofChars(chars);
    } finally {
      Arrays.fill(chars, '\0');
    }
  }

  /** Identifies a rotation in flight: the family and the hash of the presented token. */
  private record FlightKey(String familyId, String presentedHash) { }

  /**
   * One rotation in flight (ER52). The owner completes it with its outcome; callers that join
   * wait for it and take a copy. The flight keeps a private copy of the new refresh token for
   * them, which is destroyed once the owner and every joined caller have released the flight.
   * Joins happen only while the flight is mapped, so the holder count cannot rise again once
   * it has reached zero.
   */
  private static final class Flight {

    private final CompletableFuture<Result<TokenResponse, OAuth2Error>> outcome =
        new CompletableFuture<>();
    private int holders = 1;
    private TokenResponse shared;

    synchronized void join() {
      holders++;
    }

    void complete(Result<TokenResponse, OAuth2Error> result) {
      Optional<TokenResponse> success = result.toOptional();
      if (success.isEmpty()) {
        outcome.complete(result);
        return;
      }
      TokenResponse copy = copyOf(success.get());
      synchronized (this) {
        shared = copy;
      }
      outcome.complete(Result.success(copy));
    }

    void fail(Throwable failure) {
      outcome.completeExceptionally(failure);
    }

    /** Waits for the owner and returns the outcome with a refresh token of the caller's own. */
    Result<TokenResponse, OAuth2Error> awaitCopy() {
      try {
        Result<TokenResponse, OAuth2Error> result = outcome.join();
        Optional<TokenResponse> success = result.toOptional();
        return success.isEmpty() ? result : Result.success(copyOf(success.get()));
      } catch (CompletionException e) {
        Throwable cause = e.getCause();
        if (cause instanceof RuntimeException runtime) {
          throw runtime;
        }
        if (cause instanceof Error error) {
          throw error;
        }
        throw e;
      } finally {
        release();
      }
    }

    synchronized void release() {
      holders--;
      if (holders == 0 && shared != null) {
        shared.refreshToken().ifPresent(SecretValue::destroy);
        shared = null;
      }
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
