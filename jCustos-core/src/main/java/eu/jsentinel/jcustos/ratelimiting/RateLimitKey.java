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
package eu.jsentinel.jcustos.ratelimiting;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Composite key under which {@link RateLimitStore} tracks event
 * timestamps for sliding-window rate-limiting.
 * <p>
 * The {@code scope} component is a free-form string that the policy
 * layer (planned for V00.70 Phase 7c) composes from whatever
 * dimensions the application wants to limit on — typical examples:
 * <ul>
 *   <li>{@code "ip:1.2.3.4"} — per source IP.</li>
 *   <li>{@code "subject:alice"} — per authenticated user.</li>
 *   <li>{@code "endpoint:POST /api/login"} — per HTTP endpoint.</li>
 *   <li>{@code "ip:1.2.3.4|endpoint:POST /api/login"} — combined.</li>
 * </ul>
 *
 * <p>Keeping the {@code scope} as an opaque string keeps the store
 * itself dimension-agnostic; the policy decides naming conventions
 * and is free to evolve them without changing the store contract.
 *
 * <p>{@link InMemoryRateLimitPolicy} does not hand the caller's key to the store
 * as it is (SB10, since 00.84.30): it puts its bucket namespace in front of the
 * scope ({@link InMemoryRateLimitPolicy#storeKey(RateLimitKey)}), so that two
 * policies with different windows never share a bucket. Scopes that start with
 * {@link InMemoryRateLimitPolicy#POLICY_SCOPE_PREFIX} are therefore reserved,
 * and so are those that start with
 * {@link InMemoryRateLimitPolicy#THROTTLE_SCOPE_PREFIX}, with and without an escalation.
 *
 * <h2>Size contract (since 00.87.00, SL017)</h2>
 * <p>A store bounds the <em>number</em> of keys it keeps (100 000 by default), and its keys are
 * client addresses, user names or paths an attacker chooses freely. A bound that counts entries
 * is no memory bound unless the size of each entry is bounded as well, so a key is of bounded
 * size whatever text the caller passes (CWE-770, CWE-400). A scope of at most
 * {@link #MAX_SCOPE_LENGTH} UTF-16 code units is kept as it is. A longer scope is replaced by a
 * form of fixed length: its dimension up to and including the first {@code ':'} - when that
 * colon lies within the first {@link #MAX_KEPT_DIMENSION_LENGTH} code units -, then
 * {@link #OVERLONG_SCOPE_MARKER} and the lower-case hexadecimal SHA-256 of the scope's UTF-8
 * bytes, for instance {@code subject:overlong-sha256:9f86d0...}. Different long scopes stay
 * different keys; the same long scope always gives the same key, and the bounded form is a
 * fixed point - {@code new RateLimitKey(t, k.scope())} equals {@code k}.</p>
 *
 * <p>The bucket namespace a {@link InMemoryRateLimitPolicy} puts in front of the scope - from
 * {@link InMemoryRateLimitPolicy#POLICY_SCOPE_PREFIX} to the first {@code |}, at most
 * {@link #MAX_NAMESPACE_LENGTH} code units - is kept as it is and the rest of the scope is
 * bounded on its own, so the store can still find a policy's buckets by their namespace and a
 * namespaced key is at most {@link #MAX_NAMESPACE_LENGTH} plus {@link #MAX_SCOPE_LENGTH} long.
 * Audit events ({@code RateLimitExceeded}) carry the bounded scope. Values taken from a request
 * may therefore be passed as they are; an application that wants to read them back in the audit
 * keeps its scopes within {@link #MAX_SCOPE_LENGTH}. A {@link RateLimitStore} that persists keys
 * (JDBC, Redis, Eclipse Store) keeps the bounded scope and never the caller's original text.</p>
 *
 * @param tenant tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
 * @param scope  non-blank dimension string; bounded as described above
 */
@ExperimentalJCustosApi
public record RateLimitKey(TenantId tenant, String scope) {

  /**
   * Longest scope, in UTF-16 code units, that a key keeps as it is: {@value}. A longer scope is
   * replaced by its bounded form, see the class description (SL017, CWE-770).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_SCOPE_LENGTH = 256;

  /**
   * Longest dimension, colon included, that the bounded form of an over-long scope keeps in
   * front of its digest: {@value} UTF-16 code units. A scope whose first {@code ':'} lies
   * further back is bounded to the digest alone.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_KEPT_DIMENSION_LENGTH = 64;

  /**
   * Longest bucket namespace of a {@link InMemoryRateLimitPolicy}, from
   * {@link InMemoryRateLimitPolicy#POLICY_SCOPE_PREFIX} to the closing {@code |} included, that
   * a key keeps in front of its bounded rest: {@value} UTF-16 code units. The policy refuses a
   * longer namespace at construction.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_NAMESPACE_LENGTH = 256;

  /**
   * Marker in front of the SHA-256 of an over-long scope in its bounded form: {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String OVERLONG_SCOPE_MARKER = "overlong-sha256:";

  /** Closes the bucket namespace of a policy; a policy id must not contain it. */
  private static final char NAMESPACE_END = '|';

  private static final char DIMENSION_END = ':';

  /**
   * Validates the record components, normalises a {@code null}
   * tenant to {@link TenantId#DEFAULT} and bounds an over-long scope
   * (since 00.87.00, see the class description).
   *
   * @param tenant tenant scope; {@code null} becomes DEFAULT
   * @param scope  non-blank scope
   */
  public RateLimitKey {
    tenant = tenant == null ? TenantId.DEFAULT : tenant;
    if (scope == null || scope.isBlank()) {
      throw new IllegalArgumentException("scope must not be blank");
    }
    scope = bounded(scope);
  }

  /** SL017 (CWE-770, CWE-400): the scope itself, or its bounded form; a fixed point. */
  private static String bounded(String scope) {
    if (scope.length() <= MAX_SCOPE_LENGTH) {
      return scope;
    }
    int namespace = namespaceLength(scope);
    String rest = scope.substring(namespace);
    if (rest.length() <= MAX_SCOPE_LENGTH) {
      return scope;
    }
    int colon = rest.indexOf(DIMENSION_END);
    String dimension = colon >= 0 && colon < MAX_KEPT_DIMENSION_LENGTH
        ? rest.substring(0, colon + 1)
        : "";
    return scope.substring(0, namespace) + dimension + OVERLONG_SCOPE_MARKER + sha256Hex(rest);
  }

  /** @return the length of a policy's bucket namespace at the start of {@code scope}, or 0 */
  private static int namespaceLength(String scope) {
    if (!scope.startsWith(InMemoryRateLimitPolicy.POLICY_SCOPE_PREFIX)) {
      return 0;
    }
    int end = scope.indexOf(NAMESPACE_END);
    return end >= 0 && end < MAX_NAMESPACE_LENGTH ? end + 1 : 0;
  }

  private static String sha256Hex(String text) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
          .digest(text.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException missing) {
      // every Java platform must provide SHA-256
      throw new IllegalStateException("SHA-256 is not available", missing);
    }
  }
}
