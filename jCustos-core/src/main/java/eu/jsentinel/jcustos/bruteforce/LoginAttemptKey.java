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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.net.AddressBucket;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.util.Comparator;

/**
 * Composite key under which {@link LoginAttemptStore} tracks
 * failed-attempt counters and the last failure instant.
 * <p>
 * A key built with the constructor counts one user name from one client
 * address - the {@code (tenant, user, address)} tuple. It does not see an
 * attacker who hops addresses against one account, nor one who cycles user
 * names from one address. The two factories below build the keys that do;
 * {@link StoreBackedLoginAttemptPolicy} asks all of them per attempt and
 * refuses as soon as one of them is locked.
 *
 * <p><strong>Account keys (JS-SEC-166, CWE-307).</strong> A key built by
 * {@link #forAccount(TenantId, String)} counts the failures of one account
 * across all client addresses - the user-name counter of
 * {@link InMemoryLoginAttemptPolicy}. Its {@code userId} is
 * {@link #ACCOUNT_USER_ID_PREFIX} followed by the canonical user name and its
 * {@code ip} the reserved {@link #ANY_ADDRESS}, so a store keeps it like any
 * other key and the Eclipse-Store format is unchanged.
 *
 * <p><strong>Address keys (JS-SEC-062, CWE-307).</strong> A key built by
 * {@link #forAddress(TenantId, String)} counts the failures of one client
 * address - for IPv6 one prefix - across all accounts. It is an ordinary key
 * whose {@code userId} is the reserved {@link #ADDRESS_USER_ID}, so a store
 * keeps it like any other - the Eclipse-Store format is unchanged. No account can own that
 * user id: {@link #accountUserId(String)} rewrites every user name that
 * starts with {@link #RESERVED_PREFIX}, and
 * {@link StoreBackedLoginAttemptPolicy} passes every user name through it.
 *
 * <p><strong>Reserved user ids.</strong> A user id that starts with exactly one
 * {@link #RESERVED_PREFIX} belongs to a factory key: {@link #ADDRESS_USER_ID},
 * every id that starts with {@link #ACCOUNT_USER_ID_PREFIX}, and - since
 * 00.87.00 - {@link #ANONYMOUS_USER_ID}, the tuple key of an attempt without a
 * user name. The user id of
 * a tuple key passes through {@link #accountUserId(String)} and therefore either
 * does not start with the prefix or starts with it twice, so the three kinds of
 * key never share a counter.
 *
 * <p><strong>Size (SB06, CWE-770).</strong> A store bounds the number of keys it
 * keeps; this record bounds their size. The constructor refuses a
 * {@code userId} longer than {@link #MAX_USER_ID_LENGTH} and an {@code ip}
 * longer than {@link #MAX_IP_LENGTH}. Both shipped policies bound the user
 * name with {@link SubjectKeyCanonicalizer#boundedKey(String)} and the address
 * at {@link AddressBucket#MAX_TEXT_LENGTH} before they build a key, so every
 * key they build is accepted; the check is the last barrier for keys built
 * through the public API.
 *
 * @param tenant tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
 * @param userId username dimension; non-blank
 * @param ip     client-address dimension; non-blank
 */
@ExperimentalJCustosApi
public record LoginAttemptKey(TenantId tenant, String userId, String ip)
    implements Comparable<LoginAttemptKey> {

  /**
   * The order of {@link #compareTo}: tenant value, user id, address - consistent with
   * {@link #equals}.
   */
  private static final Comparator<LoginAttemptKey> ORDER =
      Comparator.<LoginAttemptKey, String>comparing(key -> key.tenant().value())
          .thenComparing(LoginAttemptKey::userId)
          .thenComparing(LoginAttemptKey::ip);

  /**
   * First character of every reserved user id: {@value}. An account user
   * id that starts with it is escaped by {@link #accountUserId(String)}.
   *
   * @since 00.84.00
   */
  public static final String RESERVED_PREFIX = "#";

  /**
   * The {@code userId} of every address key (JS-SEC-062): {@value}.
   *
   * @since 00.84.00
   */
  public static final String ADDRESS_USER_ID = RESERVED_PREFIX + "address";

  /**
   * Start of the {@code userId} of every account key (JS-SEC-166): {@value}. The
   * canonical user name follows it unchanged.
   *
   * @since 00.84.00
   */
  public static final String ACCOUNT_USER_ID_PREFIX = RESERVED_PREFIX + "account:";

  /**
   * The {@code userId} of the tuple key of an attempt without a user name (SL010, CWE-645):
   * {@value}. {@link StoreBackedLoginAttemptPolicy} counts such an attempt on
   * {@code (tenant, ANONYMOUS_USER_ID, address)} and on no account key, so nameless attempts
   * from different addresses count apart, and no account - not even one named {@code "-"},
   * which stood for a missing name until 00.87.00 - shares their counter.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String ANONYMOUS_USER_ID = RESERVED_PREFIX + "anonymous";

  /**
   * The {@code ip} of every account key (JS-SEC-166): {@value}. An account key
   * counts the failures from every address.
   *
   * @since 00.84.00
   */
  public static final String ANY_ADDRESS = RESERVED_PREFIX + "any";

  /**
   * Longest {@code userId} the constructor accepts (SB06, CWE-770): the
   * longest canonical user name, {@link SubjectKeyCanonicalizer#MAX_KEY_LENGTH},
   * behind {@link #ACCOUNT_USER_ID_PREFIX} - 265 code units. The escape of
   * {@link #accountUserId(String)} adds one character only, so the key of a
   * user name the policies have bounded is never refused.
   *
   * @since 00.84.30
   */
  public static final int MAX_USER_ID_LENGTH =
      ACCOUNT_USER_ID_PREFIX.length() + SubjectKeyCanonicalizer.MAX_KEY_LENGTH;

  /**
   * Longest {@code ip} the constructor accepts (SB06, CWE-770):
   * {@link AddressBucket#MAX_TEXT_LENGTH}, the bound the policies apply to the
   * address text and to the address bucket.
   *
   * @since 00.84.30
   */
  public static final int MAX_IP_LENGTH = AddressBucket.MAX_TEXT_LENGTH;

  /**
   * Validates the record components and normalises a {@code null}
   * tenant to {@link TenantId#DEFAULT}.
   *
   * @param tenant tenant scope; {@code null} becomes DEFAULT
   * @param userId non-blank username, at most {@link #MAX_USER_ID_LENGTH} code units
   * @param ip     non-blank client address, at most {@link #MAX_IP_LENGTH} code units
   * @throws IllegalArgumentException when {@code userId} or {@code ip} is blank or too long
   */
  public LoginAttemptKey {
    tenant = tenant == null ? TenantId.DEFAULT : tenant;
    if (userId == null || userId.isBlank()) {
      throw new IllegalArgumentException("userId must not be blank");
    }
    if (userId.length() > MAX_USER_ID_LENGTH) {
      // SB06 (CWE-770): the length only - an over-long value does not belong in a message
      throw new IllegalArgumentException("userId must not be longer than " + MAX_USER_ID_LENGTH
          + " characters: " + userId.length());
    }
    if (ip == null || ip.isBlank()) {
      throw new IllegalArgumentException("ip must not be blank");
    }
    if (ip.length() > MAX_IP_LENGTH) {
      throw new IllegalArgumentException("ip must not be longer than " + MAX_IP_LENGTH
          + " characters: " + ip.length());
    }
  }

  /**
   * The key that counts the failures of {@code ip} across all accounts
   * (JS-SEC-062, CWE-307). {@link StoreBackedLoginAttemptPolicy} passes the
   * address's bucket, {@link LoginAttemptLimits.AddressLimit#bucketOf(String)}:
   * the exact IPv4 address or the IPv6 prefix, such as
   * {@code 2001:db8:1:2::/64}. This factory uses {@code ip} as it is given.
   *
   * @param tenant tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
   * @param ip     non-blank client address or address bucket
   * @return the address key
   * @since 00.84.00
   */
  public static LoginAttemptKey forAddress(TenantId tenant, String ip) {
    return new LoginAttemptKey(tenant, ADDRESS_USER_ID, ip);
  }

  /**
   * The key that counts the failures of one account across all client
   * addresses (JS-SEC-166, CWE-307): {@code userId} is
   * {@link #ACCOUNT_USER_ID_PREFIX} followed by {@code canonicalUserName},
   * {@code ip} is {@link #ANY_ADDRESS}. The mapping is injective, and the
   * user id starts with exactly one {@link #RESERVED_PREFIX}, so the key never
   * equals a tuple key or an address key.
   *
   * @param tenant            tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
   * @param canonicalUserName the user name after canonicalisation; non-blank, at most
   *                          {@link SubjectKeyCanonicalizer#MAX_KEY_LENGTH} code units
   * @return the account key
   * @throws IllegalArgumentException when the name is blank or longer than
   *                                  {@link SubjectKeyCanonicalizer#MAX_KEY_LENGTH}
   * @since 00.84.00
   */
  public static LoginAttemptKey forAccount(TenantId tenant, String canonicalUserName) {
    if (canonicalUserName == null || canonicalUserName.isBlank()) {
      throw new IllegalArgumentException("canonicalUserName must not be blank");
    }
    return new LoginAttemptKey(tenant, ACCOUNT_USER_ID_PREFIX + canonicalUserName, ANY_ADDRESS);
  }

  /**
   * Maps a canonical user name onto the {@code userId} of its <em>tuple</em> key - the
   * {@code (tenant, user, address)} key built with the constructor - not of its account key,
   * which {@link #forAccount(TenantId, String)} builds from the canonical user name itself.
   * A name that starts with {@link #RESERVED_PREFIX} gets the prefix once
   * more; every other name stays as it is. The mapping is injective and
   * never yields a reserved user id - {@link #ADDRESS_USER_ID} or one that
   * starts with {@link #ACCOUNT_USER_ID_PREFIX}; an escaped name starts with
   * the prefix twice - so no tuple key can share the counter of an address or
   * of an account key.
   *
   * <p>A store or policy that builds the keys of {@link StoreBackedLoginAttemptPolicy} itself
   * uses {@code new LoginAttemptKey(tenant, accountUserId(name), address)} for the tuple key
   * and {@code forAccount(tenant, name)} for the account key. Passing the result of this
   * method to {@code forAccount} builds, for a name that starts with {@link #RESERVED_PREFIX},
   * a key the policy never asks for.
   *
   * @param canonicalUserName the user name after canonicalisation; non-null
   * @return the {@code userId} of the tuple key
   * @since 00.84.00
   */
  public static String accountUserId(String canonicalUserName) {
    return canonicalUserName.startsWith(RESERVED_PREFIX)
        ? RESERVED_PREFIX + canonicalUserName
        : canonicalUserName;
  }

  /**
   * @return {@code true} for a key built by {@link #forAddress(TenantId, String)}
   * @since 00.84.00
   */
  public boolean addressScoped() {
    return ADDRESS_USER_ID.equals(userId);
  }

  /**
   * @return {@code true} for a key built by {@link #forAccount(TenantId, String)}
   * @since 00.84.00
   */
  public boolean accountScoped() {
    return userId.startsWith(ACCOUNT_USER_ID_PREFIX);
  }

  /**
   * Orders keys by tenant value, then user id, then address (SL016, CWE-407), so that a hash
   * table keeps a bucket of colliding keys as a balanced tree. Consistent with {@link #equals}:
   * {@code 0} exactly for equal keys.
   *
   * @param other the key to compare with; non-null
   * @return a negative number, zero or a positive number as this key sorts before, with or after
   *         {@code other}
   * @since 00.87.00
   */
  @Override
  public int compareTo(LoginAttemptKey other) {
    return ORDER.compare(this, other);
  }
}
