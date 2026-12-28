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
package eu.jsentinel.jcustos.identity.vendor.github;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.oidc.api.ClaimsToSubjectMapper;
import eu.jsentinel.jcustos.oidc.api.VendorProfile;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The GitHub vendor profile (V00.79). GitHub speaks OAuth2 but issues no ID token,
 * so identity comes from the UserInfo (the {@code /user} API).
 *
 * <p><strong>JS-SEC-039 (CWE-290):</strong> the subject id is anchored to GitHub's
 * <em>immutable numeric account id</em> ({@code github#<id>}), never the mutable
 * {@code login} (username). A GitHub {@code login} can be renamed at any time and,
 * once relinquished, immediately reclaimed by any other account — keying identity on
 * it would let an attacker who claims a freed username inherit the previous holder's
 * local grants. {@code name} (falling back to {@code login}) is display-only.
 *
 * <p><strong>JS-SEC-151 (CWE-290):</strong> the promise above is now enforced, not merely
 * stated. The id is read from the numeric {@code id} claim of the UserInfo first — the field the
 * GitHub {@code /user} API itself returns. The UserInfo {@code sub} is accepted only when it
 * consists of decimal digits; the id_token {@code sub} is consulted (under the same condition)
 * only when there is no UserInfo at all. Anything else — in particular a {@code sub} an
 * integrator's adapter filled with the {@code login} — makes the mapper throw an
 * {@link IllegalArgumentException}: it fails closed rather than key a principal on a name that
 * can change hands. Up to 00.83.x any non-blank {@code sub} won, even over a present {@code id}.
 *
 * <p><strong>SC072 (CWE-694, CWE-290, since 00.87.00): the id is bound to its GitHub
 * instance.</strong> GitHub account ids are unique per instance only: every GitHub Enterprise
 * Server (GHES) numbers its accounts independently of github.com and of every other server. The
 * profile of {@link #INSTANCE} (and of the public constructor) is for github.com and keeps the
 * subject id {@code github#<id>}; each GHES gets its own {@link #forHost(String)} profile, whose
 * subject id is {@code github@<host>#<id>}. The host consists of DNS labels and an optional port
 * only, so it never contains {@code #} or {@code @} and the encoding stays injective, as R-EXIT-1
 * asks of {@code DefaultClaimsToSubjectMapper}. Up to 00.86.00 every instance mapped to
 * {@code github#<id>}, so account 57 of a GHES and account 57 of github.com shared one subject,
 * its local roles and its data. When the id token passed to the mapper carries an {@code iss},
 * its host must be the profile's (for {@link #INSTANCE}: {@code github.com} or
 * {@code api.github.com}); another or an unreadable issuer is refused with
 * {@link IllegalArgumentException} (decision SC072-D1). Without {@code iss} - the usual
 * placeholder, as GitHub issues no id token - nothing changes.
 */
public final class GitHubProfile implements VendorProfile {

  /**
   * The profile for github.com. Not for a GitHub Enterprise Server: use {@link #forHost(String)}
   * for each one (SC072).
   */
  public static final GitHubProfile INSTANCE = new GitHubProfile();

  /** A GitHub account id: decimal digits only (a 64-bit value has at most 20 of them). */
  private static final Pattern NUMERIC_ID = Pattern.compile("[0-9]{1,20}");

  /** SC072: DNS labels (RFC 1123) separated by dots, optionally a port. */
  private static final Pattern HOST = Pattern.compile(
      "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
          + "(?::[0-9]{1,5})?");
  private static final int MAX_HOST_LENGTH = 253;
  private static final int MAX_PORT = 65_535;
  private static final String GITHUB_COM = "github.com";
  private static final Set<String> GITHUB_COM_HOSTS = Set.of(GITHUB_COM, "api.github.com");
  private static final String SUBJECT_PREFIX = "github";

  /** Empty for github.com, otherwise the normalised host of the Enterprise Server. */
  private final Optional<String> host;

  /** The profile for github.com, as {@link #INSTANCE}. */
  public GitHubProfile() {
    this.host = Optional.empty();
  }

  private GitHubProfile(String host) {
    this.host = Optional.of(host);
  }

  /**
   * The profile for the GitHub Enterprise Server at {@code host} (SC072): the subject id is
   * {@code github@<host>#<id>}, so equal account ids of two instances never share a subject.
   * The host is compared case-insensitively.
   *
   * @param host the server's host name, optionally with a port, such as {@code ghes.corp.example}
   * @return the profile
   * @throws NullPointerException     if {@code host} is {@code null}
   * @throws IllegalArgumentException if {@code host} is no host name (DNS labels of
   *                                  {@code a-z}, {@code 0-9} and {@code -}, an optional port), or
   *                                  is {@code github.com} or {@code api.github.com}, which
   *                                  {@link #INSTANCE} serves
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static GitHubProfile forHost(String host) {
    Objects.requireNonNull(host, "host");
    String normalised = host.strip().toLowerCase(Locale.ROOT);
    if (normalised.isEmpty() || normalised.length() > MAX_HOST_LENGTH
        || !HOST.matcher(normalised).matches()) {
      throw new IllegalArgumentException("github: not a host name: use the host of the "
          + "Enterprise Server, such as ghes.corp.example");
    }
    int colon = normalised.indexOf(':');
    if (colon >= 0) {
      int port = Integer.parseInt(normalised.substring(colon + 1));
      if (port < 1 || port > MAX_PORT) {
        throw new IllegalArgumentException("github: the port of the host is out of range");
      }
    }
    if (GITHUB_COM_HOSTS.contains(hostOnly(normalised))) {
      throw new IllegalArgumentException("github: github.com uses GitHubProfile.INSTANCE");
    }
    return new GitHubProfile(normalised);
  }

  /**
   * The host of the GitHub Enterprise Server this profile serves.
   *
   * @return the normalised host, or empty for github.com
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Optional<String> host() {
    return host;
  }

  @Override
  public String id() {
    return "github";
  }

  @Override
  public Optional<ClaimsToSubjectMapper> subjectMapper() {
    return Optional.of((idToken, userInfo) -> {
      // SC072: an id token that names its issuer must name this instance.
      idToken.issuer().ifPresent(this::requireOwnIssuer);
      // JS-SEC-039 / JS-SEC-151 (CWE-290): key on the immutable numeric account id, never the
      // mutable `login`. The numeric `id` claim comes first (GitHub returns it as a JSON number);
      // a `sub` counts only when it is numeric. Fail closed otherwise.
      // A present UserInfo is the authority (GitHub issues no ID token): the id_token `sub` is
      // consulted only when there is no UserInfo at all, never to paper over a UserInfo that
      // carries a name where the account id belongs.
      Optional<String> numericId = userInfo.isPresent()
          ? numericIdClaim(userInfo.get().claims().get("id"))
              .or(() -> Optional.of(userInfo.get().subject()).filter(GitHubProfile::isNumericId))
          : idToken.subject().filter(GitHubProfile::isNumericId);
      String stableId = numericId.orElseThrow(() -> new IllegalArgumentException(
          "github: no stable numeric account id available "
              + "(UserInfo id / numeric UserInfo sub; numeric id_token sub without a UserInfo)"));
      Optional<String> login = userInfo.flatMap(u -> u.claim("login", String.class));
      String displayName = userInfo.flatMap(u -> u.claim("name", String.class))
          .or(() -> login)
          .orElse(stableId);
      return new JCustosSubject(subjectId(stableId), displayName, Set.of(), Set.of());
    });
  }

  /** SC072: {@code github#<id>} for github.com, {@code github@<host>#<id>} for an Enterprise Server. */
  private String subjectId(String stableId) {
    return host.map(h -> SUBJECT_PREFIX + "@" + h + "#" + stableId)
        .orElse(SUBJECT_PREFIX + "#" + stableId);
  }

  /** SC072 (decision SC072-D1): fail closed when {@code iss} names another instance. */
  private void requireOwnIssuer(String issuer) {
    String issuerHost;
    try {
      URI uri = new URI(issuer);
      String name = uri.getHost();
      if (name == null) {
        throw new IllegalArgumentException("github: the id token issuer names no host");
      }
      issuerHost = name.toLowerCase(Locale.ROOT) + (uri.getPort() >= 0 ? ":" + uri.getPort() : "");
    } catch (URISyntaxException unreadable) {
      throw new IllegalArgumentException("github: the id token issuer is no URI");
    }
    // A profile without a port accepts its host on any port; one with a port only that port.
    boolean own = host.map(h -> h.equals(issuerHost)
            || (!h.contains(":") && h.equals(hostOnly(issuerHost))))
        .orElseGet(() -> GITHUB_COM_HOSTS.contains(hostOnly(issuerHost)));
    if (!own) {
      throw new IllegalArgumentException("github: the id token issuer is another GitHub instance "
          + "than this profile's (" + host.orElse(GITHUB_COM) + ")");
    }
  }

  private static String hostOnly(String hostAndPort) {
    int colon = hostAndPort.indexOf(':');
    return colon < 0 ? hostAndPort : hostAndPort.substring(0, colon);
  }

  private static boolean isNumericId(String value) {
    return value != null && NUMERIC_ID.matcher(value).matches();
  }

  /**
   * Reads the {@code id} claim: a positive integral JSON number, or a string of decimal digits.
   * A fractional or non-positive number is not an account id and yields empty.
   */
  private static Optional<String> numericIdClaim(Object raw) {
    if (raw instanceof String text) {
      return isNumericId(text) ? Optional.of(text) : Optional.empty();
    }
    if (raw instanceof Long || raw instanceof Integer || raw instanceof Short || raw instanceof Byte) {
      long value = ((Number) raw).longValue();
      return value > 0 ? Optional.of(Long.toString(value)) : Optional.empty();
    }
    if (raw instanceof BigInteger big) {
      return big.signum() > 0 ? Optional.of(big.toString()).filter(GitHubProfile::isNumericId) : Optional.empty();
    }
    if (raw instanceof Number number) {
      // Double / Float / BigDecimal: accept only an exact, positive integral value.
      try {
        BigInteger exact = new BigDecimal(number.toString()).toBigIntegerExact();
        return exact.signum() > 0
            ? Optional.of(exact.toString()).filter(GitHubProfile::isNumericId) : Optional.empty();
      } catch (ArithmeticException | NumberFormatException e) {
        return Optional.empty();
      }
    }
    return Optional.empty();
  }
}
