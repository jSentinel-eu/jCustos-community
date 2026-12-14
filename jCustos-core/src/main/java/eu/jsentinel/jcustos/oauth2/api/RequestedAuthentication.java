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
package eu.jsentinel.jcustos.oauth2.api;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * What an authorisation request asked of the authentication at the identity provider: the
 * {@code acr_values} and the {@code max_age} it sent (OpenID Connect Core 1.0, §3.1.2.1), and
 * when it was sent. The authorisation-code flow records it with the {@link StateEntry} of the
 * request, so that the callback can build its ID-token expectations from the request that was
 * actually made ({@code IdTokenExpectations.forRequest(...)}) instead of from a configuration
 * that may have changed in between.
 *
 * <p>The ID token of such a request is refused when it carries no {@code acr} or one that is not
 * among {@link #acrValues()}, and when its {@code auth_time} is missing or older than
 * {@link #maxAge()}. OpenID Connect treats {@code acr_values} as a voluntary claim request; a
 * relying party that asks for an authentication context through this record makes it essential
 * for itself and refuses a login that does not meet it.
 *
 * <p>The record travels inside {@link StateEntry#extra()} (keys
 * {@link StateEntry#EXTRA_REQUESTED_ACR_VALUES} and {@link StateEntry#EXTRA_REQUESTED_MAX_AGE}),
 * so a persistent {@link StateStore} that keeps {@code extra} keeps the request as well and needs
 * no new storage format.
 *
 * @param acrValues the requested authentication-context class references, in the order sent;
 *                  no blank value, none containing white space, no duplicate
 * @param maxAge    the requested {@code max_age}, if any; not negative, whole seconds (a fraction
 *                  of a second is cut off, which makes the check stricter, never laxer)
 * @param issuedAt  when the authorisation request was made
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record RequestedAuthentication(
    List<String> acrValues,
    Optional<Duration> maxAge,
    Instant issuedAt) {

  /**
   * Validates the components.
   *
   * @throws IllegalArgumentException when an {@code acr} value is blank, contains white space or
   *                                  repeats, or when {@code maxAge} is negative
   */
  public RequestedAuthentication {
    acrValues = checkedAcrValues(acrValues);
    Objects.requireNonNull(maxAge, "maxAge");
    maxAge = maxAge.map(RequestedAuthentication::checkedMaxAge);
    Objects.requireNonNull(issuedAt, "issuedAt");
  }

  /**
   * @return whether the request asked for anything an ID token can be checked against
   */
  public boolean isEmpty() {
    return acrValues.isEmpty() && maxAge.isEmpty();
  }

  /**
   * @return the value of the {@code acr_values} request parameter (space-separated), if any
   */
  public Optional<String> acrValuesParameter() {
    return acrValues.isEmpty() ? Optional.empty() : Optional.of(String.join(" ", acrValues));
  }

  /**
   * @return the value of the {@code max_age} request parameter (seconds), if any
   */
  public Optional<String> maxAgeParameter() {
    return maxAge.map(age -> Long.toString(age.toSeconds()));
  }

  /**
   * The entries this request occupies in {@link StateEntry#extra()}. An empty request occupies
   * none.
   *
   * @return the extra entries; unmodifiable
   */
  public Map<String, String> toStateExtra() {
    Map<String, String> extra = new LinkedHashMap<>();
    acrValuesParameter().ifPresent(v -> extra.put(StateEntry.EXTRA_REQUESTED_ACR_VALUES, v));
    maxAgeParameter().ifPresent(v -> extra.put(StateEntry.EXTRA_REQUESTED_MAX_AGE, v));
    return Map.copyOf(extra);
  }

  /**
   * Reads a request back from the {@link StateEntry#extra()} of a state.
   *
   * @param extra    the extras of the state
   * @param issuedAt when the state was created
   * @return the request, or empty when the extras carry none
   * @throws IllegalArgumentException when an entry is present but malformed - a state whose
   *                                  request cannot be read is refused rather than read as a
   *                                  request without requirements
   */
  public static Optional<RequestedAuthentication> fromStateExtra(Map<String, String> extra,
                                                                 Instant issuedAt) {
    Objects.requireNonNull(extra, "extra");
    Objects.requireNonNull(issuedAt, "issuedAt");
    String acr = extra.get(StateEntry.EXTRA_REQUESTED_ACR_VALUES);
    String maxAge = extra.get(StateEntry.EXTRA_REQUESTED_MAX_AGE);
    if (acr == null && maxAge == null) {
      return Optional.empty();
    }
    List<String> acrValues = List.of();
    if (acr != null) {
      if (acr.isBlank()) {
        throw new IllegalArgumentException(StateEntry.EXTRA_REQUESTED_ACR_VALUES + " is blank");
      }
      acrValues = List.of(acr.split(" ", -1));
    }
    Optional<Duration> age = Optional.empty();
    if (maxAge != null) {
      try {
        age = Optional.of(Duration.ofSeconds(Long.parseLong(maxAge)));
      } catch (NumberFormatException e) {
        throw new IllegalArgumentException(StateEntry.EXTRA_REQUESTED_MAX_AGE + " is not a number", e);
      }
    }
    return Optional.of(new RequestedAuthentication(acrValues, age, issuedAt));
  }

  static List<String> checkedAcrValues(List<String> values) {
    Objects.requireNonNull(values, "acrValues");
    Set<String> seen = new LinkedHashSet<>();
    List<String> copy = new ArrayList<>(values.size());
    for (String value : values) {
      Objects.requireNonNull(value, "acrValues value");
      if (value.isBlank()) {
        throw new IllegalArgumentException("acrValues must not contain a blank value");
      }
      if (value.chars().anyMatch(Character::isWhitespace)) {
        throw new IllegalArgumentException("an acr value must not contain white space");
      }
      if (!seen.add(value)) {
        throw new IllegalArgumentException("acrValues must not repeat a value");
      }
      copy.add(value);
    }
    return List.copyOf(copy);
  }

  static Duration checkedMaxAge(Duration maxAge) {
    Objects.requireNonNull(maxAge, "maxAge");
    if (maxAge.isNegative()) {
      throw new IllegalArgumentException("maxAge must not be negative");
    }
    return Duration.ofSeconds(maxAge.toSeconds());
  }
}
