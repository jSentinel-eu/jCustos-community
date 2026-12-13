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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The immutable view of how a session was authenticated, derived from its proofs: for access
 * policies, for the claims of issued tokens ({@code auth_time}, {@code amr}, {@code acr}) and for
 * the OIDC bridge. The session's list of {@link AuthenticationProof}s stays the record of what
 * happened; this view is computed from it with {@link #from(List, AssuranceVocabulary)}.
 *
 * <p>Invariants: at least one method; {@code upstreamIssuer} is present exactly when the methods
 * contain {@link ProofMethod#FEDERATED}; the sets are unmodifiable copies ({@code amr} keeps its
 * order).
 *
 * @param authTime       when the authentication took place: the earliest proof of the list, so
 *                       that a freshness check never treats a combination as younger than its
 *                       oldest part; non-null
 * @param methods        the methods of the proofs; non-null, not empty
 * @param amr            the {@code amr} values (RFC 8176); non-null, no blank value
 * @param level          the level the proofs reach together; non-null
 * @param acr            the outgoing {@code acr} value of {@code level}, when the vocabulary names
 *                       one; non-blank
 * @param upstreamIssuer the issuer of the federated login, when there is one; non-blank
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record AuthenticationContext(
    Instant authTime,
    Set<ProofMethod> methods,
    Set<String> amr,
    AssuranceLevel level,
    Optional<String> acr,
    Optional<String> upstreamIssuer) {

  /**
   * Validates the components and copies the sets.
   *
   * @throws IllegalArgumentException when {@code methods} is empty, a value is blank, or
   *                                  {@code upstreamIssuer} and {@link ProofMethod#FEDERATED}
   *                                  do not go together
   */
  public AuthenticationContext {
    Objects.requireNonNull(authTime, "authTime");
    Objects.requireNonNull(methods, "methods");
    if (methods.isEmpty()) {
      throw new IllegalArgumentException("methods must not be empty");
    }
    methods = Collections.unmodifiableSet(EnumSet.copyOf(methods));
    amr = UpstreamAuthentication.orderedCopy(amr, "amr");
    Objects.requireNonNull(level, "level");
    requireNonBlank(acr, "acr");
    requireNonBlank(upstreamIssuer, "upstreamIssuer");
    if (upstreamIssuer.isPresent() != methods.contains(ProofMethod.FEDERATED)) {
      throw new IllegalArgumentException(
          "upstreamIssuer must be present exactly when the methods contain FEDERATED");
    }
  }

  /**
   * Derives the context of a session from its proofs.
   *
   * @param proofs     the proofs of the session; non-null
   * @param vocabulary the vocabulary that rates the proofs and names the {@code acr}; non-null
   * @return the context, or a failure when the list is empty, holds federated logins of
   *         different issuers, or the vocabulary breaks its contract (for example a blank
   *         {@code amr} or {@code acr} value, or no level)
   * @throws NullPointerException when {@code proofs}, an element of it or {@code vocabulary} is
   *                              {@code null}
   */
  public static Result<AuthenticationContext, String> from(List<AuthenticationProof> proofs,
                                                           AssuranceVocabulary vocabulary) {
    Objects.requireNonNull(proofs, "proofs");
    Objects.requireNonNull(vocabulary, "vocabulary");
    List<AuthenticationProof> copy = List.copyOf(proofs);
    if (copy.isEmpty()) {
      return Result.failure("an authentication context needs at least one proof");
    }
    List<String> issuers = copy.stream()
        .flatMap(proof -> proof.upstream().stream())
        .map(UpstreamAuthentication::issuer)
        .distinct()
        .toList();
    if (issuers.size() > 1) {
      return Result.failure("the proofs hold federated logins of more than one issuer");
    }
    Instant authTime = copy.stream()
        .map(AuthenticationProof::at)
        .min(Instant::compareTo)
        .orElseThrow();
    Set<ProofMethod> methods = EnumSet.noneOf(ProofMethod.class);
    copy.forEach(proof -> methods.add(proof.method()));
    // the vocabulary is replaceable: a value that breaks its contract becomes a failure, not an
    // exception that escapes the Result
    try {
      AssuranceLevel level = vocabulary.levelOf(copy);
      return Result.success(new AuthenticationContext(authTime, methods, vocabulary.amrOf(copy),
          level, vocabulary.acrOf(level), issuers.stream().findFirst()));
    } catch (IllegalArgumentException | NullPointerException e) {
      return Result.failure("the vocabulary " + vocabulary.getClass().getName()
          + " broke its contract: " + e.getMessage());
    }
  }

  /**
   * Whether the context meets a minimum level.
   *
   * @param minimum the level required; non-null
   * @return {@code true} when {@link #level()} is at least {@code minimum}
   */
  public boolean satisfies(AssuranceLevel minimum) {
    return level.satisfies(minimum);
  }

  private static void requireNonBlank(Optional<String> value, String name) {
    Objects.requireNonNull(value, name);
    if (value.isPresent() && value.get().isBlank()) {
      throw new IllegalArgumentException(name + " must not be blank");
    }
  }
}
