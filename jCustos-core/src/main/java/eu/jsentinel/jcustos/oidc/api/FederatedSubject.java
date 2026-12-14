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
package eu.jsentinel.jcustos.oidc.api;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;
import java.util.Optional;

/**
 * Who a federated login authenticated, as the identity provider names it: the {@code iss} and the
 * {@code sub} of a validated ID token (OpenID Connect Core 1.0, §2: the pair is the only stable
 * identifier of an end user across logins).
 *
 * <p><strong>Step-up at the identity provider (TOTP/bridge concept B.1, item 4, since
 * 00.86.00).</strong> A step-up sends the signed-in user back to the identity provider for a
 * stronger or fresher login. The new ID token replaces the facts of the session only when it names
 * the same {@code iss} and the same {@code sub} ({@link #sameAs(FederatedSubject)}); any other
 * answer is a change of subject and ends the session (audit
 * {@code FederatedStepUpSubjectMismatch}). The {@code sub} alone is not enough: two providers may
 * hand out the same {@code sub} to different people.
 *
 * <p>The {@code sub} is a pseudonymous identifier, not a secret; {@link #toString()} shows it.
 *
 * @param issuer  the {@code iss} of the validated ID token; non-blank
 * @param subject the {@code sub} of the validated ID token; non-blank
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record FederatedSubject(String issuer, String subject) {

  /**
   * Validates the components.
   *
   * @throws IllegalArgumentException when {@code issuer} or {@code subject} is blank
   */
  public FederatedSubject {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(subject, "subject");
    if (issuer.isBlank()) {
      throw new IllegalArgumentException("issuer must not be blank");
    }
    if (subject.isBlank()) {
      throw new IllegalArgumentException("subject must not be blank");
    }
  }

  /**
   * Takes {@code iss} and {@code sub} from an ID token that has passed validation. Pass only a
   * token returned by an {@link IdTokenValidator}.
   *
   * @param token the validated ID token; non-null
   * @return the subject, or a failure naming the claim that is missing or blank
   */
  public static Result<FederatedSubject, String> from(ValidatedIdToken token) {
    Objects.requireNonNull(token, "token");
    Optional<String> issuer = token.issuer().filter(value -> !value.isBlank());
    if (issuer.isEmpty()) {
      return Result.failure("the validated ID token carries no iss claim");
    }
    Optional<String> subject = token.subject().filter(value -> !value.isBlank());
    if (subject.isEmpty()) {
      return Result.failure("the validated ID token carries no sub claim");
    }
    return Result.success(new FederatedSubject(issuer.get(), subject.get()));
  }

  /**
   * Whether {@code other} names the same end user: the same issuer and the same subject, compared
   * exactly (OpenID Connect Core 1.0, §5.7: {@code sub} is case-sensitive).
   *
   * @param other the subject to compare with; non-null
   * @return {@code true} only when both {@code iss} and {@code sub} are equal
   */
  public boolean sameAs(FederatedSubject other) {
    Objects.requireNonNull(other, "other");
    return issuer.equals(other.issuer) && subject.equals(other.subject);
  }
}
