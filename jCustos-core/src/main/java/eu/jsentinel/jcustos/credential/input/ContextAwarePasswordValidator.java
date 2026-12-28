/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential.input;

import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.nio.CharBuffer;
import java.util.Arrays;
import java.util.Objects;

/**
 * Context-aware password validator that wraps the structural
 * {@link PasswordInputValidator} with the checks the Konzept §14
 * mandates: a password must not contain its user's username, the
 * local part of their email, the email domain, or any of the
 * operator-supplied forbidden terms (CWE-521 / CWE-287).
 *
 * <h2>No composition rules</h2>
 * <p>Modern password guidance (NIST SP 800-63B) advises against
 * <em>composition rules</em> ("must contain a symbol", "must contain
 * a number"). This validator therefore <strong>does not</strong>
 * enforce composition; it relies on the configured
 * {@link PasswordInputPolicy} length window plus context-aware
 * rejection of brittle reused tokens. Operators who want strict
 * composition rules layer their own validator on top.</p>
 *
 * <p>All substring checks are case-insensitive and blind to Unicode
 * compatibility spellings: the password and every value it is compared
 * with - user name, e-mail local part and domain, forbidden terms - are
 * folded with {@link PasswordNormalizer#comparisonForm(CharSequence)}
 * (NFKC, then lower case under {@link java.util.Locale#ROOT}), the folding
 * the blocklist comparison uses. A value that folds to blank text is
 * skipped. The {@code char[]} copy the validator borrows from the
 * {@link SecretValue} is zeroed in a {@code finally} block. The comparison
 * itself cannot avoid {@code String} copies (SC037, CWE-226): the
 * normaliser turns its input into a {@code String} in the original
 * spelling, and the folded password is one as well. Neither can be erased;
 * both stay on the heap until the garbage collector reclaims them - see
 * "JVM memory honesty" on {@link PasswordNormalizer}. Up to and including
 * 00.86.00 this comment promised that only zeroed copies were used.</p>
 *
 * <p>The folding is that of {@code comparisonForm}: under
 * {@link java.util.Locale#ROOT} the dotted capital {@code İ} (U+0130)
 * lowers to {@code i} followed by U+0307, so a user name {@code İlker}
 * does not match a password {@code ilker-…}. The blocklist comparison
 * shares this property.</p>
 *
 * <p>Up to and including 00.86.00 the comparison used
 * {@link String#toLowerCase()} under the JVM's default locale and no
 * Unicode folding (SL036, CWE-178, CWE-176): under a Turkish or Azerbaijani
 * default locale {@code ADMIN} lowered to {@code admın} and no longer
 * contained the user name {@code admin}, and the full-width spelling
 * {@code ａｄｍｉｎ} passed under every locale.</p>
 */
public final class ContextAwarePasswordValidator {

  private final PasswordInputValidator structural;

  public ContextAwarePasswordValidator() {
    this(new PasswordInputValidator());
  }

  public ContextAwarePasswordValidator(PasswordInputValidator structural) {
    this.structural = Objects.requireNonNull(structural, "structural");
  }

  /**
   * Runs both the structural and context-aware checks. The first
   * violation wins; subsequent checks are not consulted.
   */
  public PasswordInputValidationResult validate(
      SecretValue secret,
      PasswordInputPolicy policy,
      PasswordContext context) {
    Objects.requireNonNull(secret, "secret");
    Objects.requireNonNull(policy, "policy");
    Objects.requireNonNull(context, "context");

    PasswordInputValidationResult structuralResult =
        structural.validate(secret, policy);
    if (structuralResult instanceof PasswordInputValidationResult.Rejected) {
      return structuralResult;
    }

    char[] chars = secret.asChars();
    try {
      // SL036 (CWE-178, CWE-176): locale-independent, compatibility-folded comparison form.
      String folded = PasswordNormalizer.comparisonForm(CharBuffer.wrap(chars));
      if (containsCaseInsensitive(folded, context.username())) {
        return new PasswordInputValidationResult.Rejected(
            PasswordInputViolation.CONTAINS_USERNAME);
      }
      if (context.emailLocalPart().isPresent()
          && containsCaseInsensitive(folded, context.emailLocalPart().get())) {
        return new PasswordInputValidationResult.Rejected(
            PasswordInputViolation.CONTAINS_EMAIL_LOCAL_PART);
      }
      if (context.emailDomain().isPresent()
          && containsCaseInsensitive(folded, context.emailDomain().get())) {
        return new PasswordInputValidationResult.Rejected(
            PasswordInputViolation.CONTAINS_EMAIL_DOMAIN);
      }
      for (String term : context.forbiddenTerms()) {
        if (containsCaseInsensitive(folded, term)) {
          return new PasswordInputValidationResult.Rejected(
              PasswordInputViolation.CONTAINS_FORBIDDEN_TERM);
        }
      }
      return PasswordInputValidationResult.Accepted.INSTANCE;
    } finally {
      Arrays.fill(chars, '\0');
    }
  }

  private static boolean containsCaseInsensitive(
      String passwordFolded, String needle) {
    if (needle == null) {
      return false;
    }
    String foldedNeedle = PasswordNormalizer.comparisonForm(needle);
    // a value the folding empties would otherwise match every password
    if (foldedNeedle.isBlank()) {
      return false;
    }
    return passwordFolded.contains(foldedNeedle);
  }
}
