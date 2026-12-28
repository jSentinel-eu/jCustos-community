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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * SL036 (CWE-178, CWE-176, CWE-521): the context-aware checks hold under every
 * default locale and for compatibility spellings, because both sides are folded
 * with {@link PasswordNormalizer#comparisonForm(CharSequence)}. The default
 * locale is set per case and restored in a {@code finally} block.
 */
@DisplayName("SL036 - context-aware checks are locale-independent and Unicode-folded")
class ContextAwarePasswordFoldingTest {

  private final ContextAwarePasswordValidator validator = new ContextAwarePasswordValidator();
  private final PasswordInputPolicy policy = PasswordInputPolicy.defaults();

  private PasswordInputValidationResult validateUnder(
      String languageTag, String password, PasswordContext context) {
    Locale previous = Locale.getDefault();
    Locale.setDefault(Locale.forLanguageTag(languageTag));
    try {
      return validator.validate(SecretValue.ofString(password), policy, context);
    } finally {
      Locale.setDefault(previous);
    }
  }

  private static PasswordContext admin(Set<String> forbidden) {
    return new PasswordContext("admin", Optional.empty(), Optional.empty(), TenantId.DEFAULT,
        forbidden);
  }

  private static PasswordInputValidationResult.Rejected rejected(PasswordInputViolation v) {
    return new PasswordInputValidationResult.Rejected(v);
  }

  @ParameterizedTest(name = "under {0}")
  @ValueSource(strings = {"tr-TR", "az-AZ", "und", "en-US"})
  @DisplayName("an upper-case user name or forbidden term with I is found under every locale")
  void upperCaseDotlessI(String locale) {
    assertEquals(rejected(PasswordInputViolation.CONTAINS_USERNAME),
        validateUnder(locale, "ADMIN-2026-long-pass", admin(Set.of())));
    assertEquals(rejected(PasswordInputViolation.CONTAINS_FORBIDDEN_TERM),
        validateUnder(locale, "INITECH-2026-long-pass", admin(Set.of("initech"))));
  }

  @ParameterizedTest(name = "under {0}")
  @ValueSource(strings = {"tr-TR", "az-AZ", "und", "en-US"})
  @DisplayName("SC037: a capital I on the side of the user name and an upper-case e-mail local part are found")
  void comparisonSideAndLocalPart(String locale) {
    PasswordContext ivan = new PasswordContext("Ivan", Optional.empty(), Optional.empty(),
        TenantId.DEFAULT, Set.of());
    assertEquals(rejected(PasswordInputViolation.CONTAINS_USERNAME),
        validateUnder(locale, "ivan-secret-2026", ivan));
    PasswordContext maria = PasswordContext.fromEmail(
        "bob", "maria@initech.example", TenantId.DEFAULT, Set.of());
    assertEquals(rejected(PasswordInputViolation.CONTAINS_EMAIL_LOCAL_PART),
        validateUnder(locale, "MARIA-x-2026-long", maria));
  }

  @ParameterizedTest(name = "under {0}")
  @ValueSource(strings = {"und", "tr-TR"})
  @DisplayName("a full-width user name and a ligature spelling of a forbidden term are found")
  void compatibilitySpellings(String locale) {
    assertEquals(rejected(PasswordInputViolation.CONTAINS_USERNAME),
        validateUnder(locale, "ａｄｍｉｎ-2026-long-pass", admin(Set.of())));
    assertEquals(rejected(PasswordInputViolation.CONTAINS_FORBIDDEN_TERM),
        validateUnder(locale, "proﬁt-2026-long-pass", admin(Set.of("profit"))));
  }

  @ParameterizedTest(name = "under {0}")
  @ValueSource(strings = {"und", "tr-TR"})
  @DisplayName("the other direction: a full-width user name and an upper-case e-mail domain")
  void foldedNeedles(String locale) {
    PasswordContext fullWidth = new PasswordContext("ａｄｍｉｎ", Optional.empty(),
        Optional.empty(), TenantId.DEFAULT, Set.of());
    assertEquals(rejected(PasswordInputViolation.CONTAINS_USERNAME),
        validateUnder(locale, "admin-2026-long-pass", fullWidth));
    PasswordContext mail = PasswordContext.fromEmail(
        "someone", "Someone@Example.COM", TenantId.DEFAULT, Set.of());
    assertEquals(rejected(PasswordInputViolation.CONTAINS_EMAIL_DOMAIN),
        validateUnder(locale, "x-example.com-2026-pass", mail));
  }

  @ParameterizedTest(name = "under {0}")
  @ValueSource(strings = {"tr-TR", "az-AZ", "und", "en-US"})
  @DisplayName("counter-check: an unrelated passphrase is accepted under every locale")
  void unrelatedPassphraseAccepted(String locale) {
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validateUnder(locale, "correct horse battery staple", admin(Set.of("initech"))));
  }

  @ParameterizedTest(name = "under {0}")
  @ValueSource(strings = {"und", "tr-TR"})
  @DisplayName("a forbidden term that folds to blank text refuses nothing")
  void termFoldingToBlankIsSkipped(String locale) {
    // U+2007 FIGURE SPACE is no whitespace for isBlank, but NFKC maps it to U+0020
    assertSame(PasswordInputValidationResult.Accepted.INSTANCE,
        validateUnder(locale, "correct horse battery staple", admin(Set.of(" "))));
  }
}
