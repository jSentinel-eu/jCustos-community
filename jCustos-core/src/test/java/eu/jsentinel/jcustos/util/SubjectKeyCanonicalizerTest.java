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
package eu.jsentinel.jcustos.util;

import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.text.Normalizer;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** JS-SEC-123 (CWE-178): one key per account, whatever the spelling. */
@DisplayName("SubjectKeyCanonicalizer")
class SubjectKeyCanonicalizerTest {

  private final SubjectKeyCanonicalizer defaults = SubjectKeyCanonicalizer.defaults();

  @Test
  @DisplayName("defaults fold case, surrounding whitespace and compatibility forms")
  void defaultsFold() {
    assertEquals("alice", defaults.canonicalize("alice"));
    assertEquals("alice", defaults.canonicalize("ALICE"));
    assertEquals("alice", defaults.canonicalize("  Alice\t"));
    assertEquals("alice", defaults.canonicalize("\u00A0Alice\u2003"), "no-break and em space");
    assertEquals("alice", defaults.canonicalize("\uFF21\uFF4C\uFF49\uFF43\uFF45"), "full-width letters");
    assertEquals("file", defaults.canonicalize("\uFB01le"), "the fi ligature");
    assertEquals("alice smith", defaults.canonicalize("Alice Smith"), "inner whitespace stays");
    assertEquals("", defaults.canonicalize("   "));
  }

  @Test
  @DisplayName("defaults do not depend on the default locale: I stays i, also under tr-TR")
  void defaultsAreLocaleIndependent() {
    java.util.Locale before = java.util.Locale.getDefault();
    try {
      java.util.Locale.setDefault(java.util.Locale.forLanguageTag("tr-TR"));
      assertEquals("istanbul", defaults.canonicalize("ISTANBUL"));
    } finally {
      java.util.Locale.setDefault(before);
    }
  }

  @Test
  @DisplayName("defaults are idempotent, also where lower-casing decomposes a character")
  void defaultsAreIdempotent() {
    String[] samples = {"Alice", " \u0130stanbul ", "\u00C5ngstr\u00F6m", "\u2126hm", "\u0001\u2028x\u2028\u0001",
        "\uFF21\u0301", "stra\u00DFe"};
    for (String sample : samples) {
      String once = defaults.canonicalize(sample);
      assertEquals(once, defaults.canonicalize(once), "not stable for " + sample);
    }
  }

  @Test
  @DisplayName("different names stay different")
  void differentNamesStayDifferent() {
    assertNotEquals(defaults.canonicalize("alice"), defaults.canonicalize("alice2"));
    assertNotEquals(defaults.canonicalize("al ice"), defaults.canonicalize("alice"));
  }

  @Test
  @DisplayName("exact() changes nothing")
  void exactChangesNothing() {
    assertEquals(" ALICE ", SubjectKeyCanonicalizer.exact().canonicalize(" ALICE "));
  }

  @Test
  @DisplayName("JS-SEC-123: a name over the cap is not normalised; it gets a bounded, stable, idempotent key")
  void overlongNameGetsABoundedKey() {
    // U+FDFA expands to eighteen characters under NFKC
    String expanding = "\uFDFA".repeat(SubjectKeyCanonicalizer.MAX_RAW_LENGTH + 1);
    String key = defaults.canonicalize(expanding);

    assertTrue(key.startsWith(SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX), key);
    assertEquals(SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX.length() + 64, key.length());
    assertEquals(key, defaults.canonicalize(expanding), "stable");
    assertEquals(key, defaults.canonicalize(key), "idempotent");
    assertNotEquals(key, defaults.canonicalize(expanding + "x"), "different names, different keys");

    String fitting = "\uFDFA".repeat(SubjectKeyCanonicalizer.MAX_KEY_LENGTH / 18);
    assertEquals(18 * (SubjectKeyCanonicalizer.MAX_KEY_LENGTH / 18),
        defaults.canonicalize(fitting).length(), "a name whose normalised form fits is normalised");
    // SB06: up to the input cap the name is normalised, but the key is bounded as well
    String atTheCap = "\uFDFA".repeat(SubjectKeyCanonicalizer.MAX_RAW_LENGTH);
    assertEquals(SubjectKeyCanonicalizer.OVERLONG_KEY_LENGTH,
        defaults.canonicalize(atTheCap).length(), "a normalised form over the bound is hashed");
  }

  @Test
  @DisplayName("JS-SEC-123: an over-long name is an unknown user in the credential store, not an error")
  void overlongNameIsAnUnknownUser() {
    InMemoryCredentialStore store = new InMemoryCredentialStore();
    store.register(CredentialRecord.initial("alice", "encoded-alice", CredentialStatus.ACTIVE,
        Instant.parse("2026-11-16T10:00:00Z")));
    String overlong = "alice" + " ".repeat(SubjectKeyCanonicalizer.MAX_RAW_LENGTH);

    assertTrue(store.findByUsername(overlong).isEmpty(), "padding beyond the cap is not trimmed");
    assertTrue(store.findByUsername("\uFDFA".repeat(100_000)).isEmpty());
    assertTrue(store.findByUsername("alice").isPresent());
  }

  @Test
  @DisplayName("SC060: defaults remove invisible characters anywhere in the name")
  void defaultsRemoveDefaultIgnorables() {
    String[] invisible = {"\u00AD", "\u034F", "\u061C", "\u115F", "\u1160", "\u17B4", "\u180B",
        "\u180E", "\u200B", "\u200C", "\u200D", "\u200E", "\u200F", "\u202A", "\u202E", "\u2060",
        "\u2066", "\u2069", "\u206F", "\u3164", "\uFE00", "\uFE0F", "\uFEFF", "\uFFA0", "\uFFF0",
        "\uD82F\uDCA0", "\uD834\uDD73", "\uDB40\uDC01", "\uDB40\uDD00"};
    for (String character : invisible) {
      assertEquals("alice", defaults.canonicalize("ali" + character + "ce"),
          () -> "U+" + Integer.toHexString(character.codePointAt(0)).toUpperCase() + " kept");
      assertEquals("alice", defaults.canonicalize(character + "Alice" + character),
          () -> "U+" + Integer.toHexString(character.codePointAt(0)).toUpperCase() + " kept at the edge");
    }
    assertEquals("", defaults.canonicalize("\u200B\u200D\uFEFF"), "nothing visible: empty key");
  }

  @Test
  @DisplayName("SC060: the key without invisible characters is still a fixpoint, also around combining marks")
  void defaultsRemainIdempotentWithIgnorables() {
    String[] samples = {"a\u0301\u034F\u0327", "\u3164x", "\uFFA0\u1160y", "Z\u200D\u0308",
        "\uFF21\u200B\u0301"};
    for (String sample : samples) {
      String once = defaults.canonicalize(sample);
      assertEquals(once, defaults.canonicalize(once), "not stable for " + sample);
      assertEquals(once, Normalizer.normalize(once, Normalizer.Form.NFKC),
          "not NFKC for " + sample);
    }
  }

  @Test
  @DisplayName("SC060: look-alike letters of other scripts are not folded - the name policy refuses them")
  void defaultsKeepOtherScripts() {
    String cyrillicA = "\u0430lice";
    assertNotEquals(defaults.canonicalize("alice"), defaults.canonicalize(cyrillicA));
    assertEquals(SubjectNameRejection.MIXED_SCRIPTS,
        SubjectNamePolicy.defaults().check(cyrillicA).fold(name -> null, rejection -> rejection));
  }

  @Test
  @DisplayName("SC060: a name with an invisible character is the same account in the store")
  void storeTreatsAnInvisibleCharacterAsTheSameAccount() {
    InMemoryCredentialStore store = new InMemoryCredentialStore(SubjectKeyCanonicalizer.defaults(),
        SubjectNamePolicy.permissive());
    store.register(CredentialRecord.initial("alice", "hash", CredentialStatus.ACTIVE,
        Instant.parse("2026-12-28T10:00:00Z")));

    assertTrue(store.findByUsername("ali\u200Bce").isPresent(), "the invisible variant finds alice");
    assertThrows(IllegalStateException.class,
        () -> store.register(CredentialRecord.initial("ali\u200Bce", "other", CredentialStatus.ACTIVE,
            Instant.parse("2026-12-28T10:00:00Z"))),
        "the invisible variant is a duplicate, not a second account");
  }
}
