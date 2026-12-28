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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC060 (CWE-1007, CWE-176): names that would look like another account are not registered.
 *
 * <p>Every character outside printable ASCII is written as a Unicode escape, so the names can be
 * read and reviewed: {@code \u0430} is the CYRILLIC SMALL LETTER A, {@code \u200B} the ZERO
 * WIDTH SPACE.
 */
@DisplayName("SC060 - SubjectNamePolicy")
class SubjectNamePolicyTest {

  private static final Instant T0 = Instant.parse("2026-12-28T10:00:00Z");
  private static final String CYRILLIC_ALICE = "\u0430lice";
  private final SubjectNamePolicy policy = SubjectNamePolicy.defaults();

  private SubjectNameRejection rejection(String name) {
    Result<String, SubjectNameRejection> result = policy.check(name);
    return result.fold(accepted -> null, refused -> refused);
  }

  private static String escaped(String name) {
    StringBuilder text = new StringBuilder();
    name.codePoints().forEach(cp -> {
      if (cp >= 0x20 && cp < 0x7F) {
        text.appendCodePoint(cp);
      } else {
        text.append(String.format(Locale.ROOT, "<U+%04X>", cp));
      }
    });
    return text.toString();
  }

  @Test
  @DisplayName("ordinary names of one script and the UTS #39 CJK combinations are accepted")
  void accepts() {
    for (String name : new String[]{"alice", "Alice.Smith-2", "j\u00FCrgen",
        "\u0430\u043B\u0438\u0441\u0430", "\u5C71\u7530taro", "\u5C71\u7530\u305F\u308D\u3046",
        "\u6797\u3105x", "\u91D1\uD55C\uAD6D", "x\u0301", "b\u00F6b@example.org"}) {
      Result<String, SubjectNameRejection> result = policy.check(name);
      assertTrue(result.isSuccess(), escaped(name) + " refused: " + rejection(name));
      assertEquals(name, result.getOrThrow(), "the name is returned unchanged");
    }
  }

  @Test
  @DisplayName("Latin mixed with Cyrillic or Greek look-alikes is refused")
  void refusesMixedScripts() {
    assertEquals(SubjectNameRejection.MIXED_SCRIPTS, rejection(CYRILLIC_ALICE));
    assertEquals(SubjectNameRejection.MIXED_SCRIPTS, rejection("p\u0430ypal"));
    assertEquals(SubjectNameRejection.MIXED_SCRIPTS, rejection("\u03BFscar"));
    assertEquals(SubjectNameRejection.MIXED_SCRIPTS, rejection("\uD55C\u3042"),
        "Hangul with Hiragana is no UTS #39 combination");
  }

  @Test
  @DisplayName("invisible, control, private-use, unassigned and unpaired surrogate characters are refused")
  void refusesInvalidCharacters() {
    for (String name : new String[]{
        "ali\u200Bce", "alice\u202E", "\uFEFFalice", "al\u0000ice", "a\u0007",
        "alice\uE000", "alice\uD800", "alice\uDC00", "ali\u00ADce",
        // the invisible characters of the categories Mn and Lo: script INHERITED or HANGUL,
        // so the script check alone lets them through
        "alice\uFE0F", "al\u034Fice", "alice\u3164", "alice\uFFA0", "alice\u115F",
        "alice\uDB40\uDD00", "\uD55C\u3164\uAD6D", "\uD55C\uFE00\uAD6D",
        // Mn of the scripts KHMER and MONGOLIAN: refused as invisible, not as mixed scripts
        "alice\u17B4", "alice\u180B"}) {
      assertEquals(SubjectNameRejection.INVALID_CHARACTER, rejection(name), escaped(name));
    }
    assertEquals(SubjectNameRejection.INVALID_CHARACTER,
        rejection("x" + new String(Character.toChars(0x0378))), "U+0378 is unassigned");
  }

  @Test
  @DisplayName("every character the default canonicaliser removes is refused inside a name")
  void refusesWhatTheCanonicalizerRemoves() {
    SubjectKeyCanonicalizer canonicalizer = SubjectKeyCanonicalizer.defaults();
    for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
      String name = "ali" + new String(Character.toChars(cp)) + "ce";
      if (Character.isLetterOrDigit(cp) || !"alice".equals(canonicalizer.canonicalize(name))) {
        continue;
      }
      assertEquals(SubjectNameRejection.INVALID_CHARACTER, rejection(name),
          () -> escaped(name) + " shares the key of alice but is registrable");
    }
  }

  @Test
  @DisplayName("a name that is empty once canonicalised is refused")
  void refusesEmpty() {
    assertEquals(SubjectNameRejection.EMPTY, rejection(""));
    assertEquals(SubjectNameRejection.EMPTY, rejection("   "));
    assertEquals(SubjectNameRejection.EMPTY, rejection("\u200B\u200D"));
  }

  @Test
  @DisplayName("permissive() accepts everything; the codes name no part of the name")
  void permissiveAndCodes() {
    assertTrue(SubjectNamePolicy.permissive().check(CYRILLIC_ALICE + "\u200B").isSuccess());
    for (SubjectNameRejection value : SubjectNameRejection.values()) {
      assertTrue(value.code().startsWith("subject-name/"), value.code());
    }
  }

  @Test
  @DisplayName("InMemoryCredentialStore refuses a mixed-script name by default and registers it with permissive()")
  void credentialStore() {
    InMemoryCredentialStore store = new InMemoryCredentialStore();
    store.register(CredentialRecord.initial("alice", "hash", CredentialStatus.ACTIVE, T0));

    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> store.register(CredentialRecord.initial(CYRILLIC_ALICE, "other", CredentialStatus.ACTIVE, T0)));
    assertTrue(refused.getMessage().contains(SubjectNameRejection.MIXED_SCRIPTS.code()), refused.getMessage());
    assertFalse(refused.getMessage().contains(CYRILLIC_ALICE), "the name is not echoed");
    assertTrue(store.findByUsername(CYRILLIC_ALICE).isEmpty());
    assertThrows(IllegalArgumentException.class,
        () -> store.register(CredentialRecord.initial("bob\u200B", "other", CredentialStatus.ACTIVE, T0)));

    InMemoryCredentialStore open = new InMemoryCredentialStore(SubjectKeyCanonicalizer.defaults(),
        SubjectNamePolicy.permissive());
    open.register(CredentialRecord.initial(CYRILLIC_ALICE, "other", CredentialStatus.ACTIVE, T0));
    assertTrue(open.findByUsername(CYRILLIC_ALICE).isPresent());
  }

  @Test
  @DisplayName("with exact() keys the policy still keeps an invisible variant of alice out")
  void exactStoreRefusesInvisibleVariants() {
    InMemoryCredentialStore store = new InMemoryCredentialStore(SubjectKeyCanonicalizer.exact(),
        SubjectNamePolicy.defaults());
    store.register(CredentialRecord.initial("alice", "hash", CredentialStatus.ACTIVE, T0));

    for (String variant : new String[]{"alice\uFE0F", "al\u034Fice", "alice\u3164",
        "alice\uDB40\uDD00"}) {
      IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
          () -> store.register(CredentialRecord.initial(variant, "other", CredentialStatus.ACTIVE, T0)),
          () -> escaped(variant) + " registered as a second alice");
      assertTrue(refused.getMessage().contains(SubjectNameRejection.INVALID_CHARACTER.code()),
          refused.getMessage());
      assertTrue(store.findByUsername(variant).isEmpty(), escaped(variant));
    }
  }
}
