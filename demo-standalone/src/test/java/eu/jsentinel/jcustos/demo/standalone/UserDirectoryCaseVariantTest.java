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
package eu.jsentinel.jcustos.demo.standalone;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC113 (JS-SEC-123, CWE-178): {@link UserDirectory} keys its accounts like the default login
 * throttle ({@code SubjectKeyCanonicalizer.defaults()}: NFKC, lower case, trimmed). Until
 * 00.86.00 names were compared exactly, so a second account in another spelling shared the
 * failure counter of the first and reset it with every sign-in of its own. Real directory, real
 * hashing; the names are unique to this test because the directory is a singleton.
 */
@DisplayName("SC113 - demo-standalone keeps one account per canonical name")
class UserDirectoryCaseVariantTest {

  private static final String NAME = "sc113-demo-standalone";
  private static final String PASSWORD = "Original-pass-2026";

  @BeforeAll
  static void addOriginal() {
    UserDirectory.instance().addUser(NAME, PASSWORD,
        new User(NAME, "Original", EnumSet.of(Role.MEMBER)));
  }

  @Test
  @DisplayName("case, width and white-space variants of a name in use are refused")
  void variantsAreRefused() {
    UserDirectory directory = UserDirectory.instance();
    for (String variant : List.of(NAME.toUpperCase(java.util.Locale.ROOT), " " + NAME + " ",
        "SC113-Demo-Standalone", "ｓｃ113-demo-standalone")) {
      assertThrows(IllegalStateException.class, () -> directory.addUser(variant,
          "Twin-pass-2026", new User(variant, "Twin", EnumSet.of(Role.ADMIN))), variant);
      assertTrue(directory.findByCredentials(
          new Credentials(variant, "Twin-pass-2026".toCharArray())).isEmpty(), variant);
    }
  }

  @Test
  @DisplayName("every spelling signs in to the one account")
  void everySpellingSignsIn() {
    UserDirectory directory = UserDirectory.instance();
    for (String variant : List.of(NAME, NAME.toUpperCase(java.util.Locale.ROOT),
        " " + NAME + " ", "ｓｃ113-demo-standalone")) {
      User found = directory.findByCredentials(
          new Credentials(variant, PASSWORD.toCharArray())).orElseThrow();
      assertEquals("Original", found.displayName(), variant);
      assertTrue(directory.storedPasswordHash(variant).isPresent(), variant);
    }
  }
}
