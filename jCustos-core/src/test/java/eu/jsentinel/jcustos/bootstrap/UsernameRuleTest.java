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
package eu.jsentinel.jcustos.bootstrap;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL097, SL112: the shared user-name rule - the one the bootstrap applied privately until
 * 00.86.00.
 */
class UsernameRuleTest {

  @ParameterizedTest
  @ValueSource(strings = {"admin", "ops.1", "a", "A-b_c.d", "0123456789"})
  @DisplayName("names from [A-Za-z0-9._-] are valid")
  void acceptsAllowedNames(String name) {
    assertTrue(UsernameRule.isValid(name), name);
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "admin ", " admin", "bob?x", "bob#x", "bob%3Fx", "a b", "x|y",
      "a%2Fb", "a/b", "evil\nadmin", "ädmin", "admin\u0000"})
  @DisplayName("white space, URI characters, control characters and non-ASCII are refused")
  void refusesOtherNames(String name) {
    assertFalse(UsernameRule.isValid(name), name);
  }

  @Test
  @DisplayName("null is refused")
  void refusesNull() {
    assertFalse(UsernameRule.isValid(null));
  }

  @Test
  @DisplayName("64 characters are the limit")
  void lengthLimit() {
    assertTrue(UsernameRule.isValid("a".repeat(UsernameRule.MAX_LENGTH)));
    assertFalse(UsernameRule.isValid("a".repeat(UsernameRule.MAX_LENGTH + 1)));
  }

  @Test
  @DisplayName("names differing in case have one canonical form")
  void canonicalIgnoresCase() {
    assertEquals(UsernameRule.canonical("admin"), UsernameRule.canonical("ADMIN"));
    assertEquals("admin", UsernameRule.canonical("Admin"));
  }

  @Test
  @DisplayName("the bootstrap reports the shared violation message")
  void messageNamesTheRule() {
    assertEquals("username must be 1-64 chars of [A-Za-z0-9._-]", UsernameRule.VIOLATION_MESSAGE);
  }
}
