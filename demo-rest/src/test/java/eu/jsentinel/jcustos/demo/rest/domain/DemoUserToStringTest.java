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
package eu.jsentinel.jcustos.demo.rest.domain;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC118 (CWE-532): {@link DemoUser#toString()} names the account but not its password hash. The
 * generated record form printed the hash into any log line or exception message that formatted
 * the record, and a logged hash can be attacked offline.
 */
@DisplayName("SC118 — DemoUser.toString() masks the password hash")
class DemoUserToStringTest {

  private static final String HASH = "$pbkdf2$synthetic-hash-SC118";

  @Test
  @DisplayName("the user name, display name and role appear, the hash does not")
  void masksThePasswordHash() {
    String text = new DemoUser("alice", "Alice", HASH, DemoRole.ROLE_VIEWER).toString();

    assertFalse(text.contains(HASH), text);
    assertFalse(text.contains("synthetic-hash"), text);
    assertTrue(text.contains("alice"), text);
    assertTrue(text.contains("Alice"), text);
    assertTrue(text.contains("ROLE_VIEWER"), text);
    assertTrue(text.contains("passwordHash=***"), text);
  }

  @Test
  @DisplayName("a record that embeds the user, such as RoleChange, does not print the hash either")
  void embeddingRecordsInheritTheMask() {
    DemoUser user = new DemoUser("alice", "Alice", HASH, DemoRole.ROLE_VIEWER);

    String text = new DemoUserStore.RoleChange(user, true).toString();

    assertFalse(text.contains(HASH), text);
    assertTrue(text.contains("alice"), text);
  }
}
