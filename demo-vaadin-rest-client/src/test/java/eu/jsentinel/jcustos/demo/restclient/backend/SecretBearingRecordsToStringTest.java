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
package eu.jsentinel.jcustos.demo.restclient.backend;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL072 (CWE-532): the records of the REST client that carry a password, a bearer token or the
 * bootstrap token never print it through {@code toString()}.
 */
@DisplayName("SL072 — secret-bearing records of the REST client mask their secret")
class SecretBearingRecordsToStringTest {

  private static final String PASSWORD = "synthetic-password";
  private static final String BEARER = "synthetic-bearer-token";
  private static final String BOOTSTRAP = "SYNT-HETI-CTOK-EN00-0000";

  @Test
  @DisplayName("Credentials shows the user name and masks the password")
  void credentials() {
    String text = new Credentials("alice", PASSWORD).toString();
    assertFalse(text.contains(PASSWORD), text);
    assertTrue(text.contains("alice"), text);
  }

  @Test
  @DisplayName("LoginResult.Authenticated masks the token and keeps the user")
  void authenticated() {
    LoginResult.Authenticated result = new LoginResult.Authenticated(
        BEARER, new RemoteUser("alice", "Alice", java.util.Set.of(), java.util.Set.of()));
    String text = String.valueOf(result);
    assertFalse(text.contains(BEARER), text);
    assertTrue(text.contains("alice"), text);
    assertEquals(BEARER, result.token());
  }

  @Test
  @DisplayName("BootstrapAdminRequest masks the bootstrap token and the password")
  void bootstrapAdminRequest() {
    char[] password = PASSWORD.toCharArray();
    BootstrapAdminRequest request = new BootstrapAdminRequest(
        BOOTSTRAP, "admin", password, "Admin", "admin@example.invalid");
    String text = request.toString();
    assertFalse(text.contains(BOOTSTRAP), text);
    assertFalse(text.contains(PASSWORD), text);
    assertFalse(text.contains("[C@"), "the char[] identity is not printed either: " + text);
    assertTrue(text.contains("admin"), text);
    assertTrue(text.contains("admin@example.invalid"), text);
    assertArrayEquals(PASSWORD.toCharArray(), request.password());
  }
}
