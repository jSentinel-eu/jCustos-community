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

/**
 * Demo-only user record. Stores a hashed password — never plaintext.
 * <p>
 * Production systems must replace this with a real authentication store.
 * <p>
 * {@link #toString()} masks the password hash on purpose (SC118, CWE-532): the generated form
 * would print it - salt and derived bytes included - into every log line, exception message or
 * string concatenation that formats the record, and a logged hash can be attacked offline.
 * Until 00.86.00 it did. Keep the override.
 */
public record DemoUser(
    String username,
    String displayName,
    String passwordHash,
    DemoRole role
) {

  /**
   * The user name, the display name and the role; a fixed mask instead of the password hash.
   *
   * @return a description without the password hash
   */
  @Override
  public String toString() {
    return "DemoUser[username=" + username + ", displayName=" + displayName
        + ", passwordHash=***, role=" + role + "]";
  }
}
