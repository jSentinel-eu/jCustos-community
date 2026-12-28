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

import java.util.Objects;

/**
 * Carrier record handed to {@link AdministratorAccountStore#createAdministrator(NewAdministrator)}.
 * The password is already hashed.
 *
 * <p>{@link #toString()} never prints the password hash or the e-mail address (SC054, CWE-532,
 * CWE-312): the hash is the full {@code $pwh$} envelope with algorithm, cost, salt and derived
 * key, enough for an offline guessing attack on the initial administrator password, and the
 * address is personal data. A store that logs the record, or an exception message that names it,
 * therefore carries neither. Read {@link #passwordHash()} and {@link #email()} where the values
 * are needed.</p>
 *
 * @param username     stable administrator username
 * @param displayName  optional human-readable display name, or {@code null}
 * @param email        optional contact email, or {@code null}
 * @param passwordHash pre-hashed password (never plain text)
 */
public record NewAdministrator(
    String username,
    String displayName,
    String email,
    String passwordHash
) {

  /** Defensive constructor — rejects null / blank username and passwordHash. */
  public NewAdministrator {
    Objects.requireNonNull(username, "username");
    if (username.isBlank()) throw new IllegalArgumentException("username must not be blank");
    Objects.requireNonNull(passwordHash, "passwordHash");
    if (passwordHash.isBlank()) throw new IllegalArgumentException("passwordHash must not be blank");
  }

  /**
   * The user name and display name, whether an e-mail address is present, and
   * {@code passwordHash=<redacted>} - never the hash or the address (SC054, CWE-532).
   *
   * @return for example
   *         {@code NewAdministrator[username=admin, displayName=Admin, email=<present>,
   *         passwordHash=<redacted>]}
   */
  @Override
  public String toString() {
    return "NewAdministrator["
        + "username=" + username
        + ", displayName=" + displayName
        + ", email=" + (email == null ? "<absent>" : "<present>")
        + ", passwordHash=<redacted>"
        + "]";
  }
}
