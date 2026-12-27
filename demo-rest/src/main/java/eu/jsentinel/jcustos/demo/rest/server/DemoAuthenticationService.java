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
package eu.jsentinel.jcustos.demo.rest.server;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUser;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStore;

import java.util.Objects;

/**
 * The demo's {@link AuthenticationService}, passed to the bootstrap with
 * {@code .authentication(...)} (SL074, CWE-1188).
 * <p>
 * The REST routes do not consult it - the login handler checks the password itself and the
 * {@link DemoSubjectResolver} resolves bearer tokens and API keys. It is registered so that the
 * bootstrap has a service of record: without one, every start reported the ERROR
 * {@code missing-authentication-service}, and the demo could not run in mode {@code STRICT}.
 * Code that asks the resolver for the subject type, such as {@code JCustosEnforcer} or
 * {@code CurrentSubject}, sees {@link DemoUser}.
 * <p>
 * {@link #checkCredentials} delegates to {@link DemoUserStore#authenticate(String, String)},
 * which runs a key derivation for an unknown user name as well (JS-SEC-064) and reports a shed
 * verification as {@code CredentialVerificationUnavailableException} (JS-SEC-126).
 *
 * @since 00.87.00
 */
final class DemoAuthenticationService
    implements AuthenticationService<DemoAuthenticationService.Credentials, DemoUser> {

  /**
   * A user name and a password as typed.
   *
   * @param username the user name; non-null
   * @param password the password; non-null
   */
  record Credentials(String username, String password) {
    Credentials {
      Objects.requireNonNull(username, "username");
      Objects.requireNonNull(password, "password");
    }

    /** Never prints the password. */
    @Override
    public String toString() {
      return "Credentials[username=" + username + "]";
    }
  }

  private final DemoUserStore users;

  DemoAuthenticationService(DemoUserStore users) {
    this.users = Objects.requireNonNull(users, "users");
  }

  @Override
  public boolean checkCredentials(Credentials credentials) {
    return credentials != null
        && users.authenticate(credentials.username(), credentials.password()).isPresent();
  }

  @Override
  public DemoUser loadSubject(Credentials credentials) {
    return credentials == null ? null : users.findUser(credentials.username()).orElse(null);
  }

  @Override
  public Class<DemoUser> subjectType() {
    return DemoUser.class;
  }
}
