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

import java.util.Objects;

/**
 * Input for {@link DemoBackendClient#createInitialAdmin(BootstrapAdminRequest)}.
 * Password is held as {@code char[]} so the caller can clear it after the
 * call returns.
 * <p>
 * {@link #toString()} masks the one-time bootstrap token and the password on purpose (SL072,
 * CWE-532, the demo sibling of SA27 and R021): the generated form would print the token,
 * which creates the first administrator while it is valid, into every log line that formats
 * the request.
 */
public record BootstrapAdminRequest(
    String bootstrapToken,
    String username,
    char[] password,
    String displayName,
    String email
) {

  public BootstrapAdminRequest {
    Objects.requireNonNull(bootstrapToken, "bootstrapToken");
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(password, "password");
  }

  /** Fixed masks instead of the token and the password; the other components as they are. */
  @Override
  public String toString() {
    return "BootstrapAdminRequest[bootstrapToken=***, username=" + username
        + ", password=***, displayName=" + displayName + ", email=" + email + "]";
  }
}
