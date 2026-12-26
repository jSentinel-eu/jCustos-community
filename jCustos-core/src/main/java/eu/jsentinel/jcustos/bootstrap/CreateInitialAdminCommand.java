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
 * Command consumed by {@link InitialAdminBootstrapService#createInitialAdmin}.
 * <p>
 * The {@code password} field uses {@code char[]} so the caller can clear it
 * after use. The bootstrap service hashes it and clears the array before
 * returning.
 *
 * @param bootstrapToken single-use token issued during first-run bootstrap
 * @param username       requested administrator username
 * @param password       plain-text password as a char array; will be hashed
 *                       and may be cleared by the service after use
 * @param displayName    optional human-readable display name, or {@code null}
 * @param email          optional contact email, or {@code null}
 * @param clientAddress  address of the client that submitted the set-up, as
 *                       resolved by the adapter's {@code ClientAddressResolver}
 *                       ({@code RestClientAddress.resolve(...)},
 *                       {@code VaadinClientAddress.current()}), or
 *                       {@code null} when there is none (console input). It
 *                       reaches the {@code BootstrapAdminCreated},
 *                       {@code BootstrapTokenRejected} and
 *                       {@code BootstrapSetupRejected} audit events (SL001,
 *                       CWE-778); since 00.87.00
 */
public record CreateInitialAdminCommand(
    String bootstrapToken,
    String username,
    char[] password,
    String displayName,
    String email,
    String clientAddress
) {

  /** Defensive constructor — rejects null token, username, password. */
  public CreateInitialAdminCommand {
    Objects.requireNonNull(bootstrapToken, "bootstrapToken");
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(password, "password");
  }

  /**
   * Builds a command without a client address; the audit events of the
   * set-up then carry none. Kept so that callers of 00.86.00 compile
   * unchanged. Adapters that know the address use the canonical constructor.
   *
   * @param bootstrapToken single-use token issued during first-run bootstrap
   * @param username       requested administrator username
   * @param password       plain-text password as a char array
   * @param displayName    optional human-readable display name, or {@code null}
   * @param email          optional contact email, or {@code null}
   */
  public CreateInitialAdminCommand(String bootstrapToken, String username, char[] password,
                                   String displayName, String email) {
    this(bootstrapToken, username, password, displayName, email, null);
  }

  /**
   * Masks the bootstrap token and the password. The compiler-generated
   * {@code toString()} would print the token — which authorises the creation
   * of the first administrator — into any log line or exception message that
   * stringifies the command (JS-SEC-127, CWE-532).
   *
   * @return a description without the token and the password; the client
   *     address is shown (SL001)
   */
  @Override
  public String toString() {
    return "CreateInitialAdminCommand[bootstrapToken=***, username=" + username
        + ", password=***, displayName=" + displayName
        + ", email=" + email + ", clientAddress=" + clientAddress + "]";
  }
}
