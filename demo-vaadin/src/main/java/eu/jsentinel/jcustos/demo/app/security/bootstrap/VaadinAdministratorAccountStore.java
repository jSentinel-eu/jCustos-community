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
package eu.jsentinel.jcustos.demo.app.security.bootstrap;

import eu.jsentinel.jcustos.bootstrap.AdministratorAccountStore;
import eu.jsentinel.jcustos.bootstrap.NewAdministrator;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectory;
import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;

import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Adapter that exposes a {@link DemoUserDirectory} to the bootstrap
 * library.
 * <p>
 * The administrator's id lies above every id the directory has issued
 * (SB38-B), never below {@value #FIRST_ADMINISTRATOR_ID}: it never collides
 * with an existing account, which the directory would refuse, and never
 * repeats the id of a deleted account.
 */
public final class VaadinAdministratorAccountStore implements AdministratorAccountStore {

  /** The lowest id an administrator created by the setup gets. */
  static final long FIRST_ADMINISTRATOR_ID = 1000L;

  private final DemoUserDirectory directory;

  public VaadinAdministratorAccountStore(DemoUserDirectory directory) {
    this.directory = Objects.requireNonNull(directory, "directory");
  }

  @Override
  public boolean hasAnyAdministrator() {
    return directory.hasAnyAdministrator();
  }

  @Override
  public void createAdministrator(NewAdministrator newAdministrator) {
    Set<AuthorizationRole> roles = new HashSet<>();
    roles.add(AuthorizationRole.ADMIN);
    roles.add(AuthorizationRole.USER);
    String displayName = newAdministrator.displayName() == null || newAdministrator.displayName().isBlank()
        ? newAdministrator.username()
        : newAdministrator.displayName();
    MyUser user = new MyUser(
        Math.max(FIRST_ADMINISTRATOR_ID, directory.highestIssuedId() + 1), displayName, roles);
    directory.registerWithHashedPassword(newAdministrator.username(), newAdministrator.passwordHash(), user);
  }
}
