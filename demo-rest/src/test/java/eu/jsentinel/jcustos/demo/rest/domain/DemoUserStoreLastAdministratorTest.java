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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL076 (CWE-269, context CWE-841): {@link DemoUserStore#deleteUser} and {@link DemoUserStore#setRole} refuse
 * to remove the last {@code ROLE_ADMIN} under the store's monitor and publish no audit event
 * for the refused change. Real store, real PBKDF2 hashing with low synthetic parameters, the
 * real SPI audit service; no mocks.
 */
@DisplayName("SL076 - DemoUserStore keeps its last administrator")
class DemoUserStoreLastAdministratorTest {

  private static PasswordHashPolicy fastPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>();
    min.put(Pbkdf2ParameterNames.ITERATIONS, "500");
    min.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "10000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }

  private static long events(Class<?> type, String subject) {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.forSubject(subject))
        .stream().filter(type::isInstance).count();
  }

  @Test
  @DisplayName("the last administrator: LAST_ADMINISTRATOR, no change, no event")
  void lastAdministratorRefused() {
    DemoUserStore store = new DemoUserStore(PasswordHashingServices.defaults(fastPolicy()));
    String name = "solo-" + UUID.randomUUID();
    store.create(name, "synthetic-secret", null, DemoRole.ROLE_ADMIN);

    Result<DemoUser, DemoUserStoreError> deleted = store.deleteUser(name);
    assertTrue(deleted.isFailure());
    assertEquals(DemoUserStoreError.LAST_ADMINISTRATOR,
        deleted.fold(ignored -> null, error -> error));
    Result<DemoUserStore.RoleChange, DemoUserStoreError> demoted =
        store.setRole(name, DemoRole.ROLE_VIEWER);
    assertEquals(DemoUserStoreError.LAST_ADMINISTRATOR,
        demoted.fold(ignored -> null, error -> error));

    assertEquals(DemoRole.ROLE_ADMIN, store.findUser(name).orElseThrow().role());
    assertEquals(0, events(UserDeleted.class, name));
    assertEquals(0, events(RoleRevoked.class, name));
  }

  @Test
  @DisplayName("unknown names are UNKNOWN_USER; an unchanged role is a success without change")
  void unknownAndUnchanged() {
    DemoUserStore store = new DemoUserStore(PasswordHashingServices.defaults(fastPolicy()));
    assertEquals(DemoUserStoreError.UNKNOWN_USER,
        store.deleteUser("nobody").fold(ignored -> null, error -> error));
    assertEquals(DemoUserStoreError.UNKNOWN_USER,
        store.setRole("nobody", DemoRole.ROLE_ADMIN).fold(ignored -> null, error -> error));

    String name = "keep-" + UUID.randomUUID();
    store.create(name, "synthetic-secret", null, DemoRole.ROLE_ADMIN);
    DemoUserStore.RoleChange same = store.setRole(name, DemoRole.ROLE_ADMIN)
        .fold(change -> change, ignored -> null);
    assertFalse(same.changed());
  }

  @Test
  @DisplayName("with a second administrator, one may go; the remaining one may not")
  void secondAdministrator() {
    DemoUserStore store = new DemoUserStore(PasswordHashingServices.defaults(fastPolicy()));
    String first = "a1-" + UUID.randomUUID();
    String second = "a2-" + UUID.randomUUID();
    store.create(first, "synthetic-secret", null, DemoRole.ROLE_ADMIN);
    store.create(second, "synthetic-secret", null, DemoRole.ROLE_ADMIN);
    store.create("viewer-" + first, "synthetic-secret", null, DemoRole.ROLE_VIEWER);

    assertTrue(store.setRole(second, DemoRole.ROLE_EDITOR).isSuccess());
    assertEquals(1, events(RoleRevoked.class, second));
    assertTrue(store.deleteUser(first).isFailure());
    assertTrue(store.deleteUser(second).isSuccess());
    assertEquals(1, events(UserDeleted.class, second));
    assertTrue(store.deleteUser("viewer-" + first).isSuccess(),
        "accounts without ROLE_ADMIN are never held back");
  }
}
