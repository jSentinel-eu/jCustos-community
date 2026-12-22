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
package eu.jsentinel.jcustos.session.vaadin;

import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER43 (CWE-1108): the store of the per-request revocation check is process-global. A
 * different store is refused while one is registered, instead of silently replacing it - a
 * second application in the same JVM would otherwise check the sessions of the first against
 * its own records.
 */
@DisplayName("ER43 — VaadinSessionRevocation refuses to replace a registered store")
class VaadinSessionRevocationStoreConflictTest {

  private final InMemorySessionStore first = new InMemorySessionStore();
  private final InMemorySessionStore second = new InMemorySessionStore();

  @BeforeEach
  @AfterEach
  void reset() {
    VaadinSessionRevocation.reset();
  }

  @Test
  @DisplayName("a different store throws and the registered store stays")
  void differentStoreIsRefused() {
    VaadinSessionRevocation.useSessionStore(first);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> VaadinSessionRevocation.useSessionStore(second));

    assertTrue(refused.getMessage().contains("process-global"), refused.getMessage());
    assertSame(first, VaadinSessionRevocation.findSessionStore().orElseThrow());
    assertThrows(IllegalStateException.class,
        () -> VaadinSessionRevocation.requireCompatibleSessionStore(second));
  }

  @Test
  @DisplayName("the same store again is idempotent")
  void sameStoreIsIdempotent() {
    VaadinSessionRevocation.useSessionStore(first);

    assertDoesNotThrow(() -> VaadinSessionRevocation.useSessionStore(first));
    assertDoesNotThrow(() -> VaadinSessionRevocation.requireCompatibleSessionStore(first));
    assertSame(first, VaadinSessionRevocation.findSessionStore().orElseThrow());
  }

  @Test
  @DisplayName("an equal store (another view of the same records) is accepted and the first instance stays")
  void equalStoreIsAccepted() {
    SessionStore view = viewOf(first);
    SessionStore otherView = viewOf(first);
    VaadinSessionRevocation.useSessionStore(view);

    assertDoesNotThrow(() -> VaadinSessionRevocation.useSessionStore(otherView));
    assertSame(view, VaadinSessionRevocation.findSessionStore().orElseThrow());
    assertThrows(IllegalStateException.class,
        () -> VaadinSessionRevocation.useSessionStore(viewOf(second)));
  }

  /**
   * A view onto {@code backing} that is equal to every other view onto it - as the
   * Eclipse-Store adapter's session store views are. A JDK proxy, no mock.
   */
  private static SessionStore viewOf(InMemorySessionStore backing) {
    InvocationHandler handler = new InvocationHandler() {
      @Override
      public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        return switch (method.getName()) {
          case "equals" -> args[0] != null && Proxy.isProxyClass(args[0].getClass())
              && Proxy.getInvocationHandler(args[0]) instanceof InvocationHandler other
              && other.toString().equals(this.toString());
          case "hashCode" -> System.identityHashCode(backing);
          case "toString" -> "view-of-" + System.identityHashCode(backing);
          default -> method.invoke(backing, args);
        };
      }

      @Override
      public String toString() {
        return "view-of-" + System.identityHashCode(backing);
      }
    };
    return (SessionStore) Proxy.newProxyInstance(SessionStore.class.getClassLoader(),
        new Class<?>[] {SessionStore.class}, handler);
  }

  @Test
  @DisplayName("switching the check off with null allows registering another store")
  void nullSwitchesOffAndAllowsAReInit() {
    VaadinSessionRevocation.useSessionStore(first);

    VaadinSessionRevocation.useSessionStore(null);
    assertTrue(VaadinSessionRevocation.findSessionStore().isEmpty());

    VaadinSessionRevocation.useSessionStore(second);
    assertSame(second, VaadinSessionRevocation.findSessionStore().orElseThrow());
  }

  @Test
  @DisplayName("the compatibility check changes nothing")
  void compatibilityCheckDoesNotRegister() {
    VaadinSessionRevocation.requireCompatibleSessionStore(first);

    assertTrue(VaadinSessionRevocation.findSessionStore().isEmpty());
  }
}
