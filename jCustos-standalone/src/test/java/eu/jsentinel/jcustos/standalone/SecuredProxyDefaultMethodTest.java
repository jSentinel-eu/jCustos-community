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
package eu.jsentinel.jcustos.standalone;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC012, sibling in {@link SecuredProxy} (CWE-863): a default method of a secured interface
 * calls a method restricted to {@code ADMIN} through {@code this}. Before the fix its body ran
 * on the delegate, so only the default method's own restriction was checked and a {@code USER}
 * reached {@code deleteAll()}.
 *
 * <p>No mocks: the real {@link ThreadLocalSubjectStore}, an in-memory authentication and
 * authorisation service over a fixed role table, and the real {@link SecuredProxy} with
 * {@link eu.jsentinel.jcustos.authorization.api.JCustosEnforcer}.
 */
@DisplayName("SecuredProxy - default methods run through the proxy (SC012)")
class SecuredProxyDefaultMethodTest {

  private static final Map<String, Set<RoleName>> ROLES = Map.of(
      "alice", Set.of(new RoleName("USER")),
      "admin", Set.of(new RoleName("USER"), new RoleName("ADMIN")));

  private final ThreadLocalSubjectStore subjects = new ThreadLocalSubjectStore();

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(new NameAuthentication());
    JCustosServiceResolver.setAuthorizationService(new RoleTableAuthorization());
    SubjectStores.reset();
    SubjectStores.setSubjectStore(subjects);
  }

  @AfterEach
  void tearDown() {
    subjects.clear();
    SubjectStores.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a USER calling reset() is stopped at deleteAll(); the implementation of deleteAll() never runs")
  void defaultMethod_innerRestrictedCall_isChecked() {
    signIn("alice");
    CountingStore delegate = new CountingStore();
    Sc012Store secured = SecuredProxy.wrap(Sc012Store.class, delegate);

    assertThrows(AccessDeniedException.class, secured::reset);

    assertEquals(0, delegate.deleteAllCalls.get(), "deleteAll() must not run for a USER");
    assertEquals(0, delegate.auditCalls.get(), "the body stopped at the refused inner call");
  }

  @Test
  @DisplayName("an ADMIN calling reset() passes both checks and runs deleteAll() once")
  void defaultMethod_innerRestrictedCall_grantedForAdmin() {
    signIn("admin");
    CountingStore delegate = new CountingStore();
    Sc012Store secured = SecuredProxy.wrap(Sc012Store.class, delegate);

    secured.reset();

    assertEquals(1, delegate.deleteAllCalls.get());
    assertEquals(1, delegate.auditCalls.get());
  }

  @Test
  @DisplayName("an unannotated default method under deny-by-default is refused, its inner calls with it")
  void unannotatedDefaultMethod_denyByDefault_refused() {
    JCustosServiceResolver.setDenyByDefault(true);
    signIn("admin");
    CountingStore delegate = new CountingStore();
    Sc012Store secured = SecuredProxy.wrap(Sc012Store.class, delegate);

    assertThrows(AccessDeniedException.class, secured::wipe);
    assertEquals(0, delegate.deleteAllCalls.get());
  }

  @Test
  @DisplayName("a default method the delegate overrides runs on the delegate after its own check")
  void overriddenDefaultMethod_runsOnTheDelegate() {
    signIn("alice");
    OverridingStore delegate = new OverridingStore();
    Sc012Store secured = SecuredProxy.wrap(Sc012Store.class, delegate);

    secured.reset();

    assertEquals(1, delegate.resetCalls.get(), "the override runs exactly once");
  }

  @Test
  @DisplayName("a default overridden in a sub-interface the proxy does not implement is refused before its body")
  void defaultOverriddenInSubInterface_refused() {
    signIn("alice");
    WideStore delegate = new WideStore();
    Sc012Store secured = SecuredProxy.wrap(Sc012Store.class, delegate);

    IllegalStateException refused = assertThrows(IllegalStateException.class, secured::reset);

    assertTrue(refused.getMessage().contains(Sc012Store.class.getName() + "#reset"),
        "the message names the interface and the method: " + refused.getMessage());
    assertEquals(0, delegate.deleteAllCalls.get(), "the sub-interface body never runs");
  }

  @Test
  @DisplayName("SC012-D3: over a forwarding JDK proxy a default method is refused after its own check")
  void delegateIsJdkProxy_defaultMethodRefused_otherMethodsDelegated() {
    signIn("alice");
    CountingStore implementation = new CountingStore();
    Sc012Store secured = SecuredProxy.wrap(Sc012Store.class, forwarding(implementation));

    IllegalStateException refused = assertThrows(IllegalStateException.class, secured::reset);

    assertTrue(refused.getMessage().contains(Sc012Store.class.getName() + "#reset"),
        "the message names the interface and the method: " + refused.getMessage());
    assertTrue(refused.getMessage().contains("JDK dynamic proxy"), refused.getMessage());
    assertEquals(0, implementation.deleteAllCalls.get(),
        "the forwarding proxy must not run reset() with deleteAll() unchecked");

    secured.audit("direct");
    assertEquals(1, implementation.auditCalls.get(), "a method that is not a default delegates");
    assertThrows(AccessDeniedException.class, secured::deleteAll);
    assertEquals(0, implementation.deleteAllCalls.get());
  }

  @Test
  @DisplayName("SC012-D3: the default method's own check still comes first over a JDK proxy")
  void delegateIsJdkProxy_ownCheckFirst() {
    JCustosServiceResolver.setDenyByDefault(true);
    signIn("admin");
    CountingStore implementation = new CountingStore();
    Sc012Store secured = SecuredProxy.wrap(Sc012Store.class, forwarding(implementation));

    assertThrows(AccessDeniedException.class, secured::wipe);
    assertEquals(0, implementation.deleteAllCalls.get());
  }

  // ── fixtures ───────────────────────────────────────────────────

  private void signIn(String name) {
    subjects.setCurrentSubject(name, String.class);
  }

  /** A plain forwarding JDK proxy, as a metrics or logging layer would be. */
  private static Sc012Store forwarding(Sc012Store target) {
    InvocationHandler handler = (proxy, method, args) -> {
      try {
        return method.invoke(target, args);
      } catch (InvocationTargetException e) {
        throw e.getCause();
      }
    };
    return (Sc012Store) Proxy.newProxyInstance(Sc012Store.class.getClassLoader(),
        new Class<?>[]{Sc012Store.class}, handler);
  }

  public interface Sc012Store {
    @RequiresRole("ADMIN")
    void deleteAll();

    @RequiresRole("USER")
    void audit(String event);

    @RequiresRole("USER")
    default void reset() {
      deleteAll();
      audit("reset");
    }

    default void wipe() {
      deleteAll();
    }
  }

  /** Overrides reset() with a default of its own; a proxy of {@link Sc012Store} cannot run it. */
  public interface Sc012WideStore extends Sc012Store {
    @Override
    default void reset() {
      deleteAll();
    }
  }

  public static class CountingStore implements Sc012Store {
    final AtomicInteger deleteAllCalls = new AtomicInteger();
    final AtomicInteger auditCalls = new AtomicInteger();

    @Override public void deleteAll() { deleteAllCalls.incrementAndGet(); }
    @Override public void audit(String event) { auditCalls.incrementAndGet(); }
  }

  public static class OverridingStore extends CountingStore {
    final AtomicInteger resetCalls = new AtomicInteger();

    @Override public void reset() { resetCalls.incrementAndGet(); }
  }

  public static class WideStore extends CountingStore implements Sc012WideStore {
  }

  /** Authenticates by name; the subject is the name itself. */
  public static final class NameAuthentication implements AuthenticationService<String, String> {
    @Override public boolean checkCredentials(String credentials) { return ROLES.containsKey(credentials); }
    @Override public String loadSubject(String credentials) { return credentials; }
    @Override public Class<String> subjectType() { return String.class; }
  }

  /** Answers the roles of the fixed table; no permissions. */
  public static final class RoleTableAuthorization implements AuthorizationService<String> {
    @Override public HasRoles rolesFor(String subject) {
      return () -> List.copyOf(ROLES.getOrDefault(subject, Set.of()));
    }
    @Override public HasPermissions permissionsFor(String subject) {
      return List::of;
    }
  }
}
