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

import eu.jsentinel.jcustos.annotations.PropagateToken;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
import eu.jsentinel.jcustos.credential.propagation.PassThroughStrategy;
import eu.jsentinel.jcustos.propagation.proxy.PropagatingProxy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC012-D3 (CWE-863, CWE-522): {@link SecuredProxy} and {@link PropagatingProxy} stacked in both
 * orders over an interface with a default method. Before the fix the outer proxy saw the inner
 * one's final, non-default method, delegated the default method to it, and the inner proxy ran
 * the body with itself as {@code this}: a {@code USER} reached {@code deleteAll()} unchecked
 * (secured outside), and the orders token reached the crm-annotated {@code deleteAll()}
 * (propagating outside).
 *
 * <p>No mocks: the real {@link ThreadLocalSubjectStore}, the in-memory authentication and role
 * table of {@link SecuredProxyDefaultMethodTest}, the real {@link InMemoryTokenCredentialStore},
 * {@link PassThroughStrategy} and both proxies. The implementation records the header the
 * documented interceptor pattern would apply ({@link OutboundHeaderContext#current()}).
 */
@DisplayName("SecuredProxy and PropagatingProxy stacked - default methods fail closed (SC012-D3)")
class SecuredProxyStackedPropagatingProxyTest {

  private static final String TOKEN = "synthetic-orders-token";
  private static final String BEARER = "Bearer " + TOKEN;
  private static final Optional<String> NO_HEADER = Optional.empty();

  private final ThreadLocalSubjectStore subjects = new ThreadLocalSubjectStore();
  private final InMemoryTokenCredentialStore tokens = new InMemoryTokenCredentialStore();

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(
        new SecuredProxyDefaultMethodTest.NameAuthentication());
    JCustosServiceResolver.setAuthorizationService(
        new SecuredProxyDefaultMethodTest.RoleTableAuthorization());
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    JCustosServiceResolver.registerOutboundTokenStrategy(
        PassThroughStrategy.NAME, PassThroughStrategy.INSTANCE);
    SubjectStores.reset();
    SubjectStores.setSubjectStore(subjects);
    tokens.bind(new BearerToken(TOKEN, Optional.empty(), Optional.of("orders"), Optional.empty()));
  }

  @AfterEach
  void tearDown() {
    subjects.clear();
    SubjectStores.reset();
    OutboundHeaderContext.clear();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("secured over propagating: a USER calling reset() is refused, deleteAll() never runs")
  void securedOverPropagating_user_defaultMethodRefused() {
    signIn("alice");
    RecordingStore implementation = new RecordingStore();
    StackedStore stacked = SecuredProxy.wrap(StackedStore.class,
        PropagatingProxy.wrap(StackedStore.class, implementation));

    IllegalStateException refused = assertThrows(IllegalStateException.class, stacked::reset);

    assertTrue(refused.getMessage().contains("JDK dynamic proxy"), refused.getMessage());
    assertEquals(List.of(), implementation.deleteAllSaw, "deleteAll() must not run unchecked");

    assertEquals("loaded", stacked.load());
    assertEquals(List.of(Optional.of(BEARER)), implementation.loadSaw,
        "a method that is not a default is checked and propagated as before");
    assertThrows(AccessDeniedException.class, stacked::deleteAll);
    assertEquals(List.of(), implementation.deleteAllSaw);
  }

  @Test
  @DisplayName("secured over propagating: an ADMIN calling reset() is refused as well")
  void securedOverPropagating_admin_defaultMethodRefused() {
    signIn("admin");
    RecordingStore implementation = new RecordingStore();
    StackedStore stacked = SecuredProxy.wrap(StackedStore.class,
        PropagatingProxy.wrap(StackedStore.class, implementation));

    assertThrows(IllegalStateException.class, stacked::reset);
    assertEquals(List.of(), implementation.deleteAllSaw);
  }

  @Test
  @DisplayName("propagating over secured: an ADMIN calling reset() sends no orders token to deleteAll()")
  void propagatingOverSecured_admin_noHeaderReachesDeleteAll() {
    signIn("admin");
    RecordingStore implementation = new RecordingStore();
    StackedReportedStore stacked = PropagatingProxy.wrap(StackedReportedStore.class,
        SecuredProxy.wrap(StackedReportedStore.class, implementation));

    String log = capturingLog(() -> assertEquals("deleted", stacked.reset()));

    assertEquals(List.of(NO_HEADER), implementation.deleteAllSaw,
        "the orders token must not reach the crm-annotated deleteAll()");
    assertTrue(log.contains(PropagatingProxy.DEFAULT_METHOD_NOT_INTERCEPTED + ": service="
            + StackedReportedStore.class.getName() + " method=reset"),
        "the outer proxy reports the default method it could not intercept: " + log);
    assertTrue(OutboundHeaderContext.current().isEmpty());

    assertEquals("loaded", stacked.load());
    assertEquals(List.of(Optional.of(BEARER)), implementation.loadSaw,
        "a method that is not a default is propagated and checked as before");
  }

  @Test
  @DisplayName("propagating over secured: the inner checks of reset() and of deleteAll() still run")
  void propagatingOverSecured_innerChecksKept() {
    RecordingStore implementation = new RecordingStore();
    StackedStore stacked = PropagatingProxy.wrap(StackedStore.class,
        SecuredProxy.wrap(StackedStore.class, implementation));

    signIn("alice");
    assertThrows(AccessDeniedException.class, stacked::reset,
        "deleteAll() inside reset() is checked by the inner SecuredProxy");
    signIn("nobody");
    assertThrows(AccessDeniedException.class, stacked::reset,
        "the inner check of the default method itself runs");
    assertEquals(List.of(), implementation.deleteAllSaw);
  }

  // ── fixtures ───────────────────────────────────────────────────

  private void signIn(String name) {
    subjects.setCurrentSubject(name, String.class);
  }

  /** Runs the action and returns what was written to the log (slf4j-simple, stderr) meanwhile. */
  private static String capturingLog(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  private static Optional<String> currentHeader() {
    return OutboundHeaderContext.current().map(HeaderValue::value);
  }

  /** The reviewer's shape: orders on the interface, crm and ADMIN on deleteAll(). */
  @PropagateToken(audience = "orders")
  public interface StackedStore {
    @RequiresRole("ADMIN")
    @PropagateToken(audience = "crm")
    String deleteAll();

    @RequiresRole("USER")
    String load();

    @RequiresRole("USER")
    default String reset() {
      return deleteAll();
    }
  }

  /** Own interface name, so the once-per-JVM report of {@link PropagatingProxy} is fresh here. */
  @PropagateToken(audience = "orders")
  public interface StackedReportedStore extends StackedStore {
  }

  /** Records the header each call would send. */
  public static final class RecordingStore implements StackedReportedStore {
    final List<Optional<String>> deleteAllSaw = new CopyOnWriteArrayList<>();
    final List<Optional<String>> loadSaw = new CopyOnWriteArrayList<>();

    @Override
    public String deleteAll() {
      deleteAllSaw.add(currentHeader());
      return "deleted";
    }

    @Override
    public String load() {
      loadSaw.add(currentHeader());
      return "loaded";
    }
  }
}
