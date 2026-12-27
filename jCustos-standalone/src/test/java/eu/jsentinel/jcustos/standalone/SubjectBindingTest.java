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

import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.standalone.ThreadLocalTokenCredentialStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL179 (CWE-613, CWE-226): a subject handed to a pooled worker must not outlive the task or the
 * user's logout. Covers {@link SubjectBinding} (bind, run, restore in {@code finally}), the logout
 * epoch of {@link ThreadLocalSubjectStore} that {@link StandaloneLoginFlow#logout()} advances, the
 * opt-out {@link ThreadLocalSubjectStore#perThreadLogout()} and the documentation of both.
 *
 * <p>No mocks: the real {@link ThreadLocalSubjectStore}, {@link ThreadLocalTokenCredentialStore},
 * {@link StandaloneLoginFlow}, {@link SecuredProxy} with the in-memory role table of
 * {@link SecuredProxyDefaultMethodTest}, and a real single-thread executor.
 */
@DisplayName("SL179 - subject bindings on pooled workers end with the task and with the logout")
class SubjectBindingTest {

  private static final String ALICE = "alice";
  private static final String ADMIN = "admin";

  private final ThreadLocalSubjectStore subjects = new ThreadLocalSubjectStore();
  private final ThreadLocalTokenCredentialStore tokens = new ThreadLocalTokenCredentialStore();
  private ExecutorService worker;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setAuthenticationService(
        new SecuredProxyDefaultMethodTest.NameAuthentication());
    JCustosServiceResolver.setAuthorizationService(
        new SecuredProxyDefaultMethodTest.RoleTableAuthorization());
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    SubjectStores.reset();
    SubjectStores.setSubjectStore(subjects);
    SubjectBinding.resetWarnings();
    worker = Executors.newSingleThreadExecutor();
  }

  @AfterEach
  void tearDown() throws InterruptedException {
    worker.submit(() -> {
      subjects.clear();
      tokens.clear();
    });
    worker.shutdown();
    assertTrue(worker.awaitTermination(10, TimeUnit.SECONDS));
    subjects.clear();
    tokens.clear();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  // ── SubjectBinding ─────────────────────────────────────────────

  @Test
  @DisplayName("wrap binds for the task only; the next task on the same worker sees no subject")
  void wrap_bindsForTheTaskOnly() throws Exception {
    AtomicReference<Optional<String>> seen = new AtomicReference<>();
    worker.submit(SubjectBinding.wrap(ALICE, String.class,
        () -> seen.set(subjects.currentSubject(String.class)))).get();
    Optional<String> during = seen.get();

    assertEquals(Optional.of(ALICE), during);
    assertEquals(Optional.empty(), onWorker());
  }

  @Test
  @DisplayName("the binding is removed also when the task throws")
  void wrap_removesTheBindingWhenTheTaskThrows() throws Exception {
    ExecutionException failed = assertThrows(ExecutionException.class, () -> worker.submit(
        SubjectBinding.wrap(ALICE, String.class, () -> {
          throw new IllegalStateException("synthetic task failure");
        })).get());

    assertTrue(failed.getCause() instanceof IllegalStateException, failed.toString());
    assertEquals(Optional.empty(), onWorker());
  }

  @Test
  @DisplayName("an existing binding on the worker is restored after runAs, not deleted")
  void runAs_restoresThePreviousBinding() throws Exception {
    Optional<String> afterwards = worker.submit(() -> {
      subjects.setCurrentSubject(ADMIN, String.class);
      try {
        SubjectBinding.runAs(ALICE, String.class,
            () -> assertEquals(Optional.of(ALICE), subjects.currentSubject(String.class)));
        return subjects.currentSubject(String.class);
      } finally {
        subjects.deleteCurrentSubject(String.class);
      }
    }).get();

    assertEquals(Optional.of(ADMIN), afterwards);
  }

  @Test
  @DisplayName("callAs returns the result and hands the task's checked exception to the caller")
  void callAs_returnsAndPropagates() throws Exception {
    assertEquals("as alice", SubjectBinding.callAs(ALICE, String.class,
        () -> "as " + subjects.currentSubject(String.class).orElseThrow()));
    assertEquals(Optional.empty(), subjects.currentSubject(String.class));

    IOException thrown = new IOException("synthetic checked failure");
    IOException seen = assertThrows(IOException.class,
        () -> SubjectBinding.callAs(ALICE, String.class, () -> {
          throw thrown;
        }));
    assertSame(thrown, seen);
    assertEquals(Optional.empty(), subjects.currentSubject(String.class));
  }

  @Test
  @DisplayName("the token slot: empty during a task as another subject, restored afterwards")
  void runAs_tokenSlotBelongsToTheSubject() {
    subjects.setCurrentSubject(ADMIN, String.class);
    tokens.bind(new BearerToken("synthetic-admin-token"));

    SubjectBinding.runAs(ALICE, String.class, () -> {
      assertTrue(tokens.current().isEmpty(), "alice's task must not carry the admin's token");
      tokens.bind(new BearerToken("synthetic-alice-token"));
    });

    assertEquals(Optional.of(ADMIN), subjects.currentSubject(String.class));
    assertEquals(Optional.of("synthetic-admin-token"), tokens.current().map(TokenCredential::value));

    SubjectBinding.runAs(ADMIN, String.class, () -> assertEquals(
        Optional.of("synthetic-admin-token"), tokens.current().map(TokenCredential::value),
        "a task as the same subject keeps its token"));
  }

  @Test
  @DisplayName("a logout during the task: the previous binding is not restored")
  void runAs_logoutDuringTheTask_restoresNothing() {
    StandaloneLoginFlow<String, String> flow = newFlow();
    subjects.setCurrentSubject(ADMIN, String.class);
    tokens.bind(new BearerToken("synthetic-admin-token"));

    SubjectBinding.runAs(ALICE, String.class, () -> {
      try {
        worker.submit(flow::logout).get();
      } catch (InterruptedException | ExecutionException failed) {
        throw new IllegalStateException(failed);
      }
    });

    assertEquals(Optional.empty(), subjects.currentSubject(String.class));
    assertTrue(tokens.current().isEmpty());
  }

  @Test
  @DisplayName("a store all threads share is not written; the task runs unchanged")
  void sharedStore_isNotWritten() {
    SharedStore shared = new SharedStore();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(shared);

    SubjectBinding.runAs(ALICE, String.class,
        () -> assertEquals(Optional.empty(), shared.currentSubject(String.class)));

    assertEquals(0, shared.writes);
  }

  // ── logout epoch ───────────────────────────────────────────────

  @Test
  @DisplayName("logout on the main thread ends a binding left on the worker; @RequiresRole is refused there")
  void logout_endsTheBindingLeftOnTheWorker() throws Exception {
    StandaloneLoginFlow<String, String> flow = newFlow();
    flow.login(ADMIN, ADMIN);
    // the pattern of the finding: bound on the worker, never removed
    worker.submit(() -> subjects.setCurrentSubject(ADMIN, String.class)).get();
    assertEquals(Optional.of(ADMIN), onWorker());

    flow.logout();

    assertEquals(Optional.empty(), onWorker(), "the logout reaches the pooled worker");
    AdminOperations secured = SecuredProxy.wrap(AdminOperations.class, new Wiper());
    ExecutionException refused = assertThrows(ExecutionException.class,
        () -> worker.submit(secured::wipe).get());
    assertTrue(refused.getCause() instanceof AccessDeniedException, refused.toString());

    flow.login(ALICE, ALICE);
    assertEquals(Optional.of(ALICE), subjects.currentSubject(String.class),
        "a login after the logout binds as usual");
  }

  @Test
  @DisplayName("perThreadLogout(): a logout leaves the bindings of other threads alone")
  void perThreadLogout_keepsOtherThreads() throws Exception {
    ThreadLocalSubjectStore perThread = ThreadLocalSubjectStore.perThreadLogout();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(perThread);
    StandaloneLoginFlow<String, String> flow = newFlow();
    flow.login(ADMIN, ADMIN);
    worker.submit(() -> perThread.setCurrentSubject(ALICE, String.class)).get();

    flow.logout();

    assertEquals(Optional.empty(), perThread.currentSubject(String.class));
    assertEquals(Optional.of(ALICE), worker.submit(() -> perThread.currentSubject(String.class)).get(),
        "the opt-out keeps the logout per thread");
    worker.submit(perThread::clear).get();
    assertTrue(subjects.logoutEndsEveryThread());
    assertTrue(!perThread.logoutEndsEveryThread());
  }

  @Test
  @DisplayName("invalidateAll() ends earlier bindings only; later ones stand")
  void invalidateAll_endsEarlierBindingsOnly() {
    subjects.setCurrentSubject(ALICE, String.class);
    subjects.invalidateAll();
    assertEquals(Optional.empty(), subjects.currentSubject(String.class));

    subjects.setCurrentSubject(ADMIN, String.class);
    assertEquals(Optional.of(ADMIN), subjects.currentSubject(String.class));
  }

  // ── documentation ──────────────────────────────────────────────

  @Test
  @DisplayName("README section 4 and the store's Javadoc name the helper and the finally cleanup")
  void documentationNamesTheCleanup() throws IOException {
    String readme = Files.readString(Path.of("..", "README.md"), StandardCharsets.UTF_8);
    int start = readme.indexOf("### 4. SubjectStore — ThreadLocal by default");
    assertTrue(start >= 0, "README section 4 is missing");
    int end = readme.indexOf("\n## ", start);
    String section = readme.substring(start, end < 0 ? readme.length() : end);
    assertTrue(section.contains("SubjectBinding.wrap("), section);
    assertTrue(section.contains("finally"), section);
    assertTrue(section.contains("ThreadLocalSubjectStore.perThreadLogout()"), section);

    String javadoc = Files.readString(Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
        "standalone", "ThreadLocalSubjectStore.java"), StandardCharsets.UTF_8);
    assertTrue(javadoc.contains("{@link SubjectBinding}"), "Javadoc names the helper");
    assertTrue(javadoc.contains("deleteCurrentSubject} in a {@code finally} block"),
        "Javadoc requires the finally cleanup");
  }

  // ── fixtures ───────────────────────────────────────────────────

  private StandaloneLoginFlow<String, String> newFlow() {
    return new StandaloneLoginFlow<>(new SecuredProxyDefaultMethodTest.NameAuthentication(),
        Clock.systemUTC());
  }

  private Optional<String> onWorker() throws Exception {
    return worker.submit(() -> SubjectStores.subjectStore().currentSubject(String.class)).get();
  }

  /** An operation only an administrator may run. */
  public interface AdminOperations {
    @RequiresRole("ADMIN")
    String wipe();
  }

  /** The implementation behind the proxy. */
  public static final class Wiper implements AdminOperations {
    @Override
    public String wipe() {
      return "WIPED";
    }
  }

  /** A real store all threads share (not thread-confined), counting its writes. */
  private static final class SharedStore implements SubjectStore {
    private volatile Object subject;
    int writes;

    @Override
    public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.ofNullable(subject).filter(subjectType::isInstance).map(subjectType::cast);
    }

    @Override
    public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      writes++;
      this.subject = subject;
    }

    @Override
    public <T> void deleteCurrentSubject(Class<T> subjectType) {
      writes++;
      subject = null;
    }
  }
}
