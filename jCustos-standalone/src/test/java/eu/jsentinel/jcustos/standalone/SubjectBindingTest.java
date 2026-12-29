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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL179 (CWE-613, CWE-226): a subject handed to a pooled worker must not outlive the task or the
 * user's logout. Covers {@link SubjectBinding} (bind, run, restore in {@code finally}), the logout
 * epoch of {@link ThreadLocalSubjectStore} that {@link StandaloneLoginFlow#logout()} advances, the
 * opt-out {@link ThreadLocalSubjectStore#perThreadLogout()} and the documentation of both. RF10
 * adds the logout between {@link SubjectBinding#wrap} and the run: a task that waited in the queue
 * across a logout runs without the subject, also when the logout lands between the epoch check
 * and the bind, and each such run is logged as {@link SubjectBinding#LOGGED_OUT_NOT_BOUND}
 * without naming the subject (read from {@code System.err}, where slf4j-simple writes).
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

  // ── RF10: logout between wrap and run ──────────────────────────

  @Test
  @DisplayName("RF10: a wrapped task that waits in the queue across a logout runs anonymously and is refused")
  void wrap_logoutWhileQueued_runsAnonymouslyAndIsRefused() throws Exception {
    StandaloneLoginFlow<String, String> flow = newFlow();
    flow.login(ADMIN, ADMIN);
    AdminOperations secured = SecuredProxy.wrap(AdminOperations.class, new Wiper());
    CountDownLatch release = new CountDownLatch(1);
    worker.submit(() -> {
      release.await(10, TimeUnit.SECONDS);
      return null;
    });
    AtomicReference<Optional<String>> seen = new AtomicReference<>();
    AtomicReference<Throwable> wipe = new AtomicReference<>();
    Future<?> queued = worker.submit(SubjectBinding.wrap(ADMIN, String.class, () -> {
      seen.set(subjects.currentSubject(String.class));
      try {
        secured.wipe();
      } catch (RuntimeException refused) {
        wipe.set(refused);
      }
    }));

    String log = stdErrWhile(() -> {
      flow.logout();
      release.countDown();
      queued.get(10, TimeUnit.SECONDS);
    });

    assertEquals(Optional.empty(), seen.get(), "the task must not run as the logged-out admin");
    assertTrue(wipe.get() instanceof AccessDeniedException, String.valueOf(wipe.get()));
    assertEquals(Optional.empty(), onWorker());
    assertOneLoggedOutLine(log, String.class, ADMIN);
  }

  @Test
  @DisplayName("RF10: a logout between the epoch check and the bind does not leave the subject bound")
  void wrap_logoutBetweenCheckAndBind_runsAnonymously() throws Exception {
    LogoutOnCompare alice = new LogoutOnCompare("alice-subject", () -> { });
    // the worker's own binding: comparing it with the wrapped subject - which bound() does
    // after the epoch check and before the bind - starts a new logout epoch
    LogoutOnCompare earlier = new LogoutOnCompare("earlier-subject", subjects::invalidateAll);
    AtomicReference<Optional<LogoutOnCompare>> seen = new AtomicReference<>();
    Runnable wrapped = SubjectBinding.wrap(alice, LogoutOnCompare.class,
        () -> seen.set(subjects.currentSubject(LogoutOnCompare.class)));

    AtomicReference<Optional<LogoutOnCompare>> afterwards = new AtomicReference<>();
    String log = stdErrWhile(() -> worker.submit(() -> {
      subjects.setCurrentSubject(earlier, LogoutOnCompare.class);
      try {
        wrapped.run();
        afterwards.set(subjects.currentSubject(LogoutOnCompare.class));
        return null;
      } finally {
        subjects.deleteCurrentSubject(LogoutOnCompare.class);
      }
    }).get(10, TimeUnit.SECONDS));

    assertTrue(earlier.compared.get(), "the hook must have placed the logout before the bind");
    assertEquals(Optional.empty(), seen.get(),
        "a binding made after the logout would carry the new epoch and survive it");
    assertEquals(Optional.empty(), afterwards.get(),
        "the worker's earlier binding ended with the logout and is not restored");
    assertOneLoggedOutLine(log, LogoutOnCompare.class, "alice-subject");
  }

  @Test
  @DisplayName("RF10: a task wrapped after a new login runs as the new user")
  void wrap_afterANewLogin_runsAsTheNewUser() throws Exception {
    StandaloneLoginFlow<String, String> flow = newFlow();
    flow.login(ADMIN, ADMIN);
    flow.logout();
    flow.login(ADMIN, ADMIN);
    AdminOperations secured = SecuredProxy.wrap(AdminOperations.class, new Wiper());
    AtomicReference<String> wiped = new AtomicReference<>();

    worker.submit(SubjectBinding.wrap(ADMIN, String.class, () -> wiped.set(secured.wipe())))
        .get(10, TimeUnit.SECONDS);

    assertEquals("WIPED", wiped.get());
    assertEquals(Optional.empty(), onWorker());
  }

  @Test
  @DisplayName("RF10: after a logout the worker's own later binding is hidden during the task and restored after it")
  void wrap_logoutBeforeTheRun_keepsTheWorkersLaterBinding() throws Exception {
    tokens.bind(new BearerToken("synthetic-main-token"));
    Runnable wrapped = SubjectBinding.wrap(ALICE, String.class, () -> {
      assertEquals(Optional.empty(), subjects.currentSubject(String.class));
      assertTrue(tokens.current().isEmpty(), "the task must not carry the worker's token");
    });
    subjects.invalidateAll();

    Optional<String> afterwards = worker.submit(() -> {
      subjects.setCurrentSubject(ADMIN, String.class);
      tokens.bind(new BearerToken("synthetic-worker-token"));
      try {
        wrapped.run();
        assertEquals(Optional.of("synthetic-worker-token"),
            tokens.current().map(TokenCredential::value));
        return subjects.currentSubject(String.class);
      } finally {
        subjects.deleteCurrentSubject(String.class);
        tokens.clear();
      }
    }).get(10, TimeUnit.SECONDS);

    assertEquals(Optional.of(ADMIN), afterwards);
  }

  @Test
  @DisplayName("RF10: a store replaced between wrap and run does not get the captured subject")
  void wrap_storeReplacedBeforeTheRun_bindsNothing() throws Exception {
    AtomicReference<Optional<String>> seen = new AtomicReference<>();
    Runnable wrapped = SubjectBinding.wrap(ALICE, String.class,
        () -> seen.set(SubjectStores.subjectStore().currentSubject(String.class)));
    ThreadLocalSubjectStore replacement = new ThreadLocalSubjectStore();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(replacement);

    String log = stdErrWhile(() -> worker.submit(wrapped).get(10, TimeUnit.SECONDS));

    assertEquals(Optional.empty(), seen.get(),
        "the replacement store must not get the subject captured under the old one");
    assertEquals(Optional.empty(), onWorkerIn(replacement), "replacement store on the worker");
    assertEquals(Optional.empty(), onWorkerIn(subjects), "old store on the worker");
    assertOneLoggedOutLine(log, String.class, ALICE);
  }

  @Test
  @DisplayName("RF10: runAs binds at once and is not affected by an earlier logout")
  void runAs_afterALogout_bindsAsBefore() {
    subjects.invalidateAll();
    SubjectBinding.runAs(ALICE, String.class,
        () -> assertEquals(Optional.of(ALICE), subjects.currentSubject(String.class)));
    assertEquals(Optional.empty(), subjects.currentSubject(String.class));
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

  /** Reads the worker's binding in the given store, whichever store is active. */
  private Optional<String> onWorkerIn(SubjectStore store) throws Exception {
    return worker.submit(() -> store.currentSubject(String.class)).get(10, TimeUnit.SECONDS);
  }

  /** A step whose log output is captured; it may throw. */
  @FunctionalInterface
  private interface Step {
    void run() throws Exception;
  }

  /**
   * Captures what the test binding slf4j-simple prints to the current {@code System.err} while
   * {@code step} runs. No mock: the real logger writes, only its target stream is swapped.
   */
  private static String stdErrWhile(Step step) throws Exception {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      step.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  /** RF10: exactly one WARN line with the key; it names the subject type, never the subject. */
  private static void assertOneLoggedOutLine(String log, Class<?> subjectType, String subject) {
    List<String> lines = log.lines()
        .filter(line -> line.contains(SubjectBinding.LOGGED_OUT_NOT_BOUND))
        .toList();
    assertEquals(1, lines.size(),
        "expected one '" + SubjectBinding.LOGGED_OUT_NOT_BOUND + "' line in: " + log);
    String line = lines.get(0);
    assertTrue(line.contains("WARN"), line);
    assertTrue(line.contains(subjectType.getName()), "the line names the subject type: " + line);
    assertFalse(line.contains(subject), "the line must not name the subject: " + line);
  }

  /**
   * A subject whose {@code equals} runs a hook once. {@code SubjectBinding} compares the worker's
   * earlier binding with the wrapped subject between its epoch check and the bind, so the hook
   * places a logout exactly there - deterministically, without a mock.
   */
  private static final class LogoutOnCompare {
    private final String name;
    private final Runnable hook;
    private final AtomicBoolean compared = new AtomicBoolean();

    private LogoutOnCompare(String name, Runnable hook) {
      this.name = name;
      this.hook = hook;
    }

    @Override
    public boolean equals(Object other) {
      if (compared.compareAndSet(false, true)) {
        hook.run();
      }
      return other instanceof LogoutOnCompare that && that.name.equals(name);
    }

    @Override
    public int hashCode() {
      return name.hashCode();
    }

    @Override
    public String toString() {
      return name;
    }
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
