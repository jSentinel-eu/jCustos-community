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
package eu.jsentinel.jcustos.demo.app.security.model;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * SC119 (CWE-400, follow-up to RF07): creating an account derives the password hash outside the
 * directory's lock. Every successful login takes that lock to confirm the account (SB40); a
 * creation that hashed under it stalled the logins of everyone else for a whole key derivation,
 * and the login view waited for it in {@code hasAnyAdministrator()}.
 *
 * <p>The real {@link PasswordHashingServices#defaults()} sits behind a JDK dynamic proxy whose
 * {@code hash(...)} can be held at a latch once armed; every other call goes straight to the
 * real service. Every wait is bounded, so a directory that holds its lock across the derivation
 * fails the test instead of hanging it. No mocks.
 */
@DisplayName("SC119 — InMemoryDemoUserDirectory derives the hash of a new account outside its lock")
class InMemoryDemoUserDirectoryLockTest {

  /** Upper bound for anything that must not wait for the held derivation. */
  private static final long PROMPT_SECONDS = 5;
  /** Upper bound for the held derivation itself and for the threads after the release. */
  private static final long WAIT_SECONDS = 30;

  /** Passwords that pass the demo's preflight (SL064): long, not listed, no name in them. */
  private static final String ALICE_PASSWORD = "Quill-Harbour-7392";
  private static final String BOB_PASSWORD = "Copper-Meadow-5814";
  private static final String CAROL_PASSWORD = "Saffron-Delta-2047";
  private static final SubjectId ADMIN = SubjectId.of("1");
  private static final Set<AuthorizationRole> USER = Set.of(AuthorizationRole.USER);

  private HashGate gate;
  private InMemoryDemoUserDirectory directory;
  private ExecutorService threads;

  @BeforeEach
  void setUp() {
    gate = new HashGate(PasswordHashingServices.defaults());
    directory = new InMemoryDemoUserDirectory(gate.service(), false);
    directory.addUser("alice", ALICE_PASSWORD, new MyUser(1L, "Alice",
        EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)), ADMIN);
    threads = Executors.newCachedThreadPool();
  }

  @AfterEach
  void tearDown() {
    gate.release();
    threads.shutdownNow();
  }

  @Test
  @DisplayName("a login with the right password completes while a creation derives its hash")
  void loginDuringACreation() throws Exception {
    long before = directory.highestIssuedId();
    gate.arm(1);
    Future<Result<MyUser, UserDirectoryError>> creation = threads.submit(
        () -> directory.createUser("bob", BOB_PASSWORD, "Bob", USER, ADMIN));
    gate.awaitInHash();

    Future<Optional<MyUser>> login = threads.submit(
        () -> directory.findByCredentials(new Credentials("alice", ALICE_PASSWORD)));

    Optional<MyUser> signedIn = prompt(login, "the login waits for the key derivation of a "
        + "creation - does createUser hold the directory's lock across it?");
    assertEquals(Optional.of(1L), signedIn.map(MyUser::id));
    assertFalse(creation.isDone(), "the creation is still held in hash()");
    gate.release();
    assertTrue(creation.get(WAIT_SECONDS, TimeUnit.SECONDS).isSuccess());
    assertEquals(2, directory.all().count());
    assertEquals(before + 1, directory.highestIssuedId());
  }

  @Test
  @DisplayName("two creations under different names derive at the same time and get two ids")
  void twoParallelCreations() throws Exception {
    long before = directory.highestIssuedId();
    gate.arm(2);
    Future<Result<MyUser, UserDirectoryError>> bob = threads.submit(
        () -> directory.createUser("bob", BOB_PASSWORD, "Bob", USER, ADMIN));
    Future<Result<MyUser, UserDirectoryError>> carol = threads.submit(
        () -> directory.createUser("carol", CAROL_PASSWORD, "Carol", USER, ADMIN));

    gate.awaitInHash();
    gate.release();

    MyUser first = bob.get(WAIT_SECONDS, TimeUnit.SECONDS).getOrThrow();
    MyUser second = carol.get(WAIT_SECONDS, TimeUnit.SECONDS).getOrThrow();
    assertNotEquals(first.id(), second.id());
    assertEquals(before + 2, directory.highestIssuedId());
    assertEquals(Set.of(first.id(), second.id()), Set.of(before + 1, before + 2),
        "the ids are drawn when the accounts are stored, one after the other");
    assertEquals(Optional.of(first), directory.findByCredentials(new Credentials("bob", BOB_PASSWORD)));
    assertEquals(Optional.of(second),
        directory.findByCredentials(new Credentials("carol", CAROL_PASSWORD)));
  }

  @Test
  @DisplayName("two creations under the same name: one account, the other is refused as taken")
  void twoParallelCreationsOfTheSameName() throws Exception {
    long before = directory.highestIssuedId();
    gate.arm(2);
    Future<Result<MyUser, UserDirectoryError>> withBob = threads.submit(
        () -> directory.createUser("dave", BOB_PASSWORD, "Dave", USER, ADMIN));
    Future<Result<MyUser, UserDirectoryError>> withCarol = threads.submit(
        () -> directory.createUser("dave", CAROL_PASSWORD, "Dave", USER, ADMIN));

    gate.awaitInHash();
    gate.release();

    Result<MyUser, UserDirectoryError> a = withBob.get(WAIT_SECONDS, TimeUnit.SECONDS);
    Result<MyUser, UserDirectoryError> b = withCarol.get(WAIT_SECONDS, TimeUnit.SECONDS);
    assertEquals(1, List.of(a, b).stream().filter(Result::isSuccess).count(), a + " / " + b);
    Result<MyUser, UserDirectoryError> refused = a.isSuccess() ? b : a;
    assertEquals(Optional.of(UserDirectoryError.USERNAME_TAKEN),
        refused.fold(user -> Optional.empty(), Optional::of));
    String winner = a.isSuccess() ? BOB_PASSWORD : CAROL_PASSWORD;
    String loser = a.isSuccess() ? CAROL_PASSWORD : BOB_PASSWORD;
    assertTrue(directory.findByCredentials(new Credentials("dave", winner)).isPresent(),
        "the stored hash belongs to the creation that succeeded");
    assertEquals(Optional.empty(), directory.findByCredentials(new Credentials("dave", loser)));
    assertEquals(before + 1, directory.highestIssuedId());
  }

  @Test
  @DisplayName("addUser keeps its contract: a taken name is refused, also one taken during the derivation")
  void addUserRefusesATakenName() throws Exception {
    assertThrows(IllegalStateException.class,
        () -> directory.addUser("alice", "another-pass-SC119", new MyUser(40L, "Impostor",
            EnumSet.of(AuthorizationRole.USER)), ADMIN));

    gate.arm(1);
    Future<?> seeding = threads.submit(() -> directory.addUser("erin", BOB_PASSWORD,
        new MyUser(50L, "Erin (seed)", EnumSet.of(AuthorizationRole.USER)), ADMIN));
    gate.awaitInHash();
    // the derivation of the seed is held; a creation under the same name runs meanwhile
    Result<MyUser, UserDirectoryError> created = prompt(threads.submit(
            () -> directory.createUser("erin", CAROL_PASSWORD, "Erin", USER, ADMIN)),
        "a creation waits for the key derivation of addUser - does addUser hold the lock?");
    assertTrue(created.isSuccess(), created.toString());
    gate.release();

    ExecutionException refused = assertThrows(ExecutionException.class,
        () -> seeding.get(WAIT_SECONDS, TimeUnit.SECONDS));
    assertInstanceOf(IllegalStateException.class, refused.getCause());
    assertEquals(Optional.of(created.getOrThrow()),
        directory.findByCredentials(new Credentials("erin", CAROL_PASSWORD)),
        "the account of the creation stays as it is");
    assertEquals(Optional.empty(), directory.findById(50L));
  }

  @Test
  @DisplayName("hasAnyAdministrator answers while a creation derives its hash")
  void administratorCheckDuringACreation() throws Exception {
    gate.arm(1);
    Future<Result<MyUser, UserDirectoryError>> creation = threads.submit(
        () -> directory.createUser("bob", BOB_PASSWORD, "Bob", USER, ADMIN));
    gate.awaitInHash();

    Future<Boolean> check = threads.submit(directory::hasAnyAdministrator);

    assertTrue(prompt(check, "hasAnyAdministrator waits for the key derivation of a creation - "
        + "the login view asks it on every visit while the bootstrap mode is on"));
    gate.release();
    assertTrue(creation.get(WAIT_SECONDS, TimeUnit.SECONDS).isSuccess());
  }

  private static <T> T prompt(Future<T> future, String message) throws Exception {
    try {
      return future.get(PROMPT_SECONDS, TimeUnit.SECONDS);
    } catch (TimeoutException blocked) {
      return fail(message, blocked);
    }
  }

  /**
   * A real {@link PasswordHashingService} behind a JDK dynamic proxy. Once {@link #arm(int)}ed,
   * the next {@code calls} invocations of {@code hash(...)} signal that they have entered and
   * wait for {@link #release()}; then they run the real derivation.
   */
  static final class HashGate implements InvocationHandler {

    private final PasswordHashingService delegate;
    private final AtomicInteger held = new AtomicInteger();
    private volatile CountDownLatch inHash = new CountDownLatch(0);
    private volatile CountDownLatch released = new CountDownLatch(0);

    HashGate(PasswordHashingService delegate) {
      this.delegate = Objects.requireNonNull(delegate, "delegate");
    }

    PasswordHashingService service() {
      return (PasswordHashingService) Proxy.newProxyInstance(
          PasswordHashingService.class.getClassLoader(),
          new Class<?>[] {PasswordHashingService.class}, this);
    }

    /** Holds the next {@code calls} derivations until {@link #release()}. */
    void arm(int calls) {
      released = new CountDownLatch(1);
      inHash = new CountDownLatch(calls);
      held.set(calls);
    }

    /** Waits until every armed derivation has entered {@code hash(...)}. */
    void awaitInHash() throws InterruptedException {
      assertTrue(inHash.await(PROMPT_SECONDS, TimeUnit.SECONDS),
          "not every armed creation reached hash() at the same time - is a creation holding "
              + "the directory's lock across the key derivation?");
    }

    void release() {
      released.countDown();
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
      if (method.getName().equals("hash") && held.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
        inHash.countDown();
        if (!released.await(WAIT_SECONDS, TimeUnit.SECONDS)) {
          throw new AssertionError("hash() was never released");
        }
      }
      try {
        return method.invoke(delegate, args);
      } catch (InvocationTargetException failure) {
        throw failure.getCause();
      }
    }
  }
}
