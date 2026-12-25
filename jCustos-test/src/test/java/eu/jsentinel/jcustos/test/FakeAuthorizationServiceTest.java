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
package eu.jsentinel.jcustos.test;

import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.IntConsumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FakeAuthorizationServiceTest {

  @Test
  @DisplayName("unknown subject returns empty roles and permissions, never throws")
  void unknownSubjectReturnsEmpty() {
    FakeAuthorizationService<String> auth = new FakeAuthorizationService<>();
    assertTrue(auth.rolesFor("ghost").roleNames().isEmpty());
    assertTrue(auth.permissionsFor("ghost").permissionNames().isEmpty());
  }

  @Test
  @DisplayName("put binds roles and permissions for a subject")
  void putBindsRolesAndPermissions() {
    FakeAuthorizationService<String> auth = new FakeAuthorizationService<>();
    auth.put("alice",
        Set.of(new RoleName("ROLE_ADMIN")),
        Set.of(new PermissionName("doc:write")));

    assertEquals(1, auth.rolesFor("alice").roleNames().size());
    assertEquals(1, auth.permissionsFor("alice").permissionNames().size());
  }

  @Test
  @DisplayName("putRoles replaces only roles, permissions stay intact")
  void putRolesIsolated() {
    FakeAuthorizationService<String> auth = new FakeAuthorizationService<>();
    auth.put("alice",
        Set.of(new RoleName("ROLE_VIEWER")),
        Set.of(new PermissionName("doc:read")));
    auth.putRoles("alice", Set.of(new RoleName("ROLE_EDITOR")));

    assertEquals(Set.of(new RoleName("ROLE_EDITOR")),
        Set.copyOf(auth.rolesFor("alice").roleNames()));
    assertEquals(Set.of(new PermissionName("doc:read")),
        Set.copyOf(auth.permissionsFor("alice").permissionNames()));
  }

  @Test
  @DisplayName("putPermissions replaces only permissions, roles stay intact")
  void putPermissionsIsolated() {
    FakeAuthorizationService<String> auth = new FakeAuthorizationService<>();
    auth.put("alice",
        Set.of(new RoleName("ROLE_VIEWER")),
        Set.of(new PermissionName("doc:read")));
    auth.putPermissions("alice", Set.of(new PermissionName("doc:write")));

    assertEquals(Set.of(new RoleName("ROLE_VIEWER")),
        Set.copyOf(auth.rolesFor("alice").roleNames()));
    assertEquals(Set.of(new PermissionName("doc:write")),
        Set.copyOf(auth.permissionsFor("alice").permissionNames()));
  }

  @Test
  @DisplayName("put rejects null subject / role set / permission set")
  void putRejectsNulls() {
    FakeAuthorizationService<String> auth = new FakeAuthorizationService<>();
    assertThrows(NullPointerException.class,
        () -> auth.put(null, Set.of(), Set.of()));
    assertThrows(NullPointerException.class,
        () -> auth.put("a", null, Set.of()));
    assertThrows(NullPointerException.class,
        () -> auth.put("a", Set.of(), null));
  }

  @Test
  @DisplayName("clear removes all entries")
  void clearWipesEntries() {
    FakeAuthorizationService<String> auth = new FakeAuthorizationService<>();
    auth.put("alice",
        Set.of(new RoleName("ROLE_VIEWER")),
        Set.of(new PermissionName("doc:read")));
    auth.clear();

    assertTrue(auth.rolesFor("alice").roleNames().isEmpty());
    assertTrue(auth.permissionsFor("alice").permissionNames().isEmpty());
  }

  @Test
  @DisplayName("rolesFor/permissionsFor(null) stay a graceful deny")
  void nullSubjectIsGracefulDeny() {
    FakeAuthorizationService<String> auth = new FakeAuthorizationService<>();
    auth.put("alice",
        Set.of(new RoleName("ROLE_ADMIN")),
        Set.of(new PermissionName("doc:write")));
    assertTrue(auth.rolesFor(null).roleNames().isEmpty());
    assertTrue(auth.permissionsFor(null).permissionNames().isEmpty());
  }

  @Test
  @DisplayName("ER49: parallel putRoles/putPermissions/rolesFor on distinct subjects lose no entry")
  void concurrentDistinctSubjectsAreThreadSafe() throws InterruptedException {
    FakeAuthorizationService<String> auth = new FakeAuthorizationService<>();
    int threads = 8;
    int perThread = 1_000;

    Queue<Throwable> failures = runConcurrently(threads, thread -> {
      for (int i = 0; i < perThread; i++) {
        String subject = "s-" + thread + "-" + i;
        auth.putRoles(subject, Set.of(new RoleName("ROLE_" + i)));
        auth.putPermissions(subject, Set.of(new PermissionName("perm:" + i)));
        // Reads interleave with the writes of the other threads.
        auth.rolesFor("s-" + ((thread + 1) % threads) + "-" + i).roleNames();
      }
    });

    assertTrue(failures.isEmpty(), "no thread may fail: " + failures);
    for (int thread = 0; thread < threads; thread++) {
      for (int i = 0; i < perThread; i++) {
        String subject = "s-" + thread + "-" + i;
        assertEquals(List.of(new RoleName("ROLE_" + i)), auth.rolesFor(subject).roleNames(),
            "roles lost for " + subject);
        assertEquals(List.of(new PermissionName("perm:" + i)),
            auth.permissionsFor(subject).permissionNames(),
            "permissions lost for " + subject);
      }
    }
  }

  @Test
  @DisplayName("ER49: parallel putRoles and putPermissions on one shared subject keep both halves")
  void concurrentSharedSubjectKeepsBothHalves() throws InterruptedException {
    FakeAuthorizationService<String> auth = new FakeAuthorizationService<>();
    RoleName role = new RoleName("ROLE_SHARED");
    PermissionName permission = new PermissionName("shared:read");
    int threads = 8;
    int perThread = 1_000;

    Queue<Throwable> failures = runConcurrently(threads, thread -> {
      for (int i = 0; i < perThread; i++) {
        if (thread % 2 == 0) {
          auth.putRoles("shared", Set.of(role));
        } else {
          auth.putPermissions("shared", Set.of(permission));
        }
        auth.rolesFor("shared").roleNames();
        auth.permissionsFor("shared").permissionNames();
      }
    });

    assertTrue(failures.isEmpty(), "no thread may fail: " + failures);
    assertEquals(List.of(role), auth.rolesFor("shared").roleNames());
    assertEquals(List.of(permission), auth.permissionsFor("shared").permissionNames());
  }

  /**
   * Runs {@code task} on {@code threads} pool threads released together by a
   * start gate, waits for all of them and returns every throwable they raised.
   */
  private static Queue<Throwable> runConcurrently(int threads, IntConsumer task)
      throws InterruptedException {
    Queue<Throwable> failures = new ConcurrentLinkedQueue<>();
    CountDownLatch start = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      for (int t = 0; t < threads; t++) {
        int thread = t;
        pool.execute(() -> {
          try {
            start.await();
            task.accept(thread);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            failures.add(e);
          } catch (Throwable e) {
            failures.add(e);
          }
        });
      }
      start.countDown();
      pool.shutdown();
      assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS), "worker threads must finish");
    } finally {
      pool.shutdownNow();
    }
    return failures;
  }
}
