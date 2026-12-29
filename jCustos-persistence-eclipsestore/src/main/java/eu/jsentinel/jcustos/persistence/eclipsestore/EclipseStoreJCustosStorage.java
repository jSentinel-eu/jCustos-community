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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationToken;
import eu.jsentinel.jcustos.audit.AuditEventStore;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authentication.RefreshTokenRecord;
import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.authentication.RememberMeTokenRecord;
import eu.jsentinel.jcustos.authentication.RememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.bootstrap.BootstrapStateStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.BasicSingleUseToken;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCeremonyStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.RateLimitBucket;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.Tables;
import eu.jsentinel.jcustos.ratelimiting.RateLimitStore;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.eclipse.serializer.persistence.types.Storer;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;
import org.eclipse.store.storage.exceptions.StorageExceptionBackupFullBackupTargetNotEmpty;
import org.eclipse.store.storage.exceptions.StorageExceptionIoWriting;

import java.lang.reflect.Modifier;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * Lifecycle handle for an Eclipse-Store-backed security persistence
 * layer.
 * <p>
 * Applications create one instance at startup pointing at a
 * directory on disk and shut it down at process exit. Between those
 * two events the {@code …Store()}-accessors return concrete
 * implementations of the Phase-2 SPIs, all sharing the single
 * {@link EclipseStoreJCustosRoot} held by the underlying
 * {@link EmbeddedStorageManager}.
 *
 * <p>Pattern:
 * <pre>
 * try (var storage = EclipseStoreJCustosStorage.openAt(dir)) {
 *   AuditEventStore audit = storage.auditEventStore();
 *   SessionStore sessions = storage.sessionStore();
 *   // ... use the stores ...
 * }   // close() shuts the StorageManager down cleanly
 * </pre>
 *
 * <p>Reads run in parallel; writes serialise behind a
 * {@link ReentrantReadWriteLock} guarded by every {@code EclipseStore*Store}
 * implementation. {@link AutoCloseable} on the facade lets the
 * try-with-resources idiom drive shutdown.
 *
 * <h2>What a mutation writes (JS-SEC-125, CWE-770, CWE-400)</h2>
 * <p>Every store keeps its data in a {@link StoredTable} (the audit store in
 * a {@link StoredLog}); a mutation reports the objects it changed and the
 * storage stores them in one transaction when the operation ends.
 * A new key writes one segment of its table, a changed value its own slot —
 * until 00.84.00 each mutation rewrote the whole map of its store. A storage
 * written in that earlier layout is moved over when it is opened; the
 * releases before 00.84.00 cannot read it afterwards. Since 00.85.00 the
 * same holds one level further down for the events of a rate-limit key
 * (SB85): they are stored in chunks, and an admission writes one chunk
 * instead of all events of its key. Rate-limit buckets stored before are
 * converted when the storage is opened; the releases before 00.85.00
 * cannot read them afterwards.</p>
 *
 * <h2>A write the storage cannot store (SL196, CWE-460, since 00.87.00)</h2>
 * <p>When the transaction of a mutation fails - a full or read-only volume, an I/O error, a
 * storage directory changed from outside, a manager that was shut down - the exception reaches
 * the caller, and what memory holds afterwards depends on what the mutation does (decision
 * SL196-D1):</p>
 * <ul>
 *   <li>A mutation that grants, or that both grants and takes away - a role assignment, a new
 *       or refreshed session, a new API key or token, the issue of a single-use token, a
 *       rotation, a registration, an operator unlock of login attempts - is taken back: the
 *       stores answer with the state before it, and no later write of another store makes it
 *       durable. Until 00.87.00 it stayed in force in memory and was stored by whichever write
 *       succeeded next.</li>
 *   <li>A mutation that only takes access away - a failed login, a rate-limit event or block,
 *       a revocation, a deletion, a security-version bump, the removal of expired entries, the
 *       claim of a single-use token or reset link - keeps restricting in this process and is
 *       stored with the next successful write, as before. Taking it back would lift a lockout
 *       or a revocation, or reopen a burnt token, exactly while the storage cannot write. A
 *       claim only closes the token; what it grants, the caller grants after the claim has
 *       returned, and a failed claim grants nothing. A restart before that write loses the
 *       mutation: the caller was told that it failed.</li>
 *   <li>Kept as well, as they cannot lift a lockout or grant anything: the successful login
 *       and the abandoned attempt of the login-attempt store, its operator overview, and an
 *       audit append - often the evidence of a restriction that is kept.</li>
 * </ul>
 * <p>A taken-back mutation is logged at ERROR level with {@code persistence/write-rolled-back}.
 * The order in which a rate-limit key was last used is working state and follows the insertion
 * order again after a mutation of its table was taken back, as after a restart.</p>
 *
 * <h2>Bounds</h2>
 * <p>The stores whose keys arrive with requests — sessions, remember-me
 * tokens and their rotation trail, password-reset and email-verification
 * tokens, refresh tokens, rate-limit keys, login-attempt keys — hold at most
 * {@link #DEFAULT_MAX_ENTRIES_PER_STORE} entries each unless
 * {@link #openAt(Path, int)} says otherwise; the single-use tokens (since
 * 00.86.00) hold that many per purpose, the recovery codes of
 * {@link #recoveryCodeStore(int)} that many times the codes of a generation
 * (RF05). What a full store does is documented with the store accessor.</p>
 *
 * <h2>Single-use tokens (ER07-B.3, since 00.86.00)</h2>
 * <p>{@link #singleUseTokenStore(Class)} and {@link #resetTokenStore()} keep
 * their records in one table per token purpose. A storage written before
 * 00.86.00 receives the empty containers of these tables when it is opened.
 * The open, unexpired tokens of the earlier password-reset and e-mail
 * verification tables are moved into the table of their purpose when a
 * single-use store first works on that purpose, in the transaction of that
 * operation, logged with {@value #SINGLE_USE_TOKENS_ADOPTED_CODE}: they are
 * removed from the earlier table, so a link is never open in both. Since
 * RF08-D3 the earlier tables have no store of their own any more: they are
 * kept in the root only so that a storage written by an earlier release
 * still opens and its open tokens are moved. Once a table of a
 * purpose is stored - by such a move, by the first token issued through
 * {@link #singleUseTokenStore(Class)} or by the first reset link - releases
 * before 00.86.00 can no longer open the storage: they lack the stored types
 * and refuse to start with "Missing runtime type". Opening alone does not
 * cross that line. Take a backup before the update.</p>
 *
 * <h2>Security keys and session assurance (S7, since 00.86.00)</h2>
 * <p>{@link #webAuthnCredentialStore(int)}, {@link #securityKeyAccountStateStore()} and
 * {@link #authenticationAssuranceStore()} keep their entries in tables of their own, created by
 * the first call of the accessor; a storage written before 00.86.00 has none of them, and
 * opening it creates none. The indexes these stores read by - the keys of an account, the
 * account of a user handle - are working state, rebuilt from the tables when the storage is
 * opened. An empty table does not keep V00.85.00 from opening the storage; the first stored
 * entry does ("Missing runtime type"). {@link #webAuthnCeremonyStore(Clock)},
 * {@link #enrolmentLinkStore(Clock)} and {@link #recoveryCodeStore(int)} keep theirs in the
 * single-use tables above; the recovery codes with a bound that counts accounts rather than
 * codes (RF05).</p>
 *
 * <h2>Foreign content (JS-SEC-136)</h2>
 * <p>A storage directory whose root object is not a jCustos security root
 * is refused with {@code persistence/foreign-root}; it is never replaced by
 * an empty one. On POSIX the directory has to belong to the process user and
 * is restricted to {@code 0700}, see {@link StorageTreeHardening}.</p>
 *
 * <h2>One process per directory (SB58)</h2>
 * <p>Opening takes an operating-system lock on the storage directory
 * ({@link StorageDirectoryLock}, file {@value StorageDirectoryLock#LOCK_FILE_NAME}) before
 * Eclipse Store starts, and {@link #close()} releases it after the shutdown. A directory that
 * another process — or another storage of this JVM — holds open is refused with
 * {@value StorageDirectoryLock#STORAGE_IN_USE_CODE}. Until 00.84.30 a second process opened a
 * running storage without a word, and the two processes went on with diverging copies of the
 * security state.</p>
 */
@ExperimentalJCustosApi
public final class EclipseStoreJCustosStorage implements AutoCloseable, HasLogger {

  /**
   * Default upper bound on the entries of each store that is filled with keys
   * arriving in requests (JS-SEC-125, CWE-770): {@value}.
   *
   * @since 00.84.00
   */
  public static final int DEFAULT_MAX_ENTRIES_PER_STORE = CapacityBound.DEFAULT_MAX_ENTRIES;

  /** Stable code of the refusal to adopt a storage whose root is not a jCustos root. */
  static final String FOREIGN_ROOT_CODE = "persistence/foreign-root";

  private static final String STORAGE_PERMISSIONS_CODE = "persistence/storage-permissions";
  private static final String BACKUP_PERMISSIONS_CODE = "persistence/backup-permissions";
  private static final String BACKUP_DESCRIPTION =
      "the backup holds the session handles, roles and token hashes of the live store";

  /**
   * Stable code of the log line that reports a write the storage channel refused because the
   * files changed underneath it (SB58): most likely another process wrote to the directory.
   */
  static final String STORAGE_DIVERGED_CODE = "persistence/storage-diverged";

  /**
   * Stable code of the log line that reports a write operation whose transaction failed and
   * whose change was therefore taken back in memory (SL196).
   */
  static final String WRITE_ROLLED_BACK_CODE = "persistence/write-rolled-back";

  /**
   * Stable code of the log line that reports rate-limit buckets of a storage written before
   * 00.85.00 moved to the layout of chunks when the storage was opened (SB85).
   */
  static final String RATE_LIMIT_LAYOUT_MIGRATED_CODE = "persistence/rate-limit-layout-migrated";

  /**
   * Stable code of the log line that reports the open tokens of an earlier password-reset or
   * e-mail verification table moved into the single-use token table of its purpose when a
   * single-use store first worked on that purpose (ER07-B-2).
   */
  static final String SINGLE_USE_TOKENS_ADOPTED_CODE = "persistence/single-use-tokens-adopted";

  /**
   * An Eclipse-Store manager that was started together with the lock of its directory (SB58).
   * The lock has to outlive the manager: release it after the shutdown.
   *
   * @param manager the started manager
   * @param lock    the held lock of the manager's directory
   */
  record StartedStorage(EmbeddedStorageManager manager, StorageDirectoryLock lock) {
    StartedStorage {
      requireNonNull(manager, "manager");
      requireNonNull(lock, "lock");
    }

    /** Roll-back of an open: shuts the manager down, then releases the lock. */
    void abandon(Throwable failure) {
      try {
        manager.shutdown();
      } catch (RuntimeException secondary) {
        failure.addSuppressed(secondary);
      } finally {
        lock.close();
      }
    }
  }

  private final EmbeddedStorageManager manager;
  private final EclipseStoreJCustosRoot root;
  private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
  /**
   * Objects changed and not stored yet; guarded by the write lock. Normally those of the running
   * write operation; after a failed commit of a restriction also those it kept (SL196).
   */
  private final Set<Object> changed = Collections.newSetFromMap(new IdentityHashMap<>());
  /** Objects the running write operation reported first; dropped from {@link #changed} on roll-back. */
  private final Set<Object> reportedByOperation =
      Collections.newSetFromMap(new IdentityHashMap<>());
  /** Objects the running write operation preserved; guarded by the write lock (SL196). */
  private final Set<Object> preserved = Collections.newSetFromMap(new IdentityHashMap<>());
  /** Restore actions of the running write operation, in the order they were preserved. */
  private final List<Runnable> restores = new ArrayList<>();
  /** Depth of the running write operation; a nested one is part of the outermost. */
  private int writeDepth;
  /** The journal the stored structures and the adapters report to (SL196). */
  private final WriteJournal journal = new WriteJournal() {
    @Override
    public void changed(Object object) {
      markChanged(object);
    }

    @Override
    public void preserve(Object object, Supplier<Runnable> snapshot) {
      EclipseStoreJCustosStorage.this.preserve(object, snapshot);
    }
  };
  private final int maxEntries;
  private final Clock clock;
  /** Directory locks released by {@link #close()} after the shutdown (SB58). */
  private final List<StorageDirectoryLock> directoryLocks;
  private boolean closed;
  /**
   * ER07-B.3: whether the earlier password-reset and e-mail verification tables may hold open
   * tokens not yet moved into the single-use tables. Working state, not persisted: set when the
   * storage is opened and the earlier table is not empty, or when a store of the earlier
   * interface stored a token; cleared by {@link #moveEarlierTokens}. Written under the write
   * lock, read without one.
   */
  private volatile boolean passwordResetTokensPending;
  private volatile boolean emailVerificationTokensPending;
  /**
   * RF09: the removal epoch of the TOTP credential store - raised by every removal, compared by
   * a conditional activation. Working state, not persisted: it only has to order a removal
   * against a confirmation running in this process. Guarded by the write lock.
   */
  private long totpRemovalEpoch;
  /**
   * SC048: the removal epoch of the security-key store - raised by every
   * {@code removeAllFor}, compared by a conditional insert. Working state, not persisted, but
   * started at a random value: a stored registration ceremony can outlive a restart, and a
   * counter that fell back to the same start value would let its epoch match again. Guarded by
   * the write lock.
   */
  private long webAuthnRemovalEpoch = new java.security.SecureRandom().nextLong();

  /**
   * Package-private constructor used by both {@link #openAt(Path)}
   * and {@link JCustosStorageFactory}. The constructor owns the
   * root-loading / root-creating decision so that callers only have
   * to hand in an already-started {@link EmbeddedStorageManager}.
   *
   * @param manager started Eclipse-Store manager; will be adopted by
   *                this instance (this class then owns its lifecycle)
   * @throws IllegalStateException {@code persistence/foreign-root} when the
   *                               storage holds a root of another type; the
   *                               caller shuts the manager down
   */
  EclipseStoreJCustosStorage(EmbeddedStorageManager manager) {
    this(manager, DEFAULT_MAX_ENTRIES_PER_STORE, Clock.systemUTC());
  }

  /**
   * @param manager    started Eclipse-Store manager
   * @param maxEntries bound of each request-keyed store
   * @param clock      time source for what a full store considers expired
   */
  EclipseStoreJCustosStorage(EmbeddedStorageManager manager, int maxEntries, Clock clock) {
    this(manager, maxEntries, clock, List.of());
  }

  /**
   * @param manager        started Eclipse-Store manager
   * @param maxEntries     bound of each request-keyed store
   * @param clock          time source for what a full store considers expired
   * @param directoryLocks locks this storage releases in {@link #close()} after the shutdown;
   *                       the caller releases them itself when this constructor throws
   */
  EclipseStoreJCustosStorage(EmbeddedStorageManager manager, int maxEntries, Clock clock,
                             List<StorageDirectoryLock> directoryLocks) {
    this.directoryLocks = List.copyOf(directoryLocks);
    this.manager = manager;
    this.maxEntries = CapacityBound.requirePositiveCapacity(maxEntries);
    this.clock = requireNonNull(clock, "clock must not be null");
    Object existing = manager.root();
    if (existing == null) {
      EclipseStoreJCustosRoot fresh = new EclipseStoreJCustosRoot();
      manager.setRoot(fresh);
      manager.storeRoot();
      this.root = fresh;
    } else if (existing instanceof EclipseStoreJCustosRoot loaded) {
      this.root = loaded;
      if (loaded.tables == null) {
        migrateEarlierLayout(loaded);
      }
    } else {
      // JS-SEC-136 (CWE-665, CWE-754): until 00.84.00 a root of any other type was replaced
      // by an empty security root - swapped directories wiped the security state, or the
      // other application's data, without a word.
      throw new IllegalStateException(FOREIGN_ROOT_CODE + ": the storage holds a root object of type "
          + existing.getClass().getName() + ", not a jCustos security store. The directory was"
          + " written by something else - most likely it is not the directory meant for the"
          + " security store. Nothing was changed.");
    }
    attach(root.tables);
    adoptEarlierRateLimitBuckets();
    createSingleUseTables();
    passwordResetTokensPending = root.tables.passwordResetTokens.size() > 0;
    emailVerificationTokensPending = root.tables.emailVerificationTokens.size() > 0;
  }

  /**
   * SB85: converts the rate-limit buckets stored before 00.85.00, whose events were one list
   * that every admission wrote as a whole, into the layout of chunks. Runs once, when a storage
   * holding such buckets is opened, under the write lock and in one transaction: it writes the
   * events of those buckets one more time, afterwards an admission writes one chunk. Nothing
   * else reads the earlier list, so no read path has to know both layouts.
   */
  private void adoptEarlierRateLimitBuckets() {
    int adopted = write(() -> {
      int count = 0;
      for (RateLimitBucket bucket : root.tables.rateLimitBuckets.values()) {
        if (bucket.adoptEarlierLayout()) {
          markChanged(bucket); // its new chunks are new objects and are written with it
          count++;
        }
      }
      return count;
    });
    if (adopted > 0) {
      logger().info("{}: the events of {} rate-limit keys were moved to the layout of 00.85.00,"
          + " in which an admission writes one chunk instead of all events of its key (SB85);"
          + " releases before 00.85.00 cannot read the rate-limit store of this storage any more",
          RATE_LIMIT_LAYOUT_MIGRATED_CODE, adopted);
    }
  }

  /**
   * Opens (or creates) a security persistence layer at the supplied
   * directory, each request-keyed store bounded to
   * {@link #DEFAULT_MAX_ENTRIES_PER_STORE} entries.
   *
   * @param storageDirectory directory the embedded storage uses; will
   *                         be created if missing
   * @return a started storage facade
   * @throws IllegalStateException {@code persistence/storage-permissions}
   *     when the directory cannot be restricted to its owner on POSIX,
   *     {@code persistence/foreign-root} when it holds another application's
   *     storage (JS-SEC-136), {@code persistence/storage-in-use} when another
   *     process — or another storage of this JVM — holds the directory open,
   *     or {@code persistence/storage-lock-failed} when its lock cannot be
   *     taken (SB58)
   */
  public static EclipseStoreJCustosStorage openAt(Path storageDirectory) {
    return openAt(storageDirectory, DEFAULT_MAX_ENTRIES_PER_STORE);
  }

  /**
   * Opens (or creates) a security persistence layer with an explicit bound.
   *
   * @param storageDirectory   directory the embedded storage uses; will be
   *                           created if missing
   * @param maxEntriesPerStore upper bound on the entries of each
   *                           request-keyed store; at least 1. An installation
   *                           with more concurrent sessions or live tokens
   *                           than the default raises it here.
   * @return a started storage facade
   * @throws IllegalStateException as for {@link #openAt(Path)}
   * @since 00.84.00
   */
  public static EclipseStoreJCustosStorage openAt(Path storageDirectory, int maxEntriesPerStore) {
    return openAt(storageDirectory, maxEntriesPerStore, Clock.systemUTC());
  }

  /** Test seam for the clock a full store judges expiry with. */
  static EclipseStoreJCustosStorage openAt(Path storageDirectory, int maxEntriesPerStore,
                                           Clock clock) {
    requireNonNull(storageDirectory, "storageDirectory must not be null");
    CapacityBound.requirePositiveCapacity(maxEntriesPerStore);
    StartedStorage started = initStorageManager(storageDirectory);
    try {
      return new EclipseStoreJCustosStorage(started.manager(), maxEntriesPerStore, clock,
          List.of(started.lock()));
    } catch (RuntimeException adoptFailure) {
      // shut the manager down and release the directory lock (SB58); the failure of the
      // adoption is what the caller needs
      started.abandon(adoptFailure);
      throw adoptFailure;
    }
  }

  /**
   * Shared init pipeline — starts the Eclipse-Store
   * {@link EmbeddedStorageManager} for the supplied directory.
   * Package-private so {@link JCustosStorageFactory} can reuse the
   * same init shape for the framework half of a storage pair without
   * also triggering the root-bootstrap that the constructor performs.
   *
   * <p>SB58 (CWE-667, CWE-362): the directory is locked against other processes
   * ({@link StorageDirectoryLock}) after the permission check and before Eclipse Store starts;
   * the lock is returned with the manager and has to be released after its shutdown.
   *
   * @param dir storage directory; will be created if missing
   * @return the started {@link EmbeddedStorageManager} with the lock of its directory
   * @throws IllegalStateException {@code persistence/storage-in-use} or
   *     {@code persistence/storage-lock-failed} when the directory cannot be locked; nothing
   *     was started then
   */
  static StartedStorage initStorageManager(Path dir) {
    // JS-SEC-038 (CWE-276): harden owner-only before EmbeddedStorage.start so the framework
    // store — session handles, role assignments, login-attempt records and token hashes — is
    // never group/other-readable under a default umask. Living in the shared init also covers
    // the factory-reuse path. RF (exit-review): the hardening is the single StorageTreeHardening
    // home now, not a private copy (was duplicated across factory + facade + events module).
    // JS-SEC-136 (CWE-276, CWE-732): an existing directory is restricted as well, and one that
    // cannot be - it belongs to another user - is refused instead of opened with a warning.
    // JS-SEC-136 (CWE-367, CWE-59): the storage starts at the real directory the check
    // resolved, not at a path it would resolve again; a symbolic link as storage directory is
    // refused.
    Path checked = StorageTreeHardening.requireOwnerOnlyDirectory(dir, STORAGE_PERMISSIONS_CODE,
        "the framework store holds session handles, roles and token hashes");
    StorageDirectoryLock directoryLock = StorageDirectoryLock.acquire(checked);
    EmbeddedStorageManager manager;
    try {
      // SL201 (CWE-276, CWE-732): every file Eclipse Store writes while it runs - a new data
      // file at about 8 MB, the target of a housekeeping transfer - is owner-only before the
      // first byte goes into it, not only what exists right after the start
      manager = StorageTreeHardening.startOwnerOnly(checked, STORAGE_PERMISSIONS_CODE);
    } catch (RuntimeException | Error startFailure) {
      directoryLock.close();
      throw startFailure;
    }
    // what the start has created is restricted by startOwnerOnly, which refuses the start when
    // that fails
    return new StartedStorage(manager, directoryLock);
  }

  // ── earlier layout ───────────────────────────────────────────────

  /**
   * JS-SEC-125: moves a root that was written by a release up to 00.83.x, or by 00.84.00 before
   * the layout changed, into {@link Tables}. The order of the entries is kept. Tables and
   * emptied maps are stored in one transaction, so a crash leaves either layout, never both.
   */
  private void migrateEarlierLayout(EclipseStoreJCustosRoot earlier) {
    Tables tables = new Tables();
    attach(tables);
    earlier.auditEnvelopes.values().forEach(tables.auditEnvelopes::append);
    earlier.sessions.forEach(tables.sessions::put);
    earlier.loginAttempts.forEach(tables.loginAttempts::put);
    earlier.roleAssignments.forEach(tables.roleAssignments::put);
    earlier.bootstrapStates.forEach(tables.bootstrapStates::put);
    earlier.rememberMeTokens.forEach(tables.rememberMeTokens::put);
    earlier.passwordResetTokens.forEach(tables.passwordResetTokens::put);
    earlier.emailVerificationTokens.forEach(tables.emailVerificationTokens::put);
    earlier.apiKeys.forEach(tables.apiKeys::put);
    earlier.refreshTokens.forEach(tables.refreshTokens::put);
    if (earlier.refreshTokenInvalidBefore != null) { // null in a root stored by 00.83.x
      earlier.refreshTokenInvalidBefore.forEach(tables.refreshTokenInvalidBefore::put);
    }
    earlier.rateLimitEvents.forEach((key, instants) -> {
      RateLimitBucket bucket = new RateLimitBucket();
      List<Instant> ascending = new ArrayList<>(instants);
      ascending.sort(null);
      bucket.appendAll(ascending); // a new bucket: written with the tables
      tables.rateLimitBuckets.put(key, bucket);
    });
    earlier.securityVersions.forEach(tables.securityVersions::put);
    int moved = tables.auditEnvelopes.size() + tables.sessions.size() + tables.loginAttempts.size()
        + tables.roleAssignments.size() + tables.bootstrapStates.size()
        + tables.rememberMeTokens.size() + tables.passwordResetTokens.size()
        + tables.emailVerificationTokens.size() + tables.apiKeys.size()
        + tables.refreshTokens.size() + tables.refreshTokenInvalidBefore.size()
        + tables.rateLimitBuckets.size() + tables.securityVersions.size();

    // a list, not a set: emptied maps are all equal to each other
    List<Object> emptied = new ArrayList<>();
    for (Map<?, ?> map : new Map<?, ?>[] {earlier.auditEnvelopes, earlier.sessions,
        earlier.loginAttempts, earlier.roleAssignments, earlier.bootstrapStates,
        earlier.rememberMeTokens, earlier.passwordResetTokens, earlier.emailVerificationTokens,
        earlier.apiKeys, earlier.refreshTokens, earlier.refreshTokenInvalidBefore,
        earlier.rateLimitEvents, earlier.securityVersions}) {
      if (map != null && !map.isEmpty()) {
        map.clear();
        emptied.add(map); // changed in place: storing the root alone would not write it
      }
    }
    earlier.tables = tables;
    changed.clear(); // the tables are new objects and are written through the root
    Storer storer = manager.createStorer();
    storer.store(earlier);
    emptied.forEach(storer::store);
    storer.commit();
    logger().info("persistence/storage-layout-migrated: {} entries of the security store were moved"
        + " to the layout of 00.84.00; releases before 00.84.00 cannot read this storage any more",
        moved);
  }

  private void attach(Tables tables) {
    tables.auditEnvelopes.attach(journal);
    tables.sessions.attach(journal, null);
    tables.sessions.groupBy(EclipseStoreSessionStore::accountOf); // SC110: quota per account
    tables.loginAttempts.attach(journal, null);
    tables.roleAssignments.attach(journal, null);
    tables.bootstrapStates.attach(journal, null);
    tables.rememberMeTokens.attach(journal, RememberMeTokenRecord::expiresAt);
    tables.rememberMeRotated.attach(journal, trail -> trail.record().expiresAt());
    if (tables.rememberMeInvalidBefore == null) { // a storage written before the table existed
      tables.rememberMeInvalidBefore = new StoredTable<>();
      markChanged(tables);
    }
    tables.rememberMeInvalidBefore.attach(journal, null);
    tables.passwordResetTokens.attach(journal,
        record -> record.isConsumed() ? Instant.MIN : record.expiresAt());
    tables.emailVerificationTokens.attach(journal,
        record -> record.isConsumed() ? Instant.MIN : record.expiresAt());
    tables.apiKeys.attach(journal, null);
    tables.refreshTokens.attach(journal, RefreshTokenRecord::expiresAt);
    tables.refreshTokenInvalidBefore.attach(journal, null);
    tables.rateLimitBuckets.attach(journal, RateLimitBucket::deadAt);
    tables.securityVersions.attach(journal, null);
    // ER07-B.3: null in a storage written before 00.86.00 and in a fresh root, until
    // createSingleUseTables() creates them
    if (tables.singleUseTokens != null) {
      tables.singleUseTokens.attach(journal, null);
      for (SingleUsePurposeTable purposeTable : tables.singleUseTokens.values()) {
        purposeTable.attach(journal);
      }
    }
    if (tables.resetStatusBeforeReset != null) {
      tables.resetStatusBeforeReset.attach(journal, null);
    }
    // T2: null until createTotpTable() creates it
    if (tables.totpCredentials != null) {
      tables.totpCredentials.attach(journal, null);
    }
    // S7: null until the accessor of the store creates them; the indexes are working state
    if (tables.webAuthnCredentials != null) {
      tables.webAuthnCredentials.attach(journal, null);
      EclipseStoreWebAuthnCredentialStore.rebuildIndex(root);
    }
    if (tables.securityKeyAccountStates != null) {
      tables.securityKeyAccountStates.attach(journal, null);
      EclipseStoreSecurityKeyAccountStateStore.rebuildIndex(root);
    }
    if (tables.authenticationAssurances != null) {
      tables.authenticationAssurances.attach(journal, null);
    }
  }

  /**
   * S7: creates a table of the security-key or assurance stores in a storage that has none -
   * one written before 00.86.00, or a fresh one - and builds its index. An empty table of a type
   * the earlier releases know, so this alone does not keep V00.85.00 from opening the storage;
   * the first stored entry does.
   *
   * @param present   whether the table exists already
   * @param install   stores the new table in its field of {@link Tables}
   * @param afterwards builds the working state of the new table; runs under the write lock
   */
  private void createTable(Supplier<Boolean> present, Consumer<StoredTable<?, ?>> install,
                           Runnable afterwards) {
    if (present.get()) {
      return;
    }
    update(() -> {
      if (!present.get()) {
        preserveTableFields();
        StoredTable<?, ?> table = new StoredTable<>();
        table.attach(journal, null);
        install.accept(table);
        markChanged(root.tables); // a new field value: the tables object itself is written again
        afterwards.run();
      }
    });
  }

  /**
   * SL196: preserves the fields of {@link Tables} that hold the tables created on first use,
   * before one of them is set, so that a failed write leaves the field as it was.
   */
  private void preserveTableFields() {
    Tables tables = root.tables;
    preserve(tables, tables::fieldRestorer);
  }

  /** S7: creates {@code Tables.webAuthnCredentials} and its per-account index when missing. */
  @SuppressWarnings("unchecked")
  void createWebAuthnCredentialTable() {
    Tables tables = root.tables;
    createTable(() -> tables.webAuthnCredentials != null,
        table -> tables.webAuthnCredentials = (StoredTable<
            EclipseStoreJCustosRoot.WebAuthnCredentialKey, StoredWebAuthnCredential>) table,
        () -> EclipseStoreWebAuthnCredentialStore.rebuildIndex(root));
  }

  /** S7: creates {@code Tables.securityKeyAccountStates} and its user-handle index when missing. */
  @SuppressWarnings("unchecked")
  void createSecurityKeyAccountStateTable() {
    Tables tables = root.tables;
    createTable(() -> tables.securityKeyAccountStates != null,
        table -> tables.securityKeyAccountStates = (StoredTable<
            EclipseStoreJCustosRoot.SecurityKeyAccountKey, StoredSecurityKeyAccountState>) table,
        () -> EclipseStoreSecurityKeyAccountStateStore.rebuildIndex(root));
  }

  /** S7: creates {@code Tables.authenticationAssurances} when missing. */
  @SuppressWarnings("unchecked")
  void createAuthenticationAssuranceTable() {
    Tables tables = root.tables;
    createTable(() -> tables.authenticationAssurances != null,
        table -> tables.authenticationAssurances =
            (StoredTable<String, StoredAuthenticationAssurance>) table,
        () -> { });
  }

  /**
   * T2: creates the table of the TOTP credentials in a storage that has none - one written
   * before 00.86.00, or a fresh one. An empty table of a type the earlier releases know, so this
   * alone does not keep V00.85.00 from opening the storage; the first stored credential does.
   */
  void createTotpTable() {
    Tables tables = root.tables;
    if (tables.totpCredentials != null) {
      return;
    }
    update(() -> {
      if (tables.totpCredentials == null) {
        preserveTableFields();
        StoredTable<EclipseStoreJCustosRoot.TotpAccountKey, StoredTotpCredential> credentials =
            new StoredTable<>();
        credentials.attach(journal, null);
        tables.totpCredentials = credentials;
        markChanged(tables); // a new field value: the tables object itself is written again
      }
    });
  }

  // ── single-use tokens (ER07-B.3) ─────────────────────────────────

  /**
   * Counts of one move of the open tokens of an earlier account-lifecycle table into the
   * single-use table of its purpose (decision ER07-B-2 a, as refined by the review of
   * ER07-B.3).
   *
   * @param moved            open, unexpired tokens now kept in the single-use table
   * @param noRoom           open tokens withdrawn because the single-use table was full
   * @param notRepresentable open tokens withdrawn because the single-use record refused them,
   *                         or because their lookup key is stored there already
   */
  record SingleUseAdoption(int moved, int noRoom, int notRepresentable) {

    /** Nothing was moved or withdrawn. */
    static final SingleUseAdoption NONE = new SingleUseAdoption(0, 0, 0);

    /** @return whether the move touched no token */
    boolean isEmpty() {
      return moved == 0 && noRoom == 0 && notRepresentable == 0;
    }
  }

  /**
   * ER07-B.3: creates the containers of the single-use tokens and of the statuses before a
   * reset in a storage that has none - one written before 00.86.00, or a fresh one. Both are
   * empty tables of a type the earlier releases know, so this alone does not keep V00.85.00 from
   * opening the storage; the take-over of the earlier tokens happens later, per purpose, when
   * the single-use store first works on that purpose ({@link #moveEarlierTokens}).
   */
  void createSingleUseTables() {
    Tables tables = root.tables;
    if (tables.singleUseTokens != null && tables.resetStatusBeforeReset != null) {
      return;
    }
    update(() -> {
      preserveTableFields();
      if (tables.resetStatusBeforeReset == null) {
        StoredTable<String, CredentialStatus> statuses = new StoredTable<>();
        statuses.attach(journal, null);
        tables.resetStatusBeforeReset = statuses;
        markChanged(tables); // a new field value: the tables object itself is written again
      }
      if (tables.singleUseTokens == null) {
        StoredTable<String, SingleUsePurposeTable> purposes = new StoredTable<>();
        purposes.attach(journal, null);
        tables.singleUseTokens = purposes;
        markChanged(tables);
      }
    });
  }

  /**
   * The record class into which the open tokens of the earlier table of {@code purpose} are
   * moved, or {@code null} when the purpose had no earlier table.
   */
  static Class<?> earlierRecordTypeOf(TokenPurpose purpose) {
    if (TokenPurpose.PASSWORD_RESET_SUBJECT.equals(purpose)) {
      return BasicSingleUseToken.class;
    }
    if (TokenPurpose.EMAIL_VERIFICATION.equals(purpose)) {
      return EmailVerificationToken.class;
    }
    return null;
  }

  /**
   * Whether the earlier table of {@code purpose} may hold open tokens that were not moved yet.
   * Readable without a lock; a reader that sees {@code true} moves them under the write lock
   * before it reads.
   */
  boolean earlierTokensPending(TokenPurpose purpose) {
    if (TokenPurpose.PASSWORD_RESET_SUBJECT.equals(purpose)) {
      return passwordResetTokensPending;
    }
    if (TokenPurpose.EMAIL_VERIFICATION.equals(purpose)) {
      return emailVerificationTokensPending;
    }
    return false;
  }

  private void setEarlierTokensPending(TokenPurpose purpose, boolean pending) {
    boolean before = earlierTokensPending(purpose);
    preserve(purpose, () -> () -> setPendingFlag(purpose, before)); // SL196
    setPendingFlag(purpose, pending);
  }

  private void setPendingFlag(TokenPurpose purpose, boolean pending) {
    if (TokenPurpose.PASSWORD_RESET_SUBJECT.equals(purpose)) {
      passwordResetTokensPending = pending;
    } else if (TokenPurpose.EMAIL_VERIFICATION.equals(purpose)) {
      emailVerificationTokensPending = pending;
    }
  }

  /**
   * ER07-B.3, decision ER07-B-2 a as refined by the review: moves the open, unexpired tokens of
   * the earlier table of {@code purpose} into its single-use table, when a single-use store of
   * {@code recordType} is about to work on that purpose. Caller holds the write lock; what was
   * changed is stored with the caller's transaction.
   *
   * <p>A move, not a copy (CWE-613, CWE-640): every open, unexpired token is removed from the
   * earlier table in the same transaction, whether it was moved or withdrawn, so a token is
   * never open in both tables and cannot be redeemed once through each store. Withdrawn are
   * tokens the single-use table has no room for and tokens it cannot represent or holds the
   * lookup key of already; their links stop working, which fails closed. Consumed and expired
   * tokens stay in the earlier table, where they keep being refused.</p>
   *
   * <p>Lazy, not at start: a storage that no single-use store has worked on keeps its layout
   * readable for V00.85.00. A single-use table is created only when a token is moved into it.
   * Since RF08-D3 nothing writes into the earlier tables any more, so the move happens at most
   * once per purpose after the storage is opened.</p>
   *
   * <p>Only a view of the record type the services of the account lifecycle use for the purpose
   * ({@link #earlierRecordTypeOf}) moves; a view of another type cannot represent the earlier
   * tokens and leaves them where they are.</p>
   *
   * @param purpose    the purpose the single-use store is about to work on
   * @param recordType the record class of that store
   * @return what was moved; {@link SingleUseAdoption#NONE} when nothing was pending
   */
  SingleUseAdoption moveEarlierTokens(TokenPurpose purpose, Class<?> recordType) {
    Class<?> earlierType = earlierRecordTypeOf(purpose);
    if (earlierType == null || earlierType != recordType || !earlierTokensPending(purpose)) {
      return SingleUseAdoption.NONE;
    }
    SingleUsePurposeTable existing = root.tables.singleUseTokens.get(purpose.name());
    if (existing != null && !existing.recordType().equals(recordType.getName())) {
      // A view of another type owns the purpose; the single-use store refuses this view anyway.
      return SingleUseAdoption.NONE;
    }
    Instant now = now();
    SingleUseAdoption adoption;
    if (TokenPurpose.PASSWORD_RESET_SUBJECT.equals(purpose)) {
      adoption = moveEarlier(purpose, recordType, root.tables.passwordResetTokens,
          record -> !record.isConsumed() && !record.isExpired(now),
          record -> new BasicSingleUseToken(purpose,
              new TokenOwner(record.tenant(), record.subjectId().value()), record.tokenHash(),
              new byte[0], record.createdAt(), record.expiresAt(), SingleUseState.OPEN, 0L));
    } else {
      adoption = moveEarlier(purpose, recordType, root.tables.emailVerificationTokens,
          record -> !record.isConsumed() && !record.isExpired(now),
          record -> new EmailVerificationToken(purpose,
              new TokenOwner(record.tenant(), record.subjectId().value()), record.tokenHash(),
              record.email(), record.createdAt(), record.expiresAt(), SingleUseState.OPEN, 0L));
    }
    setEarlierTokensPending(purpose, false);
    if (!adoption.isEmpty()) {
      logger().info("{}: {} open tokens of the earlier {} table were moved into the single-use"
              + " token table (ER07-B-2); {} were withdrawn for want of room and {} because they"
              + " cannot be represented or their key is taken. The moved tokens are removed from"
              + " the earlier table.",
          SINGLE_USE_TOKENS_ADOPTED_CODE, adoption.moved(), purpose.name(), adoption.noRoom(),
          adoption.notRepresentable());
    }
    return adoption;
  }

  /** Moves the open records of one earlier table. Caller holds the write lock. */
  private <L> SingleUseAdoption moveEarlier(TokenPurpose purpose, Class<?> recordType,
                                            StoredTable<String, L> earlier, Predicate<L> open,
                                            Function<L, SingleUseTokenRecord<?>> convert) {
    List<String> keys = new ArrayList<>();
    for (String key : earlier.keys()) {
      if (open.test(earlier.get(key))) {
        keys.add(key);
      }
    }
    if (keys.isEmpty()) {
      return SingleUseAdoption.NONE;
    }
    StoredTable<String, SingleUsePurposeTable> purposes = root.tables.singleUseTokens;
    SingleUsePurposeTable table = purposes.get(purpose.name());
    int moved = 0;
    int noRoom = 0;
    int notRepresentable = 0;
    for (String key : keys) {
      L record = earlier.remove(key);
      SingleUseTokenRecord<?> converted;
      try {
        converted = convert.apply(record);
      } catch (IllegalArgumentException refused) {
        notRepresentable++;
        continue;
      }
      if (table != null && table.contains(converted.lookupKey())) {
        notRepresentable++;
      } else if (table != null && table.size() >= maxEntries) {
        noRoom++;
      } else {
        if (table == null) {
          table = new SingleUsePurposeTable(recordType.getName());
          table.attach(journal);
          purposes.put(purpose.name(), table);
        }
        table.insert(converted);
        moved++;
      }
    }
    return new SingleUseAdoption(moved, noRoom, notRepresentable);
  }

  /**
   * Shuts the underlying {@link EmbeddedStorageManager} down and then
   * releases the lock of the storage directory. Safe to call more than once;
   * subsequent calls are no-ops.
   *
   * <p>R033: a {@code closed} guard (taken under the write lock, so it is
   * thread-safe and ordered against in-flight store writes) makes the second
   * and later calls genuine no-ops, matching this contract — previously a
   * second call hit an already-shut manager.
   *
   * <p>SB58: the directory lock is released even when the shutdown throws,
   * so that a failed shutdown does not keep the directory blocked until the
   * process ends; the shutdown failure still reaches the caller.
   *
   * <p>SL201: after the shutdown and before the locks are released, the
   * storage files of every locked directory are restricted to their owner
   * once more ({@link StorageTreeHardening#restrictStorageFiles}) - the
   * fallback for a file Eclipse Store created without writing through the
   * storage writer. A file that cannot be restricted is reported with a
   * warning; the next open refuses it.
   */
  @Override
  public void close() {
    lock.writeLock().lock();
    try {
      if (closed) {
        return;
      }
      closed = true;
      try {
        manager.shutdown();
      } finally {
        try {
          storageDirectories().forEach(directory ->
              StorageTreeHardening.restrictStorageFiles(directory, STORAGE_PERMISSIONS_CODE));
        } finally {
          directoryLocks.forEach(StorageDirectoryLock::close);
        }
      }
    } finally {
      lock.writeLock().unlock();
    }
  }

  /**
   * Writes a consistent full backup of the live storage into
   * {@code targetDirectory} and returns the real path it was written to:
   * every channel data file, the transaction logs and the persistence type
   * dictionary. The result is a complete storage directory; the storage keeps
   * serving while the export runs, and Eclipse Store guarantees that the
   * exported file set is consistent. Reads go on during the export, writes
   * wait until it has finished.
   *
   * <p><strong>Restore</strong> is opening the backup: {@link #openAt(Path)}
   * on the returned path, or on the storage directory after the backup was
   * copied there while the application was stopped. The opened storage takes
   * a lock of its own, so a backup can be opened while the storage it was
   * taken from keeps running.</p>
   *
   * <p>The target must be absent (it is created owner-only) or empty, and it
   * must lie outside the storage directory: a target inside it - or one that
   * contains it - is refused with
   * {@value StorageBackup#BACKUP_TARGET_IN_STORAGE_CODE} before anything is
   * created. A backup of the framework half of a {@link JCustosStoragePair}
   * must lie outside the app directory as well.</p>
   *
   * <p>JS-SEC-136 (CWE-276, CWE-530): the backup holds what the live store
   * holds — session handles, role assignments, login-attempt records and
   * token hashes. On POSIX the target is therefore created owner-only
   * ({@code 0700}), an existing empty target is restricted to its owner, and
   * the exported directories and files lose every right for group and
   * others. On a filesystem without POSIX attributes the modes cannot be set
   * (JS-SEC-016) — export into a directory whose ACL is restricted. Since
   * 00.87.00 (SL202) a new target gets an owner-only ACL where the filesystem
   * offers ACLs, and a target whose access cannot be limited to its owner is
   * reported once with {@code persistence/backup-permissions-unenforced}, or
   * refused when {@value StorageTreeHardening#STRICT_PERMISSIONS_PROPERTY} is
   * {@code true}.</p>
   *
   * <p>SB57 (CWE-367, CWE-276, CWE-530): a target that is a symbolic link, is
   * not a directory or belongs to another user is always refused, whether it
   * is empty or not. The target is resolved once to its real path after the
   * check; the emptiness is judged there, the directory is restricted there,
   * and the export writes there. After the export the target is verified to
   * be still the process user's own owner-only directory. Choose a target
   * below a directory that only the process user can write: a directory above
   * it that someone else can write lets that user replace the target, which
   * is reported with a warning.</p>
   *
   * @param targetDirectory directory the backup is written into
   * @return the real path of the backup - the path to open it at
   * @throws IllegalStateException when the storage is already closed,
   *     {@value StorageBackup#BACKUP_TARGET_IN_STORAGE_CODE} when the target
   *     lies inside the storage directory or contains it, or
   *     {@code persistence/backup-permissions} when the target is a symbolic
   *     link, not a directory, belongs to another user, cannot be restricted
   *     to its owner, or is no longer owner-only after the export - the
   *     backup must not be trusted then
   * @throws StorageExceptionBackupFullBackupTargetNotEmpty when the target
   *     is the process user's own directory and already holds an entry; it is
   *     left as it is
   * @since 00.85.00
   */
  public Path backupTo(Path targetDirectory) {
    return backupTo(targetDirectory, StorageTreeHardening::processUser, () -> { });
  }

  /**
   * Exports a consistent full backup of the live storage into
   * {@code targetDirectory}; the same as {@link #backupTo(Path)}, which also
   * returns the path of the backup and carries the full description of the
   * checks of the target. Since 00.85.00 a target inside the storage
   * directory, or one that contains it, is refused with
   * {@value StorageBackup#BACKUP_TARGET_IN_STORAGE_CODE}.
   *
   * @param targetDirectory directory the backup is exported into
   * @throws IllegalStateException as {@link #backupTo(Path)}
   * @throws StorageExceptionBackupFullBackupTargetNotEmpty as {@link #backupTo(Path)}
   * @since 00.82.00
   */
  public void issueFullBackup(Path targetDirectory) {
    backupTo(targetDirectory);
  }

  /**
   * Test seam of {@link #issueFullBackup(Path)}: {@code whoAmI} names the principal the target
   * has to belong to, and {@code afterCheck} runs between the check of the target and the
   * export.
   */
  void issueFullBackup(Path targetDirectory, Function<Path, Optional<UserPrincipal>> whoAmI,
                       Runnable afterCheck) {
    backupTo(targetDirectory, whoAmI, afterCheck);
  }

  /** Test seam of {@link #backupTo(Path)}; see {@link #issueFullBackup(Path, Function, Runnable)}. */
  Path backupTo(Path targetDirectory, Function<Path, Optional<UserPrincipal>> whoAmI,
                Runnable afterCheck) {
    requireNonNull(targetDirectory, "targetDirectory must not be null");
    lock.readLock().lock();
    try {
      if (closed) {
        throw new IllegalStateException("storage is closed — no backup possible");
      }
      return StorageBackup.fullBackup(manager, storageDirectories(), targetDirectory,
          BACKUP_PERMISSIONS_CODE, BACKUP_DESCRIPTION, whoAmI, afterCheck);
    } finally {
      lock.readLock().unlock();
    }
  }

  /**
   * @return the real paths of the directories this storage holds locked - its own and, for the
   *     framework half of a pair, the app directory
   */
  List<Path> storageDirectories() {
    return directoryLocks.stream().map(StorageDirectoryLock::directory).toList();
  }

  // ── package-private accessors used by every store ────────────────

  EclipseStoreJCustosRoot root() {
    return root;
  }

  Tables tables() {
    return root.tables;
  }

  EmbeddedStorageManager manager() {
    return manager;
  }

  ReentrantReadWriteLock lock() {
    return lock;
  }

  /** @return bound of each request-keyed store */
  int maxEntries() {
    return maxEntries;
  }

  /** @return the removal epoch of the TOTP credential store; caller holds a lock */
  long totpRemovalEpoch() {
    return totpRemovalEpoch;
  }

  /** Raises the removal epoch of the TOTP credential store; caller holds the write lock. */
  void raiseTotpRemovalEpoch() {
    totpRemovalEpoch++;
  }

  /** @return the removal epoch of the security-key store (SC048); caller holds a lock */
  long webAuthnRemovalEpoch() {
    return webAuthnRemovalEpoch;
  }

  /** Raises the removal epoch of the security-key store (SC048); caller holds the write lock. */
  void raiseWebAuthnRemovalEpoch() {
    webAuthnRemovalEpoch++;
  }

  /** @return the instant a full store judges expiry against */
  Instant now() {
    return clock.instant();
  }

  /** Runs {@code operation} under the read lock. */
  <R> R read(Supplier<R> operation) {
    lock.readLock().lock();
    try {
      return operation.get();
    } finally {
      lock.readLock().unlock();
    }
  }

  /**
   * Runs {@code operation} under the write lock and stores what it changed in one
   * transaction (JS-SEC-125). What the operation changed before it threw is stored as well,
   * so that memory and disk do not part.
   *
   * <p>SL196 (CWE-460): should that transaction fail, the change is taken back before the
   * failure reaches the caller - every object the operation preserved is restored, and what it
   * reported is no longer noted for storing - so memory holds the state before the operation
   * again, and no later write of another store makes the failed change durable. Use this for
   * every operation that grants, or that both grants and takes away: a role assignment, a new
   * session, key or token, the issue of a single-use token, a rotation. An operation that only
   * takes access away - the claim of a single-use token included - uses
   * {@link #writeRestriction(Supplier)} instead.
   *
   * <p>A write operation started inside another is part of it: it is stored, or taken back,
   * with the outermost one.
   */
  <R> R write(Supplier<R> operation) {
    return write(operation, false);
  }

  /** {@link #write(Supplier)} for an operation without a result. */
  void update(Runnable operation) {
    write(() -> {
      operation.run();
      return null;
    });
  }

  /**
   * Runs an operation that only takes access away - counts a failed login, records a
   * rate-limit event or block, revokes or deletes, bumps a security version, drops what has
   * expired, claims (closes) a single-use token - or that grants nothing, such as an audit
   * append, under the write lock and stores what it changed in one transaction, like
   * {@link #write(Supplier)}. Should the transaction fail, the change is not taken back
   * (SL196, decision SL196-D1): it keeps restricting in this process, and its objects stay
   * noted, so that the next successful transaction stores them. Taking it back would lift a
   * lockout, a block or a revocation, or reopen a burnt token, exactly while the storage cannot
   * write - a full volume would then hand an attacker unlimited password or second-factor
   * guesses.
   */
  <R> R writeRestriction(Supplier<R> operation) {
    return write(operation, true);
  }

  /** {@link #writeRestriction(Supplier)} for an operation without a result. */
  void updateRestriction(Runnable operation) {
    writeRestriction(() -> {
      operation.run();
      return null;
    });
  }

  private <R> R write(Supplier<R> operation, boolean restriction) {
    lock.writeLock().lock();
    try {
      if (writeDepth > 0) {
        return operation.get(); // part of the running operation, stored or taken back with it
      }
      writeDepth = 1;
      try {
        R result;
        try {
          result = operation.get();
        } catch (RuntimeException | Error failure) {
          try {
            storeChanged(restriction);
          } catch (RuntimeException | Error storeFailure) {
            failure.addSuppressed(storeFailure);
          }
          throw failure;
        }
        storeChanged(restriction);
        return result;
      } finally {
        writeDepth = 0;
        reportedByOperation.clear();
        preserved.clear();
        restores.clear();
      }
    } finally {
      lock.writeLock().unlock();
    }
  }

  /**
   * Reports an object the running write operation changed in place. The tables report their
   * own segments and slots; an adapter reports a value it mutated instead of replacing —
   * Eclipse Store does not write an object again just because its container is stored (R002).
   */
  void markChanged(Object object) {
    if (changed.add(object) && writeDepth > 0) {
      reportedByOperation.add(object);
    }
  }

  /**
   * SL196: preserves the state {@code object} has before the running write operation changes
   * it in place, so that a failed transaction can restore it. Call it before the change; see
   * {@link WriteJournal#preserve}. Outside a write operation nothing is preserved.
   *
   * @param object   the object about to change; identity decides whether it was preserved
   * @param snapshot takes the snapshot and returns the action that restores it
   */
  void preserve(Object object, Supplier<Runnable> snapshot) {
    if (writeDepth > 0 && preserved.add(object)) {
      restores.add(snapshot.get());
    }
  }

  /** @return the journal the stored structures created by an adapter are attached to */
  WriteJournal journal() {
    return journal;
  }

  /**
   * Caller holds the write lock. Stores the noted objects in one transaction. Should it fail,
   * a {@code restriction} keeps its change and its objects stay noted for the next attempt;
   * any other operation is taken back ({@link #rollBack}).
   *
   * <p>SB58: a write the storage channel refuses because its files changed underneath it is
   * reported at ERROR level with {@value #STORAGE_DIVERGED_CODE}. The directory lock keeps a
   * second jCustos process out; what remains is a tool that wrote to the directory around the
   * lock, and once that happened every later write of this process fails as well.
   */
  private void storeChanged(boolean restriction) {
    if (changed.isEmpty()) {
      return;
    }
    try {
      Storer storer = manager.createStorer();
      for (Object object : changed) {
        storer.store(object);
      }
      storer.commit();
    } catch (RuntimeException | Error commitFailure) {
      if (causedByForeignWrite(commitFailure)) {
        logger().error("{}: the security store could not write - its files changed underneath it."
            + " Most likely another process wrote to the storage directory; this process holds"
            + " state the directory does not, and its writes keep failing until it is restarted"
            + " on a directory that only it uses: {}", STORAGE_DIVERGED_CODE,
            commitFailure.toString());
      }
      if (!restriction) {
        rollBack(commitFailure);
      }
      throw commitFailure;
    }
    changed.clear();
  }

  /**
   * SL196 (CWE-460): takes back the running write operation after its transaction failed. The
   * preserved objects are restored in the reverse order of their preservation - the stored
   * structures preserve their working state first, so it is rebuilt after the stored objects
   * are back - and the objects the operation reported first are no longer noted, so the next
   * successful transaction does not store them. What earlier restrictions kept stays noted. A
   * failure of a restore is attached to the commit failure as suppressed; the caller has to see
   * the storage failure.
   */
  private void rollBack(Throwable commitFailure) {
    for (int i = restores.size() - 1; i >= 0; i--) {
      try {
        restores.get(i).run();
      } catch (RuntimeException | Error restoreFailure) {
        commitFailure.addSuppressed(restoreFailure);
      }
    }
    changed.removeAll(reportedByOperation);
    logger().error("{}: the security store could not store a write operation; its change was"
        + " taken back, the store holds the state before it: {}", WRITE_ROLLED_BACK_CODE,
        commitFailure.toString());
  }

  /** @return whether a write failed because the storage files changed underneath it */
  static boolean causedByForeignWrite(Throwable failure) {
    int depth = 0;
    for (Throwable cause = failure; cause != null && depth < 32; cause = cause.getCause(), depth++) {
      if (cause instanceof StorageExceptionIoWriting) {
        return true;
      }
    }
    return false;
  }

  // ── public store accessors ──────────────────────────────────────

  /**
   * Returns the Eclipse-Store-backed {@link AuditEventStore}.
   *
   * @return audit event store
   */
  public AuditEventStore auditEventStore() {
    return new EclipseStoreAuditEventStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link SessionStore}. Bounded: at the
   * bound a new session makes room by dropping the oldest expired record, or
   * else the oldest active one; a revoked record is kept for 30 days, and a
   * store full of such records refuses new sessions with
   * {@code persistence/session-store-capacity-exceeded} (JS-SEC-131).
   *
   * <p>SC110 (since 00.87.00): a revoked record makes room before any active one as well once
   * the registered session policy calls its absolute lifetime over and five minutes have passed
   * since the revocation; one account holds at most 64 records, and an account whose 64
   * records are all revocations within their retention is refused a new session with
   * {@code persistence/session-store-subject-quota-exceeded} - the other accounts are not.</p>
   *
   * <p>Every call returns a new view onto this storage; views of the same storage are
   * {@linkplain Object#equals(Object) equal} (ER43, since 00.87.00).
   *
   * @return session store
   */
  public SessionStore sessionStore() {
    return new EclipseStoreSessionStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link LoginAttemptStore}. Bounded: a
   * live lockout is never evicted, a store full of live lockouts refuses
   * further keys (JS-SEC-122).
   *
   * @return login attempt store
   */
  public LoginAttemptStore loginAttemptStore() {
    return new EclipseStoreLoginAttemptStore(this, maxEntries);
  }

  /**
   * Returns the Eclipse-Store-backed {@link RoleAssignmentStore}.
   *
   * @return role assignment store
   */
  public RoleAssignmentStore roleAssignmentStore() {
    return new EclipseStoreRoleAssignmentStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link BootstrapStateStore}.
   *
   * @return bootstrap state store
   */
  public BootstrapStateStore bootstrapStateStore() {
    return new EclipseStoreBootstrapStateStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link RememberMeTokenStore}. It keeps
   * the trail of rotated tokens, so a replayed token is recognised across a
   * restart (JS-SEC-128). Bounded, live tokens and trail each: expired
   * entries go first, then the entry stored first.
   *
   * @return remember-me token store
   */
  public RememberMeTokenStore rememberMeTokenStore() {
    return new EclipseStoreRememberMeTokenStore(this);
  }

  /**
   * Returns an Eclipse-Store-backed {@link SingleUseTokenStore} for records of
   * {@code recordType} (ER07-B.3), without a bound per owner.
   *
   * <p>The records live in one table per {@link TokenPurpose}, shared by every view this
   * storage returns. {@code issueReplacingOpen} and {@code claim} are atomic: they run under
   * the write lock and store what they changed in one transaction. Each purpose holds at most
   * the bound of {@link #openAt(Path, int)} records of every state; a full purpose drops consumed, retired and
   * expired records before it refuses with {@code TokenCapacityExceeded}, and it never
   * displaces an open, unexpired record. A purpose filling up never refuses another.</p>
   *
   * <p>A purpose holds records of one class, the one of the view that issued first under it; a
   * view of another class refuses it with {@code persistence/single-use-record-type-mismatch}.
   * The purpose {@link TokenPurpose#PASSWORD_RESET} belongs to {@link #resetTokenStore()}. The
   * services of the account lifecycle use {@code BasicSingleUseToken} for
   * {@link TokenPurpose#PASSWORD_RESET_SUBJECT} and {@code EmailVerificationToken} for
   * {@link TokenPurpose#EMAIL_VERIFICATION}.</p>
   *
   * <p>The open, unexpired tokens of the earlier password-reset and e-mail verification tables
   * of a storage written before 00.86.00 are moved into the table of their purpose the first
   * time a view of {@code BasicSingleUseToken} or {@code EmailVerificationToken} works on it,
   * in the transaction of that operation; the numbers are logged with
   * {@value #SINGLE_USE_TOKENS_ADOPTED_CODE} (decision ER07-B-2 a). They are removed from the
   * earlier table, so a link is never open in both tables. A view of another record type does
   * not move them. The stores of the earlier interfaces were removed in 00.86.00 (RF08-D3).</p>
   *
   * <p>For recovery codes use {@link #recoveryCodeStore(int)}: this view bounds the records
   * of the purpose, and the codes, issued ten at a time for years, would cap the accounts at a
   * tenth of that bound.</p>
   *
   * @param recordType the class of the records; a final class such as a record
   * @param <R>        the record type
   * @return single-use token store
   * @throws IllegalArgumentException when {@code recordType} is not final
   * @since 00.86.00
   */
  public <R extends SingleUseTokenRecord<R>> SingleUseTokenStore<R> singleUseTokenStore(
      Class<R> recordType) {
    return singleUseTokenStore(recordType, Integer.MAX_VALUE);
  }

  /**
   * Returns an Eclipse-Store-backed {@link SingleUseTokenStore} for records of
   * {@code recordType} that also bounds the open, unexpired records one owner may hold of one
   * purpose - for purposes whose siblings do not retire each other, such as WebAuthn ceremony
   * challenges. An issue that would leave the owner with more open records is refused with
   * {@code TokenCapacityExceeded.Scope.OWNER}. Otherwise as {@link #singleUseTokenStore(Class)};
   * the bound belongs to the returned view, not to the stored tables.
   *
   * @param recordType      the class of the records; a final class such as a record
   * @param maxOpenPerOwner the bound per owner and purpose; at least 1
   * @param <R>             the record type
   * @return single-use token store
   * @throws IllegalArgumentException when {@code recordType} is not final or the bound is not
   *                                  positive
   * @since 00.86.00
   */
  public <R extends SingleUseTokenRecord<R>> SingleUseTokenStore<R> singleUseTokenStore(
      Class<R> recordType, int maxOpenPerOwner) {
    requireNonNull(recordType, "recordType must not be null");
    if (!Modifier.isFinal(recordType.getModifiers())) {
      throw new IllegalArgumentException("recordType must be a final class, was "
          + recordType.getName());
    }
    return new EclipseStoreSingleUseTokenStore<>(this, recordType, maxOpenPerOwner);
  }

  /**
   * Returns the Eclipse-Store-backed {@link ResetTokenStore} for the "forgot password" flow of
   * the credential store ({@code credential.reset.PasswordResetService}, ER07-B.3). Until
   * 00.86.00 that flow had only the in-memory store.
   *
   * <p>The links are kept in the single-use table of the purpose
   * {@link TokenPurpose#PASSWORD_RESET}, the status before a reset (JS-SEC-121) next to them;
   * both survive a restart. {@code replaceOpenTokens} and {@code consumeRetiringOpenTokens} are
   * atomic ({@code ResetTokenStores.isAtomic} is {@code true}). Bounded like
   * {@code InMemoryResetTokenStore}: at the bound of {@link #openAt(Path, int)} links, consumed and expired links
   * are dropped first; a store full of open links refuses {@code save} with
   * {@code credential/reset-token-store-capacity-exceeded} and {@code replaceOpenTokens} with
   * {@code ResetTokenCapacityExceeded}, while an account may always replace its open link.</p>
   *
   * <p>Tenancy (SC181): every call returns a new adapter over the <em>same</em> table, and
   * links are kept apart by user name only. Two adapters of one storage are therefore not two
   * stores: a link saved through one for {@code alice} is found through the other. A
   * multi-tenant application opens a storage per tenant for its credential layer, or qualifies
   * the user name with the tenant (see {@code CredentialStore}, section "Tenancy").</p>
   *
   * @return reset-token store
   * @since 00.86.00
   */
  public ResetTokenStore resetTokenStore() {
    return new EclipseStoreResetTokenStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link TotpCredentialStore} (T2): the active TOTP credential
   * of each account, its secret only in the sealed form the {@code TotpSecretCipher} produced.
   *
   * <p>{@code activate}, {@code advanceLastStep} and {@code reseal} run under the write lock and
   * store what they changed in one transaction, so of concurrent checks of the same code exactly
   * one stores its step, also across a restart. Bounded like the other stores by the bound of
   * {@link #openAt(Path, int)}: a full store refuses a new account with
   * {@code persistence/totp-credential-store-capacity-exceeded}, while an account that has a
   * credential can always replace it. A credential is written as a slot of its own, so a check
   * writes a constant amount (JS-SEC-125).</p>
   *
   * <p>The first call creates the empty table, which V00.85.00 can still open; the first stored
   * credential adds a type that V00.85.00 does not know, after which it refuses the storage
   * (rollback boundary, see {@code rollback-boundaries.md}).</p>
   *
   * @return TOTP credential store
   * @since 00.86.00
   */
  public TotpCredentialStore totpCredentialStore() {
    createTotpTable();
    return new EclipseStoreTotpCredentialStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link WebAuthnCredentialStore} (S7): the registered
   * security keys and passkeys, at most
   * {@value InMemoryWebAuthnCredentialStore#DEFAULT_MAX_KEYS_PER_ACCOUNT} per account and RP ID.
   *
   * @return security-key store
   * @see #webAuthnCredentialStore(int)
   * @since 00.86.00
   */
  public WebAuthnCredentialStore webAuthnCredentialStore() {
    return webAuthnCredentialStore(InMemoryWebAuthnCredentialStore.DEFAULT_MAX_KEYS_PER_ACCOUNT);
  }

  /**
   * Returns the Eclipse-Store-backed {@link WebAuthnCredentialStore} (S7) with a bound of its
   * own on the keys of one account at one RP ID.
   *
   * <p>A credential id is unique per RP ID across tenants; {@code add}, the compare-and-set of
   * {@code update} and the count-and-remove of {@code remove} run under the write lock and store
   * what they changed in one transaction, also across a restart. Bounded by the bound of
   * {@link #openAt(Path, int)} in total: a full store refuses a new key with
   * {@code persistence/webauthn-credential-store-capacity-exceeded}, a full account with
   * {@code persistence/webauthn-credential-store-account-capacity-exceeded}; nothing is
   * displaced. A key is a slot of its own, so a sign-in that moves the counter writes a constant
   * amount (JS-SEC-125). Every view of a storage works on the same table; the bound per account
   * belongs to the view.</p>
   *
   * <p>The first call creates the empty table, which V00.85.00 can still open; the first stored
   * key adds a type that V00.85.00 does not know, after which it refuses the storage (rollback
   * boundary, see {@code rollback-boundaries.md}).</p>
   *
   * @param maxKeysPerAccount upper bound on the keys of one account at one RP ID; at least 1
   * @return security-key store
   * @throws IllegalArgumentException when the bound is not positive
   * @since 00.86.00
   */
  public WebAuthnCredentialStore webAuthnCredentialStore(int maxKeysPerAccount) {
    CapacityBound.requirePositiveCapacity(maxKeysPerAccount);
    createWebAuthnCredentialTable();
    return new EclipseStoreWebAuthnCredentialStore(this, maxKeysPerAccount);
  }

  /**
   * Returns the Eclipse-Store-backed {@link SecurityKeyAccountStateStore} (S7): per account and
   * RP ID the fixed user handle, the holder's mode, the switched-off password sign-in, the
   * requirement with its enrolment deadline and the generation of the recovery codes.
   *
   * <p>{@code createIfAbsent} and the compare-and-set of {@code update} run under the write lock
   * and store what they changed in one transaction, so an account never gets two user handles
   * and a user handle never names two accounts, also across a restart. Bounded by the bound of
   * {@link #openAt(Path, int)}: a full store refuses a new account with
   * {@code persistence/security-key-account-state-store-capacity-exceeded}. The first call
   * creates the empty table; the first stored state is the rollback boundary as for
   * {@link #webAuthnCredentialStore(int)}.</p>
   *
   * @return account-state store
   * @since 00.86.00
   */
  public SecurityKeyAccountStateStore securityKeyAccountStateStore() {
    createSecurityKeyAccountStateTable();
    return new EclipseStoreSecurityKeyAccountStateStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link AuthenticationAssuranceStore} (S7): the proofs and
   * the withheld roles of each session.
   *
   * <p>The assurance is session data. The default of jCustos keeps it in memory, per node
   * (open point 14 of 00.86.00); a restart then drops it and the consumers treat the surviving
   * sessions fail-closed. This store is for deployments whose sessions survive a restart
   * ({@link #sessionStore()}): the assurance survives with them. Pair it with that session
   * store, and remove the assurance where the session ends ({@code remove},
   * {@code removeAllFor}, a periodic {@code purgeUpdatedBefore}).</p>
   *
   * <p>Every change runs under the write lock and is stored in one transaction. The table is
   * keyed by a SHA-256 of the session id and holds no session id. Bounded by the bound of
   * {@link #openAt(Path, int)}: a full store first drops the assurances that have not changed
   * within {@link AuthenticationAssuranceStore#DEFAULT_MAX_SESSION_LIFETIME} (RF02), and only
   * when it is still full refuses a new session with
   * {@code persistence/assurance-store-capacity-exceeded}; it never displaces an assurance
   * within that lifetime. An application whose sessions live longer uses
   * {@link #authenticationAssuranceStore(Duration)}. The first call creates the empty table;
   * the first stored assurance is the rollback boundary as for
   * {@link #webAuthnCredentialStore(int)}.</p>
   *
   * @return assurance store
   * @since 00.86.00
   */
  public AuthenticationAssuranceStore authenticationAssuranceStore() {
    return authenticationAssuranceStore(AuthenticationAssuranceStore.DEFAULT_MAX_SESSION_LIFETIME);
  }

  /**
   * As {@link #authenticationAssuranceStore()}, with the maximum session lifetime of the
   * application (RF02): a full store drops the assurances that have not changed within
   * {@code maxSessionLifetime} before it refuses a new session. Name the longest absolute
   * lifetime a session of the application may reach - with a shorter one a full store may drop
   * the assurance of a live session, which then counts as holding no proof (fail closed).
   *
   * <p>Obtain the view once and share it: each call returns a new view, and the mark with
   * which a view skips needless scans of a full table is the view's own. Views with different
   * lifetimes over the one table each drop by their own lifetime (fail closed, but the shorter
   * one decides).</p>
   *
   * @param maxSessionLifetime the longest session lifetime of the application; positive
   * @return assurance store
   * @throws NullPointerException     when {@code maxSessionLifetime} is {@code null}
   * @throws IllegalArgumentException when it is zero or negative; the table is not created then
   * @since 00.86.00
   */
  public AuthenticationAssuranceStore authenticationAssuranceStore(Duration maxSessionLifetime) {
    // validated before the table is created: an invalid lifetime leaves the storage untouched
    EclipseStoreAuthenticationAssuranceStore.requirePositiveLifetime(maxSessionLifetime);
    createAuthenticationAssuranceTable();
    return new EclipseStoreAuthenticationAssuranceStore(this, maxSessionLifetime);
  }

  /**
   * Returns a {@link WebAuthnCeremonyStore} whose pending ceremonies are kept in this storage
   * (S7): {@link #singleUseTokenStore(Class, int)} of {@link CeremonyRecord} with
   * {@value WebAuthnCeremonyStore#DEFAULT_MAX_PENDING_PER_BINDING} pending ceremonies per
   * binding, {@link WebAuthnCeremonyStore#DEFAULT_TTL} and a {@link SecureRandom}.
   *
   * <p><strong>Two capacity budgets</strong> (since 00.87.00, WA-CAP): the passwordless
   * ceremonies are kept under {@link TokenPurpose#WEBAUTHN_PASSWORDLESS_CEREMONY}, those of a
   * known account under {@link TokenPurpose#WEBAUTHN_CEREMONY}. Each purpose is a table of its
   * own bounded by the entry bound of this storage, so anonymous passwordless starts that fill their
   * table cannot refuse the second factor or the step-up of a signed-in person. The bound per
   * binding applies within each budget. A passwordless ceremony opened before 00.87.00 under
   * {@code WEBAUTHN_CEREMONY} is no longer found by its finish; it lives two minutes at most and
   * expires there.</p>
   *
   * <p>Challenges live two minutes; the default of jCustos keeps them in memory
   * ({@link WebAuthnCeremonyStore#inMemory(Clock)}). Use this store only where a ceremony has to
   * survive a restart; every ceremony writes when it opens and when it is consumed. Like every
   * store of this facade it belongs to one process and is no store for several nodes.</p>
   *
   * @param clock the time source; non-null
   * @return ceremony store
   * @since 00.86.00
   */
  public WebAuthnCeremonyStore webAuthnCeremonyStore(Clock clock) {
    return new WebAuthnCeremonyStore(
        singleUseTokenStore(CeremonyRecord.class,
            WebAuthnCeremonyStore.DEFAULT_MAX_PENDING_PER_BINDING),
        WebAuthnCeremonyStore.DEFAULT_TTL, requireNonNull(clock, "clock must not be null"),
        new SecureRandom());
  }

  /**
   * Returns the store of the recovery codes (S8, RF05):
   * {@link #recoveryCodeStore(int)} with
   * {@value SecurityKeyPolicy#DEFAULT_RECOVERY_CODE_COUNT} codes per generation.
   *
   * @return recovery-code store
   * @see #recoveryCodeStore(int)
   * @since 00.86.00
   */
  public SingleUseTokenStore<RecoveryCodeRecord> recoveryCodeStore() {
    return recoveryCodeStore(SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT);
  }

  /**
   * Returns the store of the recovery codes (S8, RF05): {@link RecoveryCodeRecord}s of
   * {@link TokenPurpose#RECOVERY_CODE} in the single-use table of that purpose, the store that
   * {@code DefaultRecoveryCodeService} takes. The codes survive a restart: a code the holder
   * wrote down stays redeemable until it is used, a new generation retires it or it expires.
   *
   * <p><strong>Bound.</strong> A generation holds several codes, and the codes live for years
   * ({@code DefaultRecoveryCodeService.DEFAULT_VALIDITY}), so a bound that counts records
   * would cap the number of accounts at a fraction of the storage's bound: with
   * {@link #singleUseTokenStore(Class)} and the defaults, account 10 001 would be refused a
   * generation for as long as the others keep theirs. This view therefore lets the purpose hold
   * the bound of {@link #openAt(Path, int)} times {@code codesPerGeneration} records - room for
   * that many accounts with a full generation each - and one account at most
   * {@value SecurityKeyPolicy#MAX_RECOVERY_CODE_COUNT} open codes, the largest generation a
   * service can issue. The product is capped at {@link Integer#MAX_VALUE}. A full purpose drops
   * used, retired and expired codes before it refuses with
   * {@code TokenCapacityExceeded.Scope.STORE}; it never displaces an open, unexpired code.
   * Every new generation needs a fresh second factor of its account, so the bound is reached by
   * accounts, not by anonymous requests.</p>
   *
   * <p><strong>When a new generation fits.</strong> A new generation of an account that holds
   * codes retires the old one, whose records then make room. It therefore always fits as long as
   * two conditions hold: no more accounts hold open codes than the bound of
   * {@link #openAt(Path, int)}, and the service issues at most {@code codesPerGeneration} codes
   * per generation. Beyond that the guarantee is gone even for an account that holds codes:
   * when accounts have used some of their codes, a full purpose purges those records and a
   * further account may take the room, after which an account that regenerates a full
   * generation from fewer open codes is refused with {@code Scope.STORE} like a new account.
   * Raise the storage's bound before the accounts that hold codes reach it.</p>
   *
   * <p>Pass the number of codes the service issues ({@code SecurityKeyPolicy.recoveryCodeCount()},
   * configuration key {@code jcustos.webauthn.recovery-code-count}): with a smaller number the
   * purpose holds room for fewer accounts than the bound of the storage, and the second condition
   * above does not hold. The view cannot see the service's number, and the bootstrap cannot see
   * the view's, so a mismatch is not reported. Every view works on the same table; the bounds
   * belong to the view. Like every store of this facade it belongs to one process and is no store
   * for several nodes.</p>
   *
   * <p><strong>Per account (SC109, since 00.87.00).</strong> A new generation retires the open
   * codes of the account, and the view keeps at most {@code codesPerGeneration} codes of the
   * account that are no longer open - the last retired or used generation, so that a code of it
   * is still refused as retired. Older generations leave the table with the next generation.
   * One account therefore holds at most {@code codesPerGeneration} open and
   * {@code codesPerGeneration} closed codes, however often it regenerates, and the bound of the
   * purpose counts accounts. {@code DefaultRecoveryCodeService.withAbuseDetection} limits how
   * often an account may regenerate.</p>
   *
   * <p><strong>Memory.</strong> The records hold KDF envelopes and stay in the heap: measured with
   * the default PBKDF2 envelope, about 1.5 to 1.8 KB of heap per code including the table, so
   * the default bound of 1 000 000 codes amounts to roughly 1.5 to 1.8 GB. Plan the heap for the
   * whole bound or lower it with {@link #openAt(Path, int)}; see
   * {@code docs/operations/second-factors.md}.</p>
   *
   * <p>The first stored code adds a type that V00.85.00 does not know, after which it refuses
   * the storage (rollback boundary, see {@code rollback-boundaries.md}).</p>
   *
   * @param codesPerGeneration the number of codes of one generation; 1 to
   *                           {@value SecurityKeyPolicy#MAX_RECOVERY_CODE_COUNT}
   * @return recovery-code store
   * @throws IllegalArgumentException when {@code codesPerGeneration} is out of range
   * @since 00.86.00
   */
  public SingleUseTokenStore<RecoveryCodeRecord> recoveryCodeStore(int codesPerGeneration) {
    if (codesPerGeneration < 1 || codesPerGeneration > SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT) {
      throw new IllegalArgumentException("codesPerGeneration must be between 1 and "
          + SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT + ", was " + codesPerGeneration);
    }
    return new EclipseStoreSingleUseTokenStore<>(this, RecoveryCodeRecord.class,
        SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT,
        recoveryCodeBound(maxEntries, codesPerGeneration), codesPerGeneration);
  }

  /**
   * The bound on the records of the recovery-code purpose: {@code accounts} times
   * {@code codesPerGeneration}, capped at {@link Integer#MAX_VALUE}.
   */
  static int recoveryCodeBound(int accounts, int codesPerGeneration) {
    return (int) Math.min(Integer.MAX_VALUE, (long) accounts * codesPerGeneration);
  }

  /**
   * Returns an {@link EnrolmentLinkStore} whose links are kept in this storage (S7):
   * {@link #singleUseTokenStore(Class)} of {@link EnrolmentLinkRecord} behind the service of
   * {@link EnrolmentLinkStore#service}, without audit and throttle like
   * {@link EnrolmentLinkStore#inMemory(Clock)}. An enrolment link lives for hours, so unlike a
   * challenge it should survive a restart.
   *
   * @param clock the time source; non-null
   * @return enrolment-link store
   * @since 00.86.00
   */
  public EnrolmentLinkStore enrolmentLinkStore(Clock clock) {
    return new EnrolmentLinkStore(EnrolmentLinkStore.service(
        singleUseTokenStore(EnrolmentLinkRecord.class), new TokenDigestService(),
        requireNonNull(clock, "clock must not be null")));
  }

  /**
   * Returns the Eclipse-Store-backed {@link ApiKeyStore}.
   *
   * @return api key store
   */
  public ApiKeyStore apiKeyStore() {
    return new EclipseStoreApiKeyStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link RefreshTokenStore}. Bounded:
   * expired records go first, then the record stored first.
   *
   * @return refresh token store
   */
  public RefreshTokenStore refreshTokenStore() {
    return new EclipseStoreRefreshTokenStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link RateLimitStore}. Admission is
   * atomic (JS-SEC-118). Bounded in keys and in events per key: dead buckets
   * go first, then the key used least recently.
   *
   * <p>Write volume (SB85, since 00.85.00): the events of a key are stored in
   * chunks, and an admitted event writes one of them - at most 64 references -
   * plus, now and then, the list of chunks or the few fields of the key's
   * bucket, whatever the limit. Until 00.85.00 every admission wrote all events
   * of its key: a key at the highest limit of 10 000 events per window cost some
   * 400 MB of writes to fill and some 80 kB per further admission, the pattern
   * JS-SEC-125 removed from the maps. Buckets stored before are converted when
   * the storage is opened, logged with {@value #RATE_LIMIT_LAYOUT_MIGRATED_CODE};
   * releases before 00.85.00 cannot read them afterwards.</p>
   *
   * <p>Every call returns a new adapter, but all of them work on the one
   * table of this storage (SB10): a key means the same bucket through each of
   * them. Policies with different windows can still share them, because
   * {@code InMemoryRateLimitPolicy} keeps its buckets under a namespace of its
   * own since 00.84.30; a caller that uses the store directly gives each
   * window keys of its own.</p>
   *
   * @return rate limit store
   */
  public RateLimitStore rateLimitStore() {
    return new EclipseStoreRateLimitStore(this);
  }

  /**
   * Returns the Eclipse-Store-backed {@link JCustosVersionStore}.
   *
   * @return security version store
   */
  public JCustosVersionStore securityVersionStore() {
    return new EclipseStoreJCustosVersionStore(this);
  }
}
