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

import eu.jsentinel.jcustos.accountlifecycle.EmailVerificationTokenRecord;
import eu.jsentinel.jcustos.accountlifecycle.PasswordResetTokenRecord;
import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.RefreshTokenRecord;
import eu.jsentinel.jcustos.authentication.RememberMeTokenRecord;
import eu.jsentinel.jcustos.authentication.RememberMeTokenStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bootstrap.BootstrapState;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptKey;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.ratelimiting.RateLimitKey;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;

import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Package-private container for everything an Eclipse-Store-backed
 * persistence layer needs to keep around.
 * <p>
 * Eclipse Store reaches the entire object graph from a single root
 * reference; the {@link EclipseStoreJCustosStorage} lifecycle owns
 * the one and only instance of this class and hands it out to the
 * individual {@code EclipseStore*Store} adapters. Nothing outside
 * this module touches the root — the public API surface of the
 * module is the {@link EclipseStoreJCustosStorage} facade plus the
 * Phase-2 store SPIs.
 *
 * <p>Plan exit criterion: <em>no public API type called
 * {@code JCustosRoot}</em>. This class is package-private; its name
 * carries a precise prefix and the module suffix.
 *
 * <h2>Stored layout (JS-SEC-125)</h2>
 * <p>Since 00.84.00 the data lives in {@link #tables}: one
 * {@link StoredTable} per store and a {@link StoredLog} for the audit
 * events, so that a mutation writes the changed part and not a whole
 * map. The {@link java.util.Map} fields below are the layout of the
 * releases up to 00.83.x and of 00.84.00 before this change. They stay
 * declared, with their names and types, because Eclipse Store maps a
 * stored root to this class field by field; a root that was written in
 * the old layout is loaded into them, has no {@link #tables}, and is
 * moved over by {@link EclipseStoreJCustosStorage} when it is opened.
 * Afterwards the maps are empty and nothing reads or writes them.</p>
 */
final class EclipseStoreJCustosRoot {

  // ── layout up to 00.83.x: read once by the migration, empty afterwards ──

  /** id → envelope (audit events). */
  final Map<String, AuditEnvelope> auditEnvelopes = new LinkedHashMap<>();

  /** session id → session record. */
  final Map<SessionId, SessionRecord> sessions = new LinkedHashMap<>();

  /** login attempt key → (failureCount, lastFailureAt). */
  final Map<LoginAttemptKey, LoginAttemptLedger> loginAttempts = new LinkedHashMap<>();

  /** role assignment key → role set. */
  final Map<RoleAssignmentKey, LinkedHashSet<RoleName>> roleAssignments = new LinkedHashMap<>();

  /** tenant → bootstrap state. */
  final Map<TenantId, BootstrapState> bootstrapStates = new LinkedHashMap<>();

  /** token hash → remember-me record. */
  final Map<String, RememberMeTokenRecord> rememberMeTokens = new LinkedHashMap<>();

  /** token hash → password-reset record. */
  final Map<String, PasswordResetTokenRecord> passwordResetTokens = new LinkedHashMap<>();

  /** token hash → email-verification record. */
  final Map<String, EmailVerificationTokenRecord> emailVerificationTokens = new LinkedHashMap<>();

  /** key hash → api-key record. */
  final Map<String, ApiKeyRecord> apiKeys = new LinkedHashMap<>();

  /** token hash → refresh-token record. */
  final Map<String, RefreshTokenRecord> refreshTokens = new LinkedHashMap<>();

  /**
   * (tenant, subject) → instant before which the subject's refresh tokens are
   * invalid (JS-SEC-129, CWE-613). Added in 00.84.00 before the layout
   * changed: {@code null} in a root stored by 00.83.x, a map in a root stored
   * by an early 00.84.00 build.
   */
  Map<RefreshTokenScope, Instant> refreshTokenInvalidBefore = new LinkedHashMap<>();

  /** rate-limit key → event instants; a set, which lost events with equal instants (JS-SEC-118). */
  final Map<RateLimitKey, LinkedHashSet<Instant>> rateLimitEvents = new LinkedHashMap<>();

  /** (tenant, subject) → current security version. */
  final Map<JCustosVersionKey, JCustosVersion> securityVersions = new LinkedHashMap<>();

  // ── layout since 00.84.00 ──────────────────────────────────────────

  /**
   * Everything the stores keep (JS-SEC-125). {@code null} only in a root that
   * was written in the earlier layout and has not been opened by this version
   * yet — field initialisers do not run for instances the storage
   * reconstructs. {@link EclipseStoreJCustosStorage} sets it before any store
   * is handed out.
   */
  Tables tables = new Tables();

  /**
   * JS-SEC-122 / JS-SEC-123: the login-attempt store's working state - attempts in flight, the
   * expiry index, which entries are live lockouts. {@code transient}: Eclipse Store does not
   * persist it; after a restart it is {@code null} and {@code EclipseStoreLoginAttemptStore}
   * rebuilds it from {@link Tables#loginAttempts}. Guarded by the storage's write lock.
   */
  transient EclipseStoreLoginAttemptStore.WorkingState loginAttemptRuntime;

  /**
   * Working state of the rate-limit store: the instant, in the callers' time, before which it
   * does not look for dead buckets again. {@code transient}; guarded by the storage's write lock.
   */
  transient Instant rateLimitNextSweep;

  EclipseStoreJCustosRoot() {
  }

  /**
   * The stores' data in the layout that writes the changed part only. One
   * object under the root, so that "this root is in the old layout" is a
   * single {@code null} check. A stored type: a field added later is
   * {@code null} in a storage written before and has to be created on first
   * use, as {@link #tables} is.
   */
  static final class Tables {

    /** Audit events in append order. */
    final StoredLog<AuditEnvelope> auditEnvelopes = new StoredLog<>();

    /** session id → session record. */
    final StoredTable<SessionId, SessionRecord> sessions = new StoredTable<>();

    /** login attempt key → (failureCount, lastFailureAt). */
    final StoredTable<LoginAttemptKey, LoginAttemptLedger> loginAttempts = new StoredTable<>();

    /** role assignment key → role set; the set is changed in place and stored by its adapter. */
    final StoredTable<RoleAssignmentKey, LinkedHashSet<RoleName>> roleAssignments =
        new StoredTable<>();

    /** tenant → bootstrap state. */
    final StoredTable<TenantId, BootstrapState> bootstrapStates = new StoredTable<>();

    /** token hash → live remember-me record. */
    final StoredTable<String, RememberMeTokenRecord> rememberMeTokens = new StoredTable<>();

    /**
     * token hash → trail of a remember-me token that was consumed by a rotation
     * (JS-SEC-128): what makes a replayed token recognisable after a restart.
     */
    final StoredTable<String, RememberMeTokenStore.RotatedToken> rememberMeRotated =
        new StoredTable<>();

    /**
     * token hash → password-reset record of the earlier account-lifecycle store. No store
     * writes here since 00.86.00 (RF08-D3); kept in the layout so that a storage written by an
     * earlier release opens and its open tokens are moved into {@link #singleUseTokens}.
     */
    final StoredTable<String, PasswordResetTokenRecord> passwordResetTokens = new StoredTable<>();

    /**
     * token hash → email-verification record of the earlier account-lifecycle store; kept in
     * the layout for the same reason as {@link #passwordResetTokens} (RF08-D3).
     */
    final StoredTable<String, EmailVerificationTokenRecord> emailVerificationTokens =
        new StoredTable<>();

    /** key hash → api-key record. */
    final StoredTable<String, ApiKeyRecord> apiKeys = new StoredTable<>();

    /** token hash → refresh-token record. */
    final StoredTable<String, RefreshTokenRecord> refreshTokens = new StoredTable<>();

    /**
     * (tenant, subject) → instant before which the subject's refresh tokens are
     * invalid (JS-SEC-129, CWE-613), written by a subject-wide revocation.
     */
    final StoredTable<RefreshTokenScope, Instant> refreshTokenInvalidBefore = new StoredTable<>();

    /**
     * (tenant, subject) → instant before which the subject's remember-me tokens
     * are invalid (JS-SEC-129, CWE-613), written by a subject-wide revocation.
     * Added after the layout of 00.84.00 was first written: {@code null} in a
     * storage written by such a build, created by {@link EclipseStoreJCustosStorage}
     * when it opens one - hence not {@code final}.
     */
    StoredTable<RememberMeTokenScope, Instant> rememberMeInvalidBefore = new StoredTable<>();

    /** rate-limit key → the key's events; the bucket is changed in place and stored by its adapter. */
    final StoredTable<RateLimitKey, RateLimitBucket> rateLimitBuckets = new StoredTable<>();

    /** (tenant, subject) → current security version. */
    final StoredTable<JCustosVersionKey, JCustosVersion> securityVersions = new StoredTable<>();

    /**
     * purpose name → the single-use tokens of that purpose (ER07-B.3), one
     * {@link SingleUsePurposeTable} per {@code TokenPurpose}. Added in 00.86.00: {@code null}
     * in a storage written before, and - deliberately without an initialiser - in a root this
     * version creates, so that {@link EclipseStoreJCustosStorage} creates it in one place for
     * both. The open tokens of {@link #passwordResetTokens} and {@link #emailVerificationTokens}
     * are moved into it later, when a single-use store first works on their purpose (decision
     * ER07-B-2 a). Hence not {@code final}.
     */
    StoredTable<String, SingleUsePurposeTable> singleUseTokens;

    /**
     * user name → status of the credential before a reset of the credential store moved it to
     * {@code RESET_PENDING} (JS-SEC-121), kept by the reset-token store of family A
     * (ER07-B.3). Added in 00.86.00 and created like {@link #singleUseTokens}.
     */
    StoredTable<String, CredentialStatus> resetStatusBeforeReset;

    /**
     * (tenant, subject) → the account's active TOTP credential, its secret sealed (T2). Added in
     * 00.86.00 and, like {@link #singleUseTokens}, without an initialiser: {@code null} in a
     * storage written before and in a fresh root until {@link EclipseStoreJCustosStorage} creates
     * it on the first call of {@code totpCredentialStore()}. Hence not {@code final}.
     */
    StoredTable<TotpAccountKey, StoredTotpCredential> totpCredentials;

    /**
     * (RP ID, credential id) → registered security key or passkey (S7). Added in 00.86.00 and,
     * like {@link #totpCredentials}, without an initialiser: {@code null} in a storage written
     * before and in a fresh root until {@link EclipseStoreJCustosStorage} creates it on the
     * first call of {@code webAuthnCredentialStore()}. Hence not {@code final}.
     */
    StoredTable<WebAuthnCredentialKey, StoredWebAuthnCredential> webAuthnCredentials;

    /**
     * (tenant, subject, RP ID) → security-key state of the account (S7). Added in 00.86.00 and
     * created like {@link #webAuthnCredentials}, by {@code securityKeyAccountStateStore()}.
     */
    StoredTable<SecurityKeyAccountKey, StoredSecurityKeyAccountState> securityKeyAccountStates;

    /**
     * SHA-256 of the session id → assurance of the session (S7). Added in 00.86.00 and created
     * like {@link #webAuthnCredentials}, by {@code authenticationAssuranceStore()}.
     */
    StoredTable<String, StoredAuthenticationAssurance> authenticationAssurances;

    Tables() {
    }

    /**
     * SL196: the fields a write operation may set - the tables created on first use - as they
     * are now, and the action that sets them back, for the roll-back of a failed write.
     *
     * @return restores the fields to their present values
     */
    Runnable fieldRestorer() {
      StoredTable<RememberMeTokenScope, Instant> rememberMeMarks = rememberMeInvalidBefore;
      StoredTable<String, SingleUsePurposeTable> singleUse = singleUseTokens;
      StoredTable<String, CredentialStatus> statuses = resetStatusBeforeReset;
      StoredTable<TotpAccountKey, StoredTotpCredential> totp = totpCredentials;
      StoredTable<WebAuthnCredentialKey, StoredWebAuthnCredential> webAuthn = webAuthnCredentials;
      StoredTable<SecurityKeyAccountKey, StoredSecurityKeyAccountState> accountStates =
          securityKeyAccountStates;
      StoredTable<String, StoredAuthenticationAssurance> assurances = authenticationAssurances;
      return () -> {
        rememberMeInvalidBefore = rememberMeMarks;
        singleUseTokens = singleUse;
        resetStatusBeforeReset = statuses;
        totpCredentials = totp;
        webAuthnCredentials = webAuthn;
        securityKeyAccountStates = accountStates;
        authenticationAssurances = assurances;
      };
    }
  }

  /**
   * S7: the keys of each account in {@link Tables#webAuthnCredentials}, in registration order.
   * Working state, not persisted: {@code null} until the table exists, rebuilt from the table
   * when a storage is opened. Guarded by the storage's write lock; read under its read lock.
   */
  transient Map<SecurityKeyAccountKey, LinkedHashSet<WebAuthnCredentialKey>>
      webAuthnKeysByAccount;

  /**
   * S7: user handle → account, the index of {@link Tables#securityKeyAccountStates} that makes
   * a user handle unique per RP ID. Working state like {@link #webAuthnKeysByAccount}.
   */
  transient Map<UserHandleKey, SecurityKeyAccountKey> securityKeyAccountsByHandle;

  /**
   * Key of {@link Tables#webAuthnCredentials}: a credential id, unique per RP ID across tenants.
   *
   * @param rpId         the RP ID
   * @param credentialId the credential id, unpadded base64url
   */
  record WebAuthnCredentialKey(String rpId, String credentialId) {
  }

  /**
   * Key of {@link Tables#securityKeyAccountStates} and of the per-account index of the keys:
   * one account at one RP ID.
   *
   * @param tenant    tenant value
   * @param subjectId subject identifier value
   * @param rpId      the RP ID
   */
  record SecurityKeyAccountKey(String tenant, String subjectId, String rpId) {
  }

  /**
   * Key of the transient user-handle index; not stored.
   *
   * @param rpId       the RP ID
   * @param userHandle the user handle, unpadded base64url
   */
  record UserHandleKey(String rpId, String userHandle) {
  }

  /**
   * Key of {@link Tables#totpCredentials}: the account within its tenant. Kept here because it
   * is an implementation detail of how this module stores the credentials.
   *
   * @param tenant    tenant value
   * @param subjectId subject identifier value
   */
  record TotpAccountKey(String tenant, String subjectId) {
  }

  /**
   * Tiny package-private record that holds the
   * {@code LoginAttemptStore}'s per-key state. Kept here (alongside
   * the root) rather than in {@code security-core} because it is an
   * implementation detail of how this module stores the data;
   * {@code LoginAttemptStore} itself exposes only counter +
   * timestamp through behavioural API.
   *
   * @param count          accumulated failure count
   * @param lastFailureAt  most recent failure instant
   */
  record LoginAttemptLedger(int count, Instant lastFailureAt) {
  }

  /**
   * Key of {@link Tables#refreshTokenInvalidBefore}: the subject within a tenant
   * whose refresh tokens were revoked wholesale. Kept here because it is an
   * implementation detail of how this module stores the mark.
   *
   * @param tenant    tenant scope
   * @param subjectId subject identifier value
   */
  record RefreshTokenScope(String tenant, String subjectId) {
  }

  /**
   * Key of {@link Tables#rememberMeInvalidBefore}: the subject within a tenant
   * whose remember-me tokens were revoked wholesale (JS-SEC-129).
   *
   * @param tenant    tenant scope
   * @param subjectId subject identifier value
   */
  record RememberMeTokenScope(String tenant, String subjectId) {
  }

  /**
   * The events of one rate-limit key (JS-SEC-118) and, since 00.84.00, its block.
   * A sequence in ascending order, not a set: two requests in the same clock tick are
   * two events.
   *
   * <h2>Events in chunks (SB85, since 00.85.00)</h2>
   * <p>Until 00.85.00 the events were one list, {@link #events}, and every admission wrote
   * it as a whole - 8 bytes for every event already in the window. Filling a window of
   * 10 000 events wrote some 400 MB, and in a full window every admission wrote some
   * 80 kB: the pattern JS-SEC-125 removed from the maps, one level further down. The events
   * now live in {@link #eventChunks} of at most {@value #EVENTS_PER_CHUNK}; the head of the
   * first chunk that left the window is skipped ({@link #headSkip}) until the whole chunk
   * has left it. An admission writes the chunk it changed, every
   * {@value #EVENTS_PER_CHUNK}th one also the list of chunks, and a pruned head the few
   * fields of the bucket - an amount that does not depend on the limit.</p>
   *
   * <p>A stored type: its name and its non-transient fields are part of the stored format.
   * The methods that change the events report every object they change in place to the sink
   * they are handed; the caller holds the storage's write lock.</p>
   */
  static final class RateLimitBucket {

    /** Events per chunk; an admission writes at most this many references (SB85). */
    static final int EVENTS_PER_CHUNK = 64;

    /** Capacity of the first chunk; most keys never see more than a few events. */
    private static final int FIRST_CHUNK_CAPACITY = 4;

    /**
     * Event instants, ascending, in the layout before 00.85.00: one list that every admission
     * wrote as a whole. Kept, with its name and type, because Eclipse Store maps a stored
     * bucket to this class field by field. {@code null} in a bucket created since 00.85.00;
     * {@link #adoptEarlierLayout()} moves a loaded list into {@link #eventChunks} and drops it.
     */
    ArrayList<Instant> events;

    /**
     * Event instants, ascending; equal instants are kept (SB85, since 00.85.00). No chunk is
     * empty and none holds more than {@value #EVENTS_PER_CHUNK}; the events of the bucket are
     * their concatenation without the first {@link #headSkip}. {@code null} in a bucket stored
     * before 00.85.00 until {@link #adoptEarlierLayout()} has converted it.
     */
    ArrayList<ArrayList<Instant>> eventChunks = new ArrayList<>(1);

    /**
     * Events at the head of the first chunk that were dropped but are still stored there;
     * smaller than the size of the first chunk, {@code 0} while there is none (SB85).
     */
    int headSkip;

    /**
     * The widest window, in milliseconds, a policy has applied to this key
     * through {@code tryAdmit}; {@code 0} while none has. Once the newest event
     * is older than this, no admission can count the bucket any more and the
     * store drops it.
     */
    long retentionMillis;

    /**
     * End of the key's block, exclusive; {@code null} while the key has none. Added in
     * 00.84.00 after the layout of JS-SEC-125: a bucket stored before has none.
     */
    Instant blockedUntil;

    /**
     * {@code true} once an admission with a window narrower than {@link #retentionMillis}
     * was reported for this bucket (SB10, since 00.84.30). Not stored: after a restart the
     * first such admission is reported again.
     */
    transient boolean narrowerWindowReported;

    RateLimitBucket() {
    }

    /**
     * Converts a bucket stored before 00.85.00 (SB85): the events of {@link #events} move into
     * chunks and the list is dropped. The new chunks are new objects and are written with the
     * bucket, which the caller has to store.
     *
     * @return {@code true} when the bucket was in the earlier layout and has been converted
     */
    boolean adoptEarlierLayout() {
      if (events == null && eventChunks != null) {
        return false; // the layout of 00.85.00
      }
      // Eclipse Store fills a loaded bucket field by field without running its initialisers:
      // a bucket stored before has no chunks. Should they exist anyway, they are empty.
      if (eventChunks == null) {
        eventChunks = new ArrayList<>(1);
        headSkip = 0;
      }
      if (events != null) {
        ArrayList<Instant> ascending = new ArrayList<>(events);
        ascending.sort(null); // ascending already; the sort only guards the invariant
        appendAll(ascending);
      }
      events = null;
      return true;
    }

    /**
     * Appends {@code ascending} to a bucket that is not stored yet or is stored as a whole by
     * the caller; nothing is reported.
     */
    void appendAll(Iterable<Instant> ascending) {
      for (Instant at : ascending) {
        insertEvent(at, unreported -> { });
      }
    }

    // ── reads ──────────────────────────────────────────────────────────

    /** @return the number of events */
    int eventCount() {
      int count = -headSkip;
      for (ArrayList<Instant> chunk : eventChunks) {
        count += chunk.size();
      }
      return count;
    }

    boolean hasEvents() {
      return !eventChunks.isEmpty();
    }

    /** @return the oldest event; empty when there is none */
    Optional<Instant> oldestEvent() {
      return eventChunks.isEmpty()
          ? Optional.empty()
          : Optional.of(eventChunks.get(0).get(headSkip));
    }

    /** @return the newest event; empty when there is none */
    Optional<Instant> newestEvent() {
      if (eventChunks.isEmpty()) {
        return Optional.empty();
      }
      ArrayList<Instant> last = eventChunks.get(eventChunks.size() - 1);
      return Optional.of(last.get(last.size() - 1));
    }

    /** @return the number of events before {@code bound} */
    int countBefore(Instant bound) {
      int count = -headSkip;
      for (int index = 0; index < eventChunks.size(); index++) {
        ArrayList<Instant> chunk = eventChunks.get(index);
        if (!chunk.get(chunk.size() - 1).isBefore(bound)) {
          return count + firstAtOrAfter(chunk, index == 0 ? headSkip : 0, bound);
        }
        count += chunk.size();
      }
      return count;
    }

    // ── writes; the caller holds the write lock ────────────────────────

    /**
     * SL196: the stored state of the bucket as it is now - its fields, the list of chunks and
     * the events of every chunk - and the action that puts it back, for the roll-back of a
     * failed write. The chunks keep their identity, so a restored bucket refers to the objects
     * the storage holds; chunks added since are dropped with the list. Proportional to the
     * events of the key, which {@code maxEventsPerKey} bounds.
     *
     * @return restores the bucket to its present state
     */
    Runnable restorer() {
      ArrayList<Instant> earlierEvents = events;
      ArrayList<ArrayList<Instant>> chunkList = eventChunks;
      List<ArrayList<Instant>> chunksBefore = chunkList == null ? null : List.copyOf(chunkList);
      List<List<Instant>> contentsBefore = new ArrayList<>();
      if (chunksBefore != null) {
        for (ArrayList<Instant> chunk : chunksBefore) {
          contentsBefore.add(List.copyOf(chunk));
        }
      }
      int skipBefore = headSkip;
      long retentionBefore = retentionMillis;
      Instant blockBefore = blockedUntil;
      return () -> {
        events = earlierEvents;
        eventChunks = chunkList;
        if (chunkList != null) {
          chunkList.clear();
          for (int i = 0; i < chunksBefore.size(); i++) {
            ArrayList<Instant> chunk = chunksBefore.get(i);
            chunk.clear();
            chunk.addAll(contentsBefore.get(i));
            chunkList.add(chunk);
          }
        }
        headSkip = skipBefore;
        retentionMillis = retentionBefore;
        blockedUntil = blockBefore;
      };
    }

    /**
     * Inserts {@code at} behind every event that is not later, keeping the events ascending.
     * When time moves forward - the usual case - the event goes to the last chunk; an event
     * out of order goes to the chunk that holds its place, which is split when it overflows.
     *
     * @param changed receives every object changed in place
     */
    void insertEvent(Instant at, Consumer<Object> changed) {
      int chunks = eventChunks.size();
      ArrayList<Instant> last = chunks == 0 ? null : eventChunks.get(chunks - 1);
      if (last == null || !last.get(last.size() - 1).isAfter(at)) {
        if (last == null || last.size() >= EVENTS_PER_CHUNK) {
          // a key that filled a chunk is busy: its next chunk gets the full capacity at once
          last = new ArrayList<>(last == null ? FIRST_CHUNK_CAPACITY : EVENTS_PER_CHUNK);
          eventChunks.add(last);
          changed.accept(eventChunks);
        }
        last.add(at);
        changed.accept(last);
        return;
      }
      // the first chunk whose newest event is later than at holds its place
      int low = 0;
      int high = chunks;
      while (low < high) {
        int mid = (low + high) >>> 1;
        ArrayList<Instant> chunk = eventChunks.get(mid);
        if (chunk.get(chunk.size() - 1).isAfter(at)) {
          high = mid;
        } else {
          low = mid + 1;
        }
      }
      ArrayList<Instant> chunk = eventChunks.get(low);
      chunk.add(firstAfter(chunk, low == 0 ? headSkip : 0, at), at);
      changed.accept(chunk);
      if (chunk.size() > EVENTS_PER_CHUNK) {
        split(low, changed);
      }
    }

    /**
     * Drops the events before {@code bound}. Chunks that left as a whole are removed from the
     * list of chunks; within the first chunk only {@link #headSkip} moves, so the chunk itself
     * is not written again.
     *
     * @param changed receives every object changed in place
     * @return the number of events dropped
     */
    int dropEventsBefore(Instant bound, Consumer<Object> changed) {
      int skipBefore = headSkip;
      int dropped = 0;
      boolean chunkRemoved = false;
      while (!eventChunks.isEmpty()) {
        ArrayList<Instant> first = eventChunks.get(0);
        if (first.get(first.size() - 1).isBefore(bound)) {
          dropped += first.size() - headSkip;
          eventChunks.remove(0);
          headSkip = 0;
          chunkRemoved = true;
          continue;
        }
        int kept = firstAtOrAfter(first, headSkip, bound);
        dropped += kept - headSkip;
        headSkip = kept;
        break;
      }
      if (chunkRemoved) {
        changed.accept(eventChunks);
      }
      if (headSkip != skipBefore) {
        changed.accept(this);
      }
      return dropped;
    }

    /**
     * Drops the oldest event; the bucket must have one.
     *
     * @param changed receives every object changed in place
     */
    void dropOldestEvent(Consumer<Object> changed) {
      headSkip++;
      if (headSkip >= eventChunks.get(0).size()) {
        eventChunks.remove(0);
        headSkip = 0;
        changed.accept(eventChunks);
      }
      changed.accept(this);
    }

    /** Splits the chunk at {@code index}, which holds one event more than a chunk may. */
    private void split(int index, Consumer<Object> changed) {
      ArrayList<Instant> chunk = eventChunks.get(index);
      if (index == 0 && headSkip > 0) {
        chunk.subList(0, headSkip).clear(); // the dropped head would otherwise fill the lower half
        headSkip = 0;
        changed.accept(this);
        if (chunk.size() <= EVENTS_PER_CHUNK) {
          return;
        }
      }
      int half = chunk.size() / 2;
      List<Instant> upperHalf = chunk.subList(half, chunk.size());
      ArrayList<Instant> upper = new ArrayList<>(EVENTS_PER_CHUNK);
      upper.addAll(upperHalf);
      upperHalf.clear();
      eventChunks.add(index + 1, upper);
      changed.accept(chunk);
      changed.accept(eventChunks);
    }

    /** @return index of the first event at or after {@code bound} from {@code from} on */
    private static int firstAtOrAfter(List<Instant> chunk, int from, Instant bound) {
      int low = from;
      int high = chunk.size();
      while (low < high) {
        int mid = (low + high) >>> 1;
        if (chunk.get(mid).isBefore(bound)) {
          low = mid + 1;
        } else {
          high = mid;
        }
      }
      return low;
    }

    /** @return index of the first event later than {@code at} from {@code from} on */
    private static int firstAfter(List<Instant> chunk, int from, Instant at) {
      int low = from;
      int high = chunk.size();
      while (low < high) {
        int mid = (low + high) >>> 1;
        if (chunk.get(mid).isAfter(at)) {
          high = mid;
        } else {
          low = mid + 1;
        }
      }
      return low;
    }

    // ── expiry ─────────────────────────────────────────────────────────

    /**
     * @return the instant from which this bucket can no longer influence a decision: its
     *     events are out of every window applied to it and its block has ended
     */
    Instant deadAt() {
      Instant eventsDeadAt = eventsDeadAt();
      return blockedUntil != null && blockedUntil.isAfter(eventsDeadAt)
          ? blockedUntil
          : eventsDeadAt;
    }

    private Instant eventsDeadAt() {
      Optional<Instant> newestEvent = newestEvent();
      if (newestEvent.isEmpty()) {
        return Instant.MIN;
      }
      Instant newest = newestEvent.get();
      if (retentionMillis <= 0) {
        return Instant.MAX; // only recordEvent has touched it: the window is unknown
      }
      try {
        // one millisecond of slack: an event exactly at the window start still counts
        return newest.plusMillis(retentionMillis).plusMillis(1);
      } catch (DateTimeException | ArithmeticException beyondTheTimeline) {
        return Instant.MAX;
      }
    }
  }
}
