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
package eu.jsentinel.jcustos.webauthn.rest;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.account.AccountKeys;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyChangeError;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyRemoved;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeySummary;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.recovery.IssuedRecoveryCodes;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.session.SessionId;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_AT;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_CREATED_AT;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_DEVICE_BOUND;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_LABEL;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.MESSAGE_TRY_AGAIN_LATER;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.invalid;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.json;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.member;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.problem;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.problemWithChallenge;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.stepUpChallenge;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.throttled;

/**
 * The self-service endpoints of {@link WebAuthnRestHandler} (00.86.00, S10b; Architecture 4.4,
 * 4.5, 5.6, 7.2): the own keys - list, rename, remove - and the own recovery codes - how many
 * remain, a new generation. Every call names the tenant of the handler and the subject of the
 * session, never one taken from the request (CWE-639). Every service failure is answered
 * {@code 503}; nothing is left half-written by this class.
 */
final class AccountEndpoints implements HasLogger {

  /** JSON member: the keys of an account. */
  static final String FIELD_KEYS = "keys";
  /** JSON member: a key's hashed reference, the name of the key in the paths. */
  static final String FIELD_KEY_REF = "keyRef";
  /* JSON members of the standing of an account. */
  private static final String FIELD_STANDING = "standing";
  private static final String FIELD_STATE = "state";
  private static final String FIELD_DEADLINE = "deadline";

  /** The longest key reference read from a path: {@value} characters. */
  static final int MAX_KEY_REF_LENGTH = 128;

  private final TenantId tenant;
  private final SecurityKeyAccountService accounts;
  private final RecoveryCodeService recoveryCodes;

  /**
   * @param tenant        the handler's tenant; non-null
   * @param accounts      the self-service of the keys; {@code null} when not configured
   * @param recoveryCodes the recovery codes; {@code null} when not configured
   */
  AccountEndpoints(TenantId tenant, SecurityKeyAccountService accounts,
                   RecoveryCodeService recoveryCodes) {
    this.tenant = tenant;
    this.accounts = accounts;
    this.recoveryCodes = recoveryCodes;
  }

  boolean managesKeys() {
    return accounts != null;
  }

  boolean managesRecoveryCodes() {
    return recoveryCodes != null;
  }

  // ---------------------------------------------------------------------------------------
  // keys

  void list(RestResponse response, JCustosSubject subject) {
    Optional<Result<AccountKeys, KeyChangeError>> keys =
        guarded(() -> accounts.myKeys(tenant, SubjectId.of(subject.subjectId())));
    if (keys.isEmpty()) {
      keyProblem(response, new KeyChangeError.Unavailable());
      return;
    }
    if (keys.get() instanceof Result.Failure<AccountKeys, KeyChangeError> refused) {
      keyProblem(response, refused.error());
      return;
    }
    StringBuilder body = new StringBuilder("{");
    keys(body, keys.get().getOrThrow());
    body.append('}');
    json(response, HttpStatus.OK, body.toString());
  }

  void rename(RestResponse response, Map<String, Object> body, JCustosSubject subject,
              String ref) {
    if (!(body.get(WebAuthnRestHandler.FIELD_LABEL) instanceof String label)) {
      invalid(response, WebAuthnRestHandler.FIELD_LABEL + " is required as a string");
      return;
    }
    SubjectId account = SubjectId.of(subject.subjectId());
    Optional<SecurityKeySummary> key = ownKey(response, account, ref);
    if (key.isEmpty()) {
      return;
    }
    Optional<Result<SecurityKeySummary, KeyChangeError>> renamed =
        guarded(() -> accounts.rename(tenant, account, key.get().credentialId(), label));
    if (renamed.isEmpty()) {
      keyProblem(response, new KeyChangeError.Unavailable());
      return;
    }
    if (renamed.get() instanceof Result.Failure<SecurityKeySummary, KeyChangeError> refused) {
      keyProblem(response, refused.error());
      return;
    }
    StringBuilder json = new StringBuilder();
    key(json, renamed.get().getOrThrow());
    json(response, HttpStatus.OK, json.toString());
  }

  void remove(RestResponse response, JCustosSubject subject, SessionId session, String ref) {
    SubjectId account = SubjectId.of(subject.subjectId());
    Optional<SecurityKeySummary> key = ownKey(response, account, ref);
    if (key.isEmpty()) {
      return;
    }
    // the step-up endpoints record the fresh proof under the session key of the session
    SessionId freshSession = RestAuthenticationAssurance.sessionKey(session);
    Optional<Result<KeyRemoved, KeyChangeError>> removed =
        guarded(() -> accounts.remove(tenant, account, key.get().credentialId(), freshSession));
    if (removed.isEmpty()) {
      keyProblem(response, new KeyChangeError.Unavailable());
      return;
    }
    if (removed.get() instanceof Result.Failure<KeyRemoved, KeyChangeError> refused) {
      keyProblem(response, refused.error());
      return;
    }
    json(response, HttpStatus.OK, removal(removed.get().getOrThrow()));
  }

  /**
   * The key of the account that {@code ref} names; answers {@code 404} for a malformed ref, a
   * key of another account and an unknown key alike (CWE-639).
   */
  private Optional<SecurityKeySummary> ownKey(RestResponse response, SubjectId account,
                                              String ref) {
    if (!wellFormedRef(ref)) {
      keyProblem(response, new KeyChangeError.KeyNotFound());
      return Optional.empty();
    }
    Optional<Result<AccountKeys, KeyChangeError>> keys =
        guarded(() -> accounts.myKeys(tenant, account));
    if (keys.isEmpty()) {
      keyProblem(response, new KeyChangeError.Unavailable());
      return Optional.empty();
    }
    if (keys.get() instanceof Result.Failure<AccountKeys, KeyChangeError> refused) {
      keyProblem(response, refused.error());
      return Optional.empty();
    }
    Optional<SecurityKeySummary> found = byRef(keys.get().getOrThrow().keys(), ref);
    if (found.isEmpty()) {
      keyProblem(response, new KeyChangeError.KeyNotFound());
    }
    return found;
  }

  /**
   * The one key {@code ref} names; empty for none, and for two keys of the account whose
   * references collide - then neither is touched.
   */
  static Optional<SecurityKeySummary> byRef(List<SecurityKeySummary> keys, String ref) {
    List<SecurityKeySummary> named = keys.stream().filter(key -> key.keyRef().equals(ref))
        .toList();
    return named.size() == 1 ? Optional.of(named.getFirst()) : Optional.empty();
  }

  /** A key reference as {@code SecurityKeyRef} writes it: short, letters, digits and dashes. */
  static boolean wellFormedRef(String ref) {
    if (ref == null || ref.isEmpty() || ref.length() > MAX_KEY_REF_LENGTH) {
      return false;
    }
    return ref.chars().allMatch(c -> (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
        || (c >= '0' && c <= '9') || c == '-' || c == '_');
  }

  private void keyProblem(RestResponse response, KeyChangeError error) {
    switch (error) {
      case KeyChangeError.KeyNotFound notFound -> problem(response, HttpStatus.NOT_FOUND,
          notFound.code(), "no such key");
      case KeyChangeError.InvalidLabel invalidLabel -> problem(response, HttpStatus.BAD_REQUEST,
          invalidLabel.code(), "the label must have 1 to "
              + WebAuthnCredentialRecord.MAX_LABEL_LENGTH + " characters and no control characters");
      // Architecture 5.6: only an administrative reset takes the last key of a requirement
      case KeyChangeError.LastRequiredKey lastRequired -> problem(response, HttpStatus.CONFLICT,
          lastRequired.code(), "the last key that meets the requirement cannot be removed");
      case KeyChangeError.LastPasswordlessKey lastPasswordless -> problem(response,
          HttpStatus.CONFLICT, lastPasswordless.code(),
          "the last key of an account without password sign-in cannot be removed");
      case KeyChangeError.FreshProofRequired fresh -> problemWithChallenge(response,
          HttpStatus.UNAUTHORIZED, fresh.code(), "confirm the session with a second factor",
          stepUpChallenge(fresh.requirement().stepUpMethod()));
      case KeyChangeError.Unavailable unavailable -> problem(response,
          HttpStatus.SERVICE_UNAVAILABLE, unavailable.code(), MESSAGE_TRY_AGAIN_LATER);
    }
  }

  // ---------------------------------------------------------------------------------------
  // recovery codes

  void recoveryStatus(RestResponse response, JCustosSubject subject) {
    Optional<Integer> remaining =
        guarded(() -> recoveryCodes.remaining(tenant, SubjectId.of(subject.subjectId())));
    if (remaining.isEmpty()) {
      recoveryProblem(response, new RecoveryCodeError.Unavailable());
      return;
    }
    json(response, HttpStatus.OK, "{\"remaining\":" + remaining.get() + "}");
  }

  void regenerate(RestResponse response, JCustosSubject subject, SessionId session) {
    SessionId freshSession = RestAuthenticationAssurance.sessionKey(session);
    Optional<Result<IssuedRecoveryCodes, RecoveryCodeError>> issued = guarded(
        () -> recoveryCodes.regenerate(tenant, SubjectId.of(subject.subjectId()), freshSession));
    if (issued.isEmpty()) {
      recoveryProblem(response, new RecoveryCodeError.Unavailable());
      return;
    }
    if (issued.get() instanceof Result.Failure<IssuedRecoveryCodes, RecoveryCodeError> refused) {
      recoveryProblem(response, refused.error());
      return;
    }
    IssuedRecoveryCodes codes = issued.get().getOrThrow();
    try {
      // shown exactly once (Architecture 3.2): the answer is the only copy outside the hashes
      StringBuilder json = new StringBuilder("{\"codes\":[");
      boolean first = true;
      for (SecretValue code : codes.codes()) {
        json.append(first ? "" : ",");
        first = false;
        char[] chars = code.asChars();
        try {
          JsonText.string(json, new String(chars));
        } finally {
          Arrays.fill(chars, '\0');
        }
      }
      json.append("],\"generation\":").append(codes.generation()).append(',');
      member(json, "issuedAt", codes.issuedAt().toString());
      json.append('}');
      json(response, HttpStatus.CREATED, json.toString());
    } finally {
      codes.destroy();
    }
  }

  private static void recoveryProblem(RestResponse response, RecoveryCodeError error) {
    switch (error) {
      case RecoveryCodeError.NotAllowedForAccount notAllowed -> problem(response,
          HttpStatus.FORBIDDEN, notAllowed.code(),
          "the account's rule allows no recovery codes");
      case RecoveryCodeError.FreshProofRequired fresh -> problemWithChallenge(response,
          HttpStatus.UNAUTHORIZED, fresh.code(), "confirm the session with a second factor",
          stepUpChallenge(fresh.requirement().stepUpMethod()));
      case RecoveryCodeError.Throttled throttled -> throttled(response, throttled.code(),
          throttled.retryAfter());
      case RecoveryCodeError.Rejected rejected -> problem(response, HttpStatus.BAD_REQUEST,
          rejected.code(), "the request was not accepted");
      case RecoveryCodeError.Unavailable unavailable -> problem(response,
          HttpStatus.SERVICE_UNAVAILABLE, unavailable.code(), MESSAGE_TRY_AGAIN_LATER);
    }
  }

  // ---------------------------------------------------------------------------------------
  // JSON

  /** Appends {@code "keys":[...]} and the standing of the account, without braces. */
  static void keys(StringBuilder json, AccountKeys keys) {
    json.append('"').append(FIELD_KEYS).append("\":[");
    boolean first = true;
    for (SecurityKeySummary key : keys.keys()) {
      json.append(first ? "" : ",");
      first = false;
      key(json, key);
    }
    json.append("],\"compliantKeys\":").append(keys.compliantKeys());
    json.append(",\"keysStillNeeded\":").append(keys.keysStillNeeded());
    json.append(",\"mayAddKeys\":").append(keys.mayAddKeys());
    json.append(",\"").append(FIELD_STANDING).append("\":");
    standing(json, keys.status());
  }

  /** One key as its holder sees it: the reference, never the credential id (Architecture 6.8). */
  static void key(StringBuilder json, SecurityKeySummary key) {
    json.append('{');
    member(json, FIELD_KEY_REF, key.keyRef()).append(',');
    member(json, FIELD_LABEL, key.label()).append(',');
    json.append('"').append(FIELD_DEVICE_BOUND).append("\":").append(key.deviceBound()).append(',');
    if (key.aaguid().isPresent()) {
      member(json, "aaguid", key.aaguid().map(UUID::toString).orElseThrow()).append(',');
    }
    member(json, FIELD_CREATED_AT, key.createdAt().toString()).append(',');
    if (key.lastUsedAt().isPresent()) {
      member(json, "lastUsedAt", key.lastUsedAt().orElseThrow().toString()).append(',');
    }
    member(json, "status", key.status().name()).append(',');
    json.append("\"countsForRule\":").append(key.countsForRule());
    json.append('}');
  }

  /** The standing of an account, or {@code null} when its rule cannot be decided. */
  static void standing(StringBuilder json, Optional<AccountKeyStatus> status) {
    if (status.isEmpty()) {
      json.append("null");
      return;
    }
    json.append('{');
    switch (status.get()) {
      case AccountKeyStatus.NotRequired ignored -> member(json, FIELD_STATE, "NOT_REQUIRED");
      case AccountKeyStatus.Satisfied ignored -> member(json, FIELD_STATE, "SATISFIED");
      case AccountKeyStatus.EnrolmentPending pending -> {
        member(json, FIELD_STATE, "ENROLMENT_PENDING").append(',');
        member(json, FIELD_DEADLINE, pending.deadline().toString());
      }
      case AccountKeyStatus.UnderProvisioned underProvisioned -> {
        member(json, FIELD_STATE, "UNDER_PROVISIONED").append(',');
        json.append("\"active\":").append(underProvisioned.active()).append(',');
        json.append("\"minimum\":").append(underProvisioned.minimum()).append(',');
        member(json, FIELD_DEADLINE, underProvisioned.deadline().toString());
      }
      case AccountKeyStatus.EnrolmentOverdue overdue -> {
        // SC004: active 0 - only an enrolment link registers the first key (mayAddKeys false)
        member(json, FIELD_STATE, "ENROLMENT_OVERDUE").append(',');
        json.append("\"active\":").append(overdue.active()).append(',');
        json.append("\"minimum\":").append(overdue.minimum());
      }
    }
    json.append('}');
  }

  /** A removal: the key as it was, the standing afterwards and a started replacement period. */
  static String removal(KeyRemoved removed) {
    StringBuilder json = new StringBuilder("{\"removed\":");
    key(json, removed.removed());
    json.append(",\"").append(FIELD_STANDING).append("\":");
    standing(json, removed.statusAfter());
    if (removed.replacementDeadline().isPresent()) {
      json.append(',');
      member(json, "replacementDeadline", removed.replacementDeadline().orElseThrow().toString());
    }
    json.append(',');
    member(json, FIELD_AT, removed.at().toString());
    json.append('}');
    return json.toString();
  }

  /** Runs a service call; empty when it threw (logged by class name only). */
  private <T> Optional<T> guarded(Supplier<T> call) {
    try {
      return Optional.ofNullable(call.get());
    } catch (RuntimeException serviceFailure) {
      logger().warn("webauthn/unavailable: a self-service call failed ({})",
          serviceFailure.getClass().getName());
      return Optional.empty();
    }
  }
}
