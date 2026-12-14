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
import eu.jsentinel.jcustos.credential.webauthn.account.AccountKeyOverview;
import eu.jsentinel.jcustos.credential.webauthn.account.EnrolmentLink;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyAdministrationError;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyRemoved;
import eu.jsentinel.jcustos.credential.webauthn.account.KeysReset;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdminAction;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdministration;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeySummary;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.session.SessionId;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_AT;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_REASON;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_SUBJECT_ID;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.MESSAGE_TRY_AGAIN_LATER;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.PARAM_USER;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.invalid;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.json;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.member;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.problem;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.problemWithChallenge;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.stepUpChallenge;

/**
 * The administration endpoints of {@link WebAuthnRestHandler} (00.86.00, S10b;
 * Architecture-WebAuthn 4.5, 5.6, 5.8, 7.2): the keys of an account, the removal of one key,
 * the reset of all keys with an enrolment link, and an enrolment link on its own. The handler
 * has passed the application's authorisation filter (permission
 * {@value SecurityKeyAdministration#PERMISSION}) before any method here runs.
 *
 * <p>The account is the query parameter {@value WebAuthnRestHandler#PARAM_USER} (its subject
 * id), once and in the handler's tenant; the administrator is the subject of the session, the
 * administrator's session the one whose assurance holds the fresh proof. Four-eyes rule, fresh
 * proof, reason, last key and audit are those of {@link SecurityKeyAdministration}.</p>
 */
final class AdministrationEndpoints implements HasLogger {

  /** The longest subject id read from {@value WebAuthnRestHandler#PARAM_USER}: {@value}. */
  static final int MAX_USER_LENGTH = 256;
  /** JSON member: the enrolment link an administrative answer carries. */
  private static final String FIELD_ENROLMENT_LINK = "enrolmentLink";

  private final SecurityKeyAdministration administration;
  private final TenantId tenant;

  AdministrationEndpoints(SecurityKeyAdministration administration, TenantId tenant) {
    this.administration = administration;
    this.tenant = tenant;
  }

  void overview(RestRequest request, RestResponse response) {
    Optional<SubjectId> account = accountOf(request, response);
    if (account.isEmpty()) {
      return;
    }
    Optional<Result<AccountKeyOverview, KeyAdministrationError>> overview =
        guarded(() -> administration.overview(tenant, account.get()));
    if (overview.isEmpty()) {
      administrationProblem(response, new KeyAdministrationError.Unavailable());
      return;
    }
    if (overview.get() instanceof Result.Failure<AccountKeyOverview, KeyAdministrationError> no) {
      administrationProblem(response, no.error());
      return;
    }
    AccountKeyOverview shown = overview.get().getOrThrow();
    StringBuilder json = new StringBuilder("{");
    member(json, FIELD_SUBJECT_ID, shown.subject().value()).append(',');
    AccountEndpoints.keys(json, shown.keys());
    if (shown.enrolmentLinkExpiresAt().isPresent()) {
      json.append(',');
      member(json, "enrolmentLinkExpiresAt",
          shown.enrolmentLinkExpiresAt().orElseThrow().toString());
    }
    json.append('}');
    json(response, HttpStatus.OK, json.toString());
  }

  void remove(RestRequest request, RestResponse response, Map<String, Object> body,
              JCustosSubject administrator, SessionId session, String ref) {
    Optional<SubjectId> account = accountOf(request, response);
    if (account.isEmpty()) {
      return;
    }
    Optional<SecurityKeyAdminAction> action = actionOf(response, body, administrator, session);
    if (action.isEmpty()) {
      return;
    }
    Optional<SecurityKeySummary> key = keyOf(response, account.get(), ref);
    if (key.isEmpty()) {
      return;
    }
    Optional<Result<KeyRemoved, KeyAdministrationError>> removed = guarded(() ->
        administration.removeKey(tenant, account.get(), key.get().credentialId(), action.get()));
    if (removed.isEmpty()) {
      administrationProblem(response, new KeyAdministrationError.Unavailable());
      return;
    }
    if (removed.get() instanceof Result.Failure<KeyRemoved, KeyAdministrationError> refused) {
      administrationProblem(response, refused.error());
      return;
    }
    json(response, HttpStatus.OK, AccountEndpoints.removal(removed.get().getOrThrow()));
  }

  void reset(RestRequest request, RestResponse response, Map<String, Object> body,
             JCustosSubject administrator, SessionId session) {
    Optional<SubjectId> account = accountOf(request, response);
    if (account.isEmpty()) {
      return;
    }
    Optional<SecurityKeyAdminAction> action = actionOf(response, body, administrator, session);
    if (action.isEmpty()) {
      return;
    }
    Optional<Result<KeysReset, KeyAdministrationError>> reset =
        guarded(() -> administration.resetKeys(tenant, account.get(), action.get()));
    if (reset.isEmpty()) {
      administrationProblem(response, new KeyAdministrationError.Unavailable());
      return;
    }
    if (reset.get() instanceof Result.Failure<KeysReset, KeyAdministrationError> refused) {
      administrationProblem(response, refused.error());
      return;
    }
    KeysReset done = reset.get().getOrThrow();
    try {
      StringBuilder json = new StringBuilder("{");
      member(json, FIELD_SUBJECT_ID, done.subject().value()).append(',');
      json.append("\"removedKeys\":").append(done.removedKeys()).append(',');
      json.append("\"retiredRecoveryCodes\":").append(done.retiredRecoveryCodes()).append(',');
      member(json, FIELD_AT, done.at().toString()).append(',');
      json.append('"').append(FIELD_ENROLMENT_LINK).append("\":");
      link(json, done.link());
      json.append('}');
      json(response, HttpStatus.OK, json.toString());
    } finally {
      // shown once (Architecture 5.8 step 3): the handler keeps no copy
      done.link().destroy();
    }
  }

  void enrolmentLink(RestRequest request, RestResponse response, Map<String, Object> body,
                     JCustosSubject administrator, SessionId session) {
    Optional<SubjectId> account = accountOf(request, response);
    if (account.isEmpty()) {
      return;
    }
    Optional<SecurityKeyAdminAction> action = actionOf(response, body, administrator, session);
    if (action.isEmpty()) {
      return;
    }
    Optional<Result<EnrolmentLink, KeyAdministrationError>> issued =
        guarded(() -> administration.issueEnrolmentLink(tenant, account.get(), action.get()));
    if (issued.isEmpty()) {
      administrationProblem(response, new KeyAdministrationError.Unavailable());
      return;
    }
    if (issued.get() instanceof Result.Failure<EnrolmentLink, KeyAdministrationError> refused) {
      administrationProblem(response, refused.error());
      return;
    }
    EnrolmentLink link = issued.get().getOrThrow();
    try {
      StringBuilder json = new StringBuilder("{");
      member(json, FIELD_SUBJECT_ID, account.get().value()).append(',');
      json.append('"').append(FIELD_ENROLMENT_LINK).append("\":");
      link(json, link);
      json.append('}');
      json(response, HttpStatus.CREATED, json.toString());
    } finally {
      link.destroy();
    }
  }

  // ---------------------------------------------------------------------------------------
  // request members

  /** The account of {@value WebAuthnRestHandler#PARAM_USER}; answers {@code 400} otherwise. */
  private static Optional<SubjectId> accountOf(RestRequest request, RestResponse response) {
    Map<String, List<String>> parameters = request.queryParameterValues();
    List<String> values = parameters == null ? null : parameters.get(PARAM_USER);
    if (values == null || values.size() != 1) {
      invalid(response, "the query parameter " + PARAM_USER + " is required once");
      return Optional.empty();
    }
    String user = values.getFirst();
    if (user == null || user.isBlank() || user.length() > MAX_USER_LENGTH
        || user.chars().anyMatch(Character::isISOControl)) {
      invalid(response, PARAM_USER + " must have 1 to " + MAX_USER_LENGTH
          + " characters and no control characters");
      return Optional.empty();
    }
    return Optional.of(SubjectId.of(user));
  }

  /** Administrator, reason and session of a change; answers {@code 400} for a bad reason. */
  private Optional<SecurityKeyAdminAction> actionOf(RestResponse response, Map<String, Object> body,
                                                    JCustosSubject administrator,
                                                    SessionId session) {
    if (!(body.get(FIELD_REASON) instanceof String reason)) {
      invalid(response, FIELD_REASON + " is required as a string");
      return Optional.empty();
    }
    try {
      // the step-up endpoints record the fresh proof under the session key of the session
      return Optional.of(new SecurityKeyAdminAction(tenant,
          SubjectId.of(administrator.subjectId()), reason,
          RestAuthenticationAssurance.sessionKey(session)));
    } catch (IllegalArgumentException badReason) {
      invalid(response, FIELD_REASON + " must have 1 to "
          + SecurityKeyAdminAction.MAX_REASON_LENGTH + " characters and no control characters");
      return Optional.empty();
    }
  }

  /** The key of the account that {@code ref} names; answers {@code 404} otherwise. */
  private Optional<SecurityKeySummary> keyOf(RestResponse response, SubjectId account,
                                             String ref) {
    if (!AccountEndpoints.wellFormedRef(ref)) {
      administrationProblem(response, new KeyAdministrationError.KeyNotFound());
      return Optional.empty();
    }
    Optional<Result<AccountKeyOverview, KeyAdministrationError>> overview =
        guarded(() -> administration.overview(tenant, account));
    if (overview.isEmpty()) {
      administrationProblem(response, new KeyAdministrationError.Unavailable());
      return Optional.empty();
    }
    if (overview.get() instanceof Result.Failure<AccountKeyOverview, KeyAdministrationError> no) {
      administrationProblem(response, no.error());
      return Optional.empty();
    }
    Optional<SecurityKeySummary> found =
        AccountEndpoints.byRef(overview.get().getOrThrow().keys().keys(), ref);
    if (found.isEmpty()) {
      administrationProblem(response, new KeyAdministrationError.KeyNotFound());
    }
    return found;
  }

  // ---------------------------------------------------------------------------------------
  // answers

  private static void link(StringBuilder json, EnrolmentLink link) {
    json.append('{');
    char[] token = link.token().asChars();
    try {
      member(json, WebAuthnRestHandler.FIELD_TOKEN, new String(token)).append(',');
    } finally {
      Arrays.fill(token, '\0');
    }
    member(json, WebAuthnRestHandler.FIELD_EXPIRES_AT, link.expiresAt().toString());
    json.append('}');
  }

  private static void administrationProblem(RestResponse response, KeyAdministrationError error) {
    switch (error) {
      case KeyAdministrationError.SelfActionRefused self -> problem(response,
          HttpStatus.FORBIDDEN, self.code(),
          "the own keys are changed by another administrator");
      case KeyAdministrationError.FreshProofRequired fresh -> problemWithChallenge(response,
          HttpStatus.UNAUTHORIZED, fresh.code(), "confirm the session with a security key",
          stepUpChallenge(fresh.requirement().stepUpMethod()));
      case KeyAdministrationError.KeyNotFound notFound -> problem(response, HttpStatus.NOT_FOUND,
          notFound.code(), "the account holds no such key");
      // Architecture 5.6: the last key of a requirement goes only with all others (reset)
      case KeyAdministrationError.LastRequiredKey lastRequired -> problem(response,
          HttpStatus.CONFLICT, lastRequired.code(),
          "the last key that meets the requirement is removed only by a reset");
      case KeyAdministrationError.LastPasswordlessKey lastPasswordless -> problem(response,
          HttpStatus.CONFLICT, lastPasswordless.code(),
          "the last key of an account without password sign-in is removed only by a reset");
      case KeyAdministrationError.UnknownAccount unknown -> problem(response,
          HttpStatus.NOT_FOUND, unknown.code(), "no such account");
      case KeyAdministrationError.Unavailable unavailable -> problem(response,
          HttpStatus.SERVICE_UNAVAILABLE, unavailable.code(), MESSAGE_TRY_AGAIN_LATER);
    }
  }

  /** Runs a service call; empty when it threw (logged by class name only). */
  private <T> Optional<T> guarded(Supplier<T> call) {
    try {
      return Optional.ofNullable(call.get());
    } catch (RuntimeException serviceFailure) {
      logger().warn("{}: an administration call failed ({})", KeyAdministrationError.UNAVAILABLE,
          serviceFailure.getClass().getName());
      return Optional.empty();
    }
  }
}
