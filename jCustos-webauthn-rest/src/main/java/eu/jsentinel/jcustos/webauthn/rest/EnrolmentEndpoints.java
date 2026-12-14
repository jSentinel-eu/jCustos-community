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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import eu.jsentinel.jcustos.credential.webauthn.account.AccountKeys;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyChangeError;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkRedemption;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentRedemptionError;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.RedeemedEnrolment;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.rest.RestClientAddress;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;

import java.util.Map;
import java.util.Optional;

import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_CREATED_AT;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_CREDENTIAL_ID;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_DEVICE_BOUND;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_DISPLAY_NAME;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_ENROLMENT_TOKEN;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_LABEL;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_PASSWORD;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_SUBJECT_ID;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_TOKEN;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.FIELD_USER_VERIFIED;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.MESSAGE_TRY_AGAIN_LATER;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.invalid;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.json;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.member;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.problem;
import static eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler.throttled;

/**
 * The enrolment endpoints of {@link WebAuthnRestHandler} (00.86.00, S10b; Architecture-WebAuthn
 * 5.8 step 4, open point 10): the holder of an enrolment link redeems it - with the account's
 * password when the account has one - and registers the keys the account's rule demands with
 * the enrolment token the redemption answers. The token opens these registrations of kind
 * {@code ENROLMENT} and nothing else: no session is bound, no token pair is issued, and once the
 * keys are registered the holder signs in as usual.
 *
 * <p>Every refused link is one answer ({@link EnrolmentRedemptionError#REJECTED}, {@code 403}),
 * the precise reason is in the audit trail of the redemption (CWE-203). The redemption runs on
 * the enrolment-link path with its own counter and the sign-in gate.</p>
 */
final class EnrolmentEndpoints implements HasLogger {

  /** Scope of the registration bindings of an enrolment token. */
  static final String SCOPE_ENROLMENT = "rest|enrolment";

  /** The longest link token read: {@value} characters. */
  static final int MAX_LINK_TOKEN_LENGTH = 512;

  /** The longest password read with a link: {@value} characters. */
  static final int MAX_PASSWORD_LENGTH = 4096;

  /** JSON member of a redemption: how many keys the account needs at least. */
  static final String FIELD_KEYS_NEEDED = "keysNeeded";

  /** JSON member of a registration: how many keys the account still needs. */
  static final String FIELD_KEYS_STILL_NEEDED = "keysStillNeeded";

  private final WebAuthnCeremonyService ceremonies;
  private final EnrolmentLinkRedemption redemption;
  private final SecurityKeyAccountService accounts;
  private final TenantId tenant;
  private final String origin;
  private final EnrolmentSessions sessions;

  EnrolmentEndpoints(WebAuthnCeremonyService ceremonies, EnrolmentLinkRedemption redemption,
                     SecurityKeyAccountService accounts, TenantId tenant, String origin,
                     EnrolmentSessions sessions) {
    this.ceremonies = ceremonies;
    this.redemption = redemption;
    this.accounts = accounts;
    this.tenant = tenant;
    this.origin = origin;
    this.sessions = sessions;
  }

  // ---------------------------------------------------------------------------------------
  // redemption

  void redeem(RestRequest request, RestResponse response, Map<String, Object> body) {
    if (!(body.get(FIELD_TOKEN) instanceof String token) || token.isBlank()
        || token.length() > MAX_LINK_TOKEN_LENGTH) {
      invalid(response, FIELD_TOKEN + " is required, at most " + MAX_LINK_TOKEN_LENGTH
          + " characters");
      return;
    }
    Object typed = body.get(FIELD_PASSWORD);
    if (typed != null && (!(typed instanceof String text) || text.length() > MAX_PASSWORD_LENGTH)) {
      invalid(response, FIELD_PASSWORD + " is a string of at most " + MAX_PASSWORD_LENGTH
          + " characters");
      return;
    }
    // reserve first: a full map must not consume a link it cannot serve
    Optional<String> reservation = sessions.reserve();
    if (reservation.isEmpty()) {
      logger().warn("{}: no enrolment session is free", EnrolmentRedemptionError.UNAVAILABLE);
      enrolmentProblem(response, new EnrolmentRedemptionError.Unavailable());
      return;
    }
    SecretValue presented = SecretValue.ofString(token);
    Optional<SecretValue> password = typed == null || ((String) typed).isEmpty()
        ? Optional.empty()
        : Optional.of(SecretValue.ofString((String) typed));
    Result<RedeemedEnrolment, EnrolmentRedemptionError> outcome;
    try {
      outcome = redemption.redeem(tenant, presented, password,
          RestClientAddress.resolve(request).orElse(null), null);
    } catch (RuntimeException serviceFailure) {
      logger().warn("{}: the enrolment link could not be redeemed ({})",
          EnrolmentRedemptionError.UNAVAILABLE, serviceFailure.getClass().getName());
      outcome = Result.failure(new EnrolmentRedemptionError.Unavailable());
    } finally {
      presented.destroy();
      password.ifPresent(SecretValue::destroy);
    }
    if (outcome instanceof Result.Failure<RedeemedEnrolment, EnrolmentRedemptionError> refused) {
      sessions.release(reservation.get());
      enrolmentProblem(response, refused.error());
      return;
    }
    RedeemedEnrolment redeemed = outcome.getOrThrow();
    if (!redeemed.tenant().equals(tenant)) {
      // never expected: the redemption was asked for this tenant
      logger().error("webauthn/enrolment-tenant-mismatch: a link of another tenant was redeemed");
      sessions.release(reservation.get());
      enrolmentProblem(response, new EnrolmentRedemptionError.Rejected());
      return;
    }
    Optional<EnrolmentSessions.Opened> opened = sessions.activate(reservation.get(), redeemed);
    if (opened.isEmpty()) {
      // the link is consumed; the holder needs a new one (fail closed)
      logger().warn("{}: the enrolment session expired before the redemption ended",
          EnrolmentRedemptionError.UNAVAILABLE);
      enrolmentProblem(response, new EnrolmentRedemptionError.Unavailable());
      return;
    }
    int needed = Math.max(1, stillNeeded(redeemed).orElse(1));
    StringBuilder json = new StringBuilder("{");
    member(json, FIELD_ENROLMENT_TOKEN, opened.get().token()).append(',');
    member(json, FIELD_SUBJECT_ID, redeemed.subject().value()).append(',');
    member(json, WebAuthnRestHandler.FIELD_EXPIRES_AT, opened.get().expiresAt().toString())
        .append(',');
    json.append('"').append(FIELD_KEYS_NEEDED).append("\":").append(needed);
    json.append('}');
    json(response, HttpStatus.OK, json.toString());
  }

  private static void enrolmentProblem(RestResponse response, EnrolmentRedemptionError error) {
    switch (error) {
      case EnrolmentRedemptionError.Rejected rejected -> problem(response, HttpStatus.FORBIDDEN,
          rejected.code(), "the enrolment link was not accepted");
      case EnrolmentRedemptionError.PasswordRequired required -> problem(response,
          HttpStatus.BAD_REQUEST, required.code(),
          "the account's password is required with the link");
      case EnrolmentRedemptionError.Throttled throttled -> throttled(response, throttled.code(),
          throttled.retryAfter());
      case EnrolmentRedemptionError.Unavailable unavailable -> problem(response,
          HttpStatus.SERVICE_UNAVAILABLE, unavailable.code(), MESSAGE_TRY_AGAIN_LATER);
    }
  }

  // ---------------------------------------------------------------------------------------
  // registration

  void registrationOptions(RestRequest request, RestResponse response,
                           Map<String, Object> body) {
    Optional<Session> session = sessionOf(response, body);
    if (session.isEmpty()) {
      return;
    }
    Object requested = body.get(FIELD_DISPLAY_NAME);
    if (requested != null && !(requested instanceof String)) {
      invalid(response, FIELD_DISPLAY_NAME + " is a string");
      return;
    }
    RedeemedEnrolment enrolment = session.get().enrolment();
    String displayName = requested != null ? (String) requested : enrolment.subject().value();
    RegistrationRequest registration;
    try {
      registration = enrolment.registrationRequest(displayName,
          bindingOf(request, session.get().token()));
    } catch (IllegalArgumentException invalidName) {
      invalid(response, FIELD_DISPLAY_NAME + " must have 1 to "
          + RegistrationRequest.MAX_DISPLAY_NAME_LENGTH + " characters and no control characters");
      return;
    }
    Result<CeremonyOptions, CeremonyError> started;
    try {
      started = ceremonies.startRegistration(registration);
    } catch (RuntimeException serviceFailure) {
      logger().warn("webauthn/unavailable: the enrolment registration could not be started ({})",
          serviceFailure.getClass().getName());
      started = Result.failure(new CeremonyError.Unavailable());
    }
    if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> refused) {
      registrationRefused(response, session.get().token(), refused.error());
      return;
    }
    CeremonyOptions options = started.getOrThrow();
    WebAuthnRestHandler.options(response, options.id().value(), options, null);
  }

  void registration(RestRequest request, RestResponse response, Map<String, Object> body) {
    Optional<Session> session = sessionOf(response, body);
    if (session.isEmpty()) {
      return;
    }
    Optional<WebAuthnRestHandler.Answer> answer = WebAuthnRestHandler.answerOf(response, body);
    if (answer.isEmpty()) {
      return;
    }
    Optional<CeremonyId> id = WebAuthnRestHandler.ceremonyIdOf(response, answer.get().handle());
    if (id.isEmpty()) {
      return;
    }
    Result<WebAuthnCredentialRecord, CeremonyError> finished;
    try {
      finished = ceremonies.finishRegistration(id.get(), answer.get().credentialJson(),
          bindingOf(request, session.get().token()));
    } catch (RuntimeException serviceFailure) {
      logger().warn("webauthn/unavailable: the enrolment registration could not be finished ({})",
          serviceFailure.getClass().getName());
      finished = Result.failure(new CeremonyError.Unavailable());
    }
    if (finished instanceof Result.Failure<WebAuthnCredentialRecord, CeremonyError> refused) {
      registrationRefused(response, session.get().token(), refused.error());
      return;
    }
    WebAuthnCredentialRecord key = finished.getOrThrow();
    RedeemedEnrolment enrolment = session.get().enrolment();
    if (!key.subject().equals(enrolment.subject()) || !key.tenant().equals(enrolment.tenant())) {
      // never expected: the ceremony is bound to the link's account; refuse rather than confirm
      logger().error("webauthn/registration-account-mismatch: an enrolment finished for another "
          + "account than the link's");
      registrationRefused(response, session.get().token(), new CeremonyError.BindingMismatch());
      return;
    }
    Optional<Integer> stillNeeded = stillNeeded(enrolment);
    if (stillNeeded.isPresent() && stillNeeded.get() == 0) {
      // the account holds what its rule demands: the enrolment is over
      sessions.close(session.get().token());
    }
    StringBuilder json = new StringBuilder("{");
    member(json, FIELD_CREDENTIAL_ID, key.credentialId().toBase64Url()).append(',');
    member(json, AccountEndpoints.FIELD_KEY_REF, key.credentialId().reference()).append(',');
    member(json, FIELD_LABEL, key.label()).append(',');
    member(json, FIELD_CREATED_AT, key.createdAt().toString()).append(',');
    json.append('"').append(FIELD_DEVICE_BOUND).append("\":");
    json.append(!key.backupEligible()).append(',');
    json.append('"').append(FIELD_USER_VERIFIED).append("\":");
    json.append(key.userVerifiedAtRegistration());
    stillNeeded.ifPresent(count -> json.append(",\"").append(FIELD_KEYS_STILL_NEEDED)
        .append("\":").append(count));
    json.append('}');
    json(response, HttpStatus.CREATED, json.toString());
  }

  private void registrationRefused(RestResponse response, String token, CeremonyError error) {
    logger().info("The enrolment registration was refused: {}", error.code());
    if (error instanceof CeremonyError.EnrolmentLinkRejected) {
      // the link expired or was withdrawn: the token admits nothing any more
      sessions.close(token);
    }
    WebAuthnRestHandler.registrationProblem(response, error);
  }

  /** How many keys the account still needs; empty when the self-service cannot tell. */
  private Optional<Integer> stillNeeded(RedeemedEnrolment enrolment) {
    try {
      Result<AccountKeys, KeyChangeError> keys =
          accounts.myKeys(enrolment.tenant(), enrolment.subject());
      return keys.fold(found -> Optional.of(found.keysStillNeeded()), refused -> {
        logger().warn("The keys of the enrolling account could not be read: {}", refused.code());
        return Optional.empty();
      });
    } catch (RuntimeException serviceFailure) {
      logger().warn("The keys of the enrolling account could not be read: {}",
          serviceFailure.getClass().getName());
      return Optional.empty();
    }
  }

  private record Session(String token, RedeemedEnrolment enrolment) {
    @Override
    public String toString() {
      return "Session[token=***, subject=" + enrolment.subject().value() + "]";
    }
  }

  /** The enrolment session of the request; answers {@code 400} or {@code 403} otherwise. */
  private Optional<Session> sessionOf(RestResponse response, Map<String, Object> body) {
    if (!(body.get(FIELD_ENROLMENT_TOKEN) instanceof String token) || token.isBlank()) {
      invalid(response, FIELD_ENROLMENT_TOKEN + " is required");
      return Optional.empty();
    }
    Optional<RedeemedEnrolment> enrolment = sessions.find(token);
    if (enrolment.isEmpty()) {
      problem(response, HttpStatus.FORBIDDEN, WebAuthnRestHandler.CODE_ENROLMENT_TOKEN_REJECTED,
          "redeem the enrolment link again, or ask for a new one");
      return Optional.empty();
    }
    return Optional.of(new Session(token, enrolment.get()));
  }

  private CeremonyBinding bindingOf(RestRequest request, String token) {
    return new CeremonyBinding(token, origin, RestClientAddress.resolve(request), SCOPE_ENROLMENT);
  }
}
