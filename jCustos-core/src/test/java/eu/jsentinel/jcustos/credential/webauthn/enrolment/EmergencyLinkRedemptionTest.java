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
package eu.jsentinel.jcustos.credential.webauthn.enrolment;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.EmergencyAccessRedeemed;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.recovery.DefaultRecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S12, core (00.86.00; Architecture-WebAuthn 8.2): an emergency enrolment link revokes every
 * key, session and token of its account when it is redeemed, every redemption and every refusal
 * is audited at level Alarm, and the link is refused before it is consumed when the redemption
 * cannot revoke keys or sessions. Real stores, real counters, real password hashing, no mocks.
 */
@DisplayName("S12 - EnrolmentLinkRedemption with emergency links")
class EmergencyLinkRedemptionTest {

  static final String RP_ID = "login.example.com";
  static final Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  static final TenantId TENANT = TenantId.DEFAULT;
  static final SubjectId ADMIN = SubjectId.of("admin");
  static final SubjectId OTHER_ADMIN = SubjectId.of("other-admin");
  static final UUID NITROKEY = UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a");
  static final String SESSION = "http-session-1";
  static final String PASSWORD = "correct horse battery staple";

  final CredentialTestKit kit = new CredentialTestKit();
  final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(T0);
  final CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
  final Set<SubjectId> locked = ConcurrentHashMap.newKeySet();
  final SignInPathPolicies paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
      .signInGate((tenant, subject) -> !locked.contains(subject))
      .clock(clock).auditService(audit).build();
  final InMemorySecurityKeyAccountStateStore accountStates =
      new InMemorySecurityKeyAccountStateStore();
  final InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
  final EnrolmentLinkStore links = new EnrolmentLinkStore(EnrolmentLinkStore.service(
      new InMemorySingleUseTokenStore<>(), new TokenDigestService(), clock));
  final List<String> changes = new ArrayList<>();
  final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  final StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
      AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), audit, clock);
  final DefaultRecoveryCodeService recoveryCodes = new DefaultRecoveryCodeService(
      new InMemorySingleUseTokenStore<>(), kit.hashing, (tenant, subject) -> Result.success(true),
      stepUp, SignInPathPolicies.of(new InMemoryLoginAttemptPolicy()))
      .withClock(clock).withAudit(audit);
  final EnrolmentLinkRedemption unconfigured = new EnrolmentLinkRedemption(links, paths,
      accountStates, EnrolmentPasswordCheck.over(kit.credentials, kit.hashing, SubjectId::value),
      RP_ID)
      .withClock(clock)
      .withAudit(audit);
  final EnrolmentLinkRedemption withoutRevocation = unconfigured
      .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause))
      .withStepUp(stepUp)
      .withRecoveryCodes(recoveryCodes);
  final EnrolmentLinkRedemption withoutListener = unconfigured
      .withEmergencyRevocation(EmergencyKeyRevocation.over(keys))
      .withStepUp(stepUp)
      .withRecoveryCodes(recoveryCodes);
  final EnrolmentLinkRedemption redemption =
      withoutRevocation.withEmergencyRevocation(EmergencyKeyRevocation.over(keys));

  private int keyCounter;

  WebAuthnCredentialRecord hardwareKey(SubjectId subject) {
    int number = ++keyCounter;
    byte[] id = (subject.value() + "-credential-" + number).getBytes(StandardCharsets.US_ASCII);
    byte[] publicKey = new byte[77];
    Arrays.fill(publicKey, (byte) number);
    WebAuthnCredentialRecord key = new WebAuthnCredentialRecord(TENANT, subject, RP_ID,
        new CredentialId(id), UserHandle.random(new SecureRandom()), publicKey, 0,
        Optional.of(NITROKEY), Set.of(KeyTransport.USB), "packed",
        AttestationTrust.TRUSTED_ANCHOR, Optional.of(true), true, false, false,
        "key " + number, KeyStatus.ACTIVE, clock.instant(), Optional.empty(), 0L);
    return keys.add(key).getOrThrow();
  }

  SecretValue emergencyLink(SubjectId subject) {
    return links.issue(TENANT, subject, RP_ID, EnrolmentLinkPurpose.EMERGENCY, Optional.empty(),
        EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL).getOrThrow().token();
  }

  Result<RedeemedEnrolment, EnrolmentRedemptionError> redeem(EnrolmentLinkRedemption by,
                                                             SecretValue link) {
    return redeem(by, link, null);
  }

  Result<RedeemedEnrolment, EnrolmentRedemptionError> redeem(EnrolmentLinkRedemption by,
                                                             SecretValue link, String password) {
    return by.redeem(TENANT, link, Optional.ofNullable(password).map(SecretValue::ofString),
        "203.0.113.7", SESSION);
  }

  List<EmergencyAccessRejected.Reason> emergencyRefusals() {
    return audited(EmergencyAccessRejected.class).stream().map(EmergencyAccessRejected::reason)
        .toList();
  }

  <E extends AuditEvent> List<E> audited(Class<E> type) {
    return audit.events.stream().filter(type::isInstance).map(type::cast).toList();
  }

  static <T> EnrolmentRedemptionError failure(Result<T, EnrolmentRedemptionError> result) {
    if (result instanceof Result.Failure<T, EnrolmentRedemptionError> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a failure, got " + result.getOrThrow());
  }

  @Test
  @DisplayName("redeeming revokes every key of the account, audits Alarm and revokes sessions")
  void redeemRevokesKeys() {
    hardwareKey(ADMIN);
    hardwareKey(ADMIN);
    WebAuthnCredentialRecord othersKey = hardwareKey(OTHER_ADMIN);
    SecretValue link = emergencyLink(ADMIN);

    RedeemedEnrolment redeemed = redeem(redemption, link).getOrThrow();

    assertEquals(ADMIN, redeemed.subject());
    assertEquals(EnrolmentLinkPurpose.EMERGENCY, redeemed.link().reason());
    assertEquals(SingleUseState.CONSUMED, redeemed.link().state());
    assertEquals(List.of(), keys.listFor(TENANT, ADMIN, RP_ID), "no old key survives");
    assertEquals(List.of(othersKey.credentialId()), keys.listFor(TENANT, OTHER_ADMIN, RP_ID)
        .stream().map(WebAuthnCredentialRecord::credentialId).toList());
    EmergencyAccessRedeemed alarm = audited(EmergencyAccessRedeemed.class).getFirst();
    assertEquals("admin", alarm.subjectId());
    assertEquals(2, alarm.revokedKeys());
    assertEquals(redeemed.link().lookupKey(), alarm.selector());
    assertEquals(SessionRef.of(SESSION), alarm.sessionRef());
    assertEquals(1, audited(EnrolmentLinkRedeemed.class).size());
    assertEquals(List.of("admin:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET), changes);
  }

  @Test
  @DisplayName("a replayed and an expired emergency link are audited as EmergencyAccessRejected")
  void refusalsAreAlarms() {
    SecretValue used = emergencyLink(ADMIN);
    redeem(redemption, used).getOrThrow();
    assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redeem(redemption, used)));
    assertEquals(EmergencyAccessRejected.Reason.LINK_ALREADY_USED,
        audited(EmergencyAccessRejected.class).getLast().reason());

    SecretValue late = emergencyLink(OTHER_ADMIN);
    clock.advance(EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL);
    assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redeem(redemption, late)));
    EmergencyAccessRejected expired = audited(EmergencyAccessRejected.class).getLast();
    assertEquals(EmergencyAccessRejected.Reason.LINK_EXPIRED, expired.reason());
    assertEquals("other-admin", expired.subjectId());
  }

  @Test
  @DisplayName("without a revocation an emergency link is refused and stays open")
  void withoutRevocation_failsClosed() {
    hardwareKey(ADMIN);
    SecretValue link = emergencyLink(ADMIN);
    assertFalse(withoutRevocation.redeemsEmergencyLinks());
    assertTrue(redemption.redeemsEmergencyLinks());

    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class,
        failure(withoutRevocation.inspect(TENANT, link, SESSION)));
    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class,
        failure(redeem(withoutRevocation, link)));

    assertEquals(1, keys.listFor(TENANT, ADMIN, RP_ID).size());
    assertEquals(1, links.openFor(TENANT, ADMIN).size(), "the link was not consumed");
    assertEquals(List.of(), audited(EnrolmentLinkRedeemed.class));
    assertEquals(List.of(), changes);
    assertEquals(List.of(EmergencyAccessRejected.Reason.UNAVAILABLE,
        EmergencyAccessRejected.Reason.UNAVAILABLE), emergencyRefusals(), "audited as Alarm");
    assertEquals("admin", audited(EmergencyAccessRejected.class).getFirst().subjectId());
  }

  @Test
  @DisplayName("without a change listener an emergency link is refused, audited and stays open")
  void withoutListener_failsClosed() {
    hardwareKey(ADMIN);
    SecretValue link = emergencyLink(ADMIN);
    assertFalse(withoutListener.redeemsEmergencyLinks(),
        "a redemption that cannot end the sessions redeems no emergency link");

    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class,
        failure(redeem(withoutListener, link)));

    assertEquals(1, keys.listFor(TENANT, ADMIN, RP_ID).size(), "no key was revoked");
    assertEquals(1, links.openFor(TENANT, ADMIN).size(), "the link was not consumed");
    assertEquals(List.of(EmergencyAccessRejected.Reason.UNAVAILABLE), emergencyRefusals());
    redeem(redemption, link).getOrThrow();
  }

  @Test
  @DisplayName("a failing change listener after consumption admits no registration and is audited")
  void failingListener_failsClosed() {
    hardwareKey(ADMIN);
    SecretValue link = emergencyLink(ADMIN);
    EnrolmentLinkRedemption failing = redemption.withChangeListener((username, cause, at) -> {
      throw new IllegalStateException("session store down");
    });

    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class, failure(redeem(failing, link)));

    assertEquals(List.of(), audited(EnrolmentLinkRedeemed.class));
    assertEquals(List.of(), audited(EmergencyAccessRedeemed.class));
    assertEquals(List.of(EmergencyAccessRejected.Reason.UNAVAILABLE), emergencyRefusals());
    assertEquals(List.of(), keys.listFor(TENANT, ADMIN, RP_ID), "the keys were revoked first");
  }

  @Test
  @DisplayName("a wrong or missing password with an emergency link is an Alarm; the link stays open")
  void passwordRefusalsAreAlarms() {
    kit.register("admin", PASSWORD, CredentialStatus.ACTIVE);
    SecretValue link = emergencyLink(ADMIN);

    assertInstanceOf(EnrolmentRedemptionError.Rejected.class,
        failure(redeem(redemption, link, "wrong")));
    assertInstanceOf(EnrolmentRedemptionError.PasswordRequired.class,
        failure(redeem(redemption, link, null)));

    assertEquals(List.of(EmergencyAccessRejected.Reason.PASSWORD_INVALID,
        EmergencyAccessRejected.Reason.PASSWORD_INVALID), emergencyRefusals());
    EmergencyAccessRejected rejected = audited(EmergencyAccessRejected.class).getFirst();
    assertEquals("admin", rejected.subjectId());
    assertEquals(SessionRef.of(SESSION), rejected.sessionRef());
    assertEquals(EnrolmentLinkRejected.Reason.PASSWORD_MISMATCH,
        audited(EnrolmentLinkRejected.class).getFirst().reason(), "the S6 record stays");
    assertEquals(1, links.openFor(TENANT, ADMIN).size());
    redeem(redemption, link, PASSWORD).getOrThrow();
  }

  @Test
  @DisplayName("a throttled path and a refused account are Alarms as well")
  void throttledAndRefusedAreAlarms() {
    kit.register("admin", PASSWORD, CredentialStatus.ACTIVE);
    SecretValue link = emergencyLink(ADMIN);
    int threshold = LoginAttemptConfiguration.defaults().failureThreshold();
    for (int i = 0; i < threshold; i++) {
      redeem(redemption, link, "wrong-" + i);
    }
    assertInstanceOf(EnrolmentRedemptionError.Throttled.class,
        failure(redeem(redemption, link, PASSWORD)));
    assertEquals(EmergencyAccessRejected.Reason.THROTTLED, emergencyRefusals().getLast());

    SecretValue other = emergencyLink(OTHER_ADMIN);
    locked.add(OTHER_ADMIN);
    assertInstanceOf(EnrolmentRedemptionError.Rejected.class,
        failure(redeem(redemption, other)));
    EmergencyAccessRejected refused = audited(EmergencyAccessRejected.class).getLast();
    assertEquals(EmergencyAccessRejected.Reason.ACCOUNT_REFUSED, refused.reason());
    assertEquals("other-admin", refused.subjectId());
    assertEquals(1, links.openFor(TENANT, OTHER_ADMIN).size());
  }

  @Test
  @DisplayName("an emergency link replaced by a newer one is audited as LINK_RETIRED")
  void retiredIsAlarm() {
    SecretValue first = emergencyLink(ADMIN);
    emergencyLink(ADMIN);
    assertInstanceOf(EnrolmentRedemptionError.Rejected.class, failure(redeem(redemption, first)));
    assertEquals(List.of(EmergencyAccessRejected.Reason.LINK_RETIRED), emergencyRefusals());
  }

  @Test
  @DisplayName("refusals of an administrative-reset link raise no emergency Alarm")
  void adminResetRefusalsAreNoAlarms() {
    kit.register("admin", PASSWORD, CredentialStatus.ACTIVE);
    SecretValue link = links.issue(TENANT, ADMIN, RP_ID, EnrolmentLinkPurpose.ADMIN_RESET,
        Optional.of(OTHER_ADMIN), Duration.ofHours(24)).getOrThrow().token();
    failure(redeem(unconfigured, link, "wrong"));
    failure(redeem(unconfigured, link, null));
    assertEquals(List.of(), emergencyRefusals());
  }

  @Test
  @DisplayName("links of an administrative reset need no revocation and revoke no keys")
  void adminResetUnaffected() {
    hardwareKey(ADMIN);
    SecretValue link = links.issue(TENANT, ADMIN, RP_ID, EnrolmentLinkPurpose.ADMIN_RESET,
        Optional.of(OTHER_ADMIN), Duration.ofHours(24)).getOrThrow().token();
    redeem(withoutRevocation, link).getOrThrow();
    assertEquals(1, keys.listFor(TENANT, ADMIN, RP_ID).size());
    assertEquals(List.of(), audited(EmergencyAccessRedeemed.class));
  }

  @Test
  @DisplayName("a failing revocation admits no registration and audits no redemption")
  void failingRevocation_failsClosed() {
    hardwareKey(ADMIN);
    SecretValue link = emergencyLink(ADMIN);
    EnrolmentLinkRedemption failing = withoutRevocation.withEmergencyRevocation(
        (tenant, subject, rpId) -> Result.failure("key store unavailable"));

    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class, failure(redeem(failing, link)));
    assertEquals(List.of(), audited(EmergencyAccessRedeemed.class));
    assertEquals(List.of(), audited(EnrolmentLinkRedeemed.class));
    assertEquals(List.of(), changes);
    assertEquals(1, keys.listFor(TENANT, ADMIN, RP_ID).size());
    assertEquals(List.of(EmergencyAccessRejected.Reason.UNAVAILABLE), emergencyRefusals(),
        "a link used up without a redemption is an Alarm");

    EnrolmentLinkRedemption throwing = withoutRevocation.withEmergencyRevocation(
        (tenant, subject, rpId) -> {
          throw new IllegalStateException("boom");
        });
    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class,
        failure(redeem(throwing, emergencyLink(ADMIN))));
    EnrolmentLinkRedemption negative = withoutRevocation.withEmergencyRevocation(
        (tenant, subject, rpId) -> Result.success(-1));
    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class,
        failure(redeem(negative, emergencyLink(ADMIN))));
  }

  @Test
  @DisplayName("the link record of an emergency names no issuing account")
  void issuedByHost() {
    emergencyLink(ADMIN);
    EnrolmentLinkRecord record = links.openFor(TENANT, ADMIN).getFirst();
    assertEquals(Optional.empty(), record.issuedBy());
    assertTrue(record.toString().contains("issuedBy=host"));
    assertEquals(T0.plus(Duration.ofMinutes(30)), record.expiresAt());
  }

  @Test
  @DisplayName("SC002: an emergency link of beta ends the sessions of admin@beta, not of the default "
      + "tenant's admin")
  void emergencyLinkOfAnotherTenant_revokesInThatTenant() {
    TenantId beta = TenantId.of("beta");
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    EnrolmentLinkRedemption shared = unconfigured
        .withChangeListener(RevokingCredentialChangeListener.builder().versionStore(versions)
            .failClosed().build())
        .withEmergencyRevocation(EmergencyKeyRevocation.over(keys))
        .withStepUp(stepUp)
        .withoutRecoveryCodes();
    SecretValue link = links.issue(beta, ADMIN, RP_ID, EnrolmentLinkPurpose.EMERGENCY,
        Optional.empty(), EnrolmentLinkStore.DEFAULT_EMERGENCY_TTL).getOrThrow().token();

    shared.redeem(beta, link, Optional.empty(), "203.0.113.7", SESSION).getOrThrow();

    assertEquals(new JCustosVersion(1), versions.current(
        new JCustosVersionKey(beta, ADMIN)));
    assertEquals(new JCustosVersion(0), versions.current(
        new JCustosVersionKey(TENANT, ADMIN)));
  }

  // ---------------------------------------------------------------------------------------
  // SC040 (00.87.00): the emergency path ends like the administrative reset of RF01

  static final SessionId ATTACKER_SESSION = new SessionId("attacker-session-S");
  static final SessionId SECOND_SESSION = new SessionId("admin-session-2");

  /** A key proof of {@code session} at the current time, as a sign-in with a key leaves it. */
  void keyProof(SessionId session) {
    assurances.recordProof(session, TENANT, ADMIN,
        AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
  }

  /** Recovery codes of the admin, issued with the fresh proof of a second session. */
  int adminCodes() {
    keyProof(SECOND_SESSION);
    recoveryCodes.regenerate(TENANT, ADMIN, SECOND_SESSION).getOrThrow();
    return recoveryCodes.remaining(TENANT, ADMIN);
  }

  @Test
  @DisplayName("SC040: redeeming an emergency link removes the key proofs and retires the codes")
  void emergencyRedemptionRemovesAssurancesAndCodes() {
    hardwareKey(ADMIN);
    assertTrue(adminCodes() > 0);
    keyProof(ATTACKER_SESSION);
    SecretValue link = emergencyLink(ADMIN);
    clock.advance(Duration.ofMinutes(1));

    redeem(redemption, link).getOrThrow();

    assertEquals(List.of(), keys.listFor(TENANT, ADMIN, RP_ID));
    assertTrue(assurances.find(ATTACKER_SESSION).isEmpty(),
        "no session keeps a proof of a revoked key");
    assertTrue(assurances.find(SECOND_SESSION).isEmpty());
    assertEquals(0, recoveryCodes.remaining(TENANT, ADMIN), "the open codes are retired");
    assertFalse(stepUp.check(ATTACKER_SESSION, TENANT, ADMIN,
            StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE))
        instanceof StepUpCheck.Satisfied, "the proof of 09:00 meets no requirement any more");
    assertEquals(1, audited(EmergencyAccessRedeemed.class).size());
  }

  @Test
  @DisplayName("SC040: an assurance store that cannot remove fails the redemption closed")
  void failingAssuranceRemoval_failsClosed() {
    hardwareKey(ADMIN);
    keyProof(ATTACKER_SESSION);
    StoreBackedStepUpService broken = new StoreBackedStepUpService(failingRemoveAllOf(assurances),
        AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), audit, clock);
    EnrolmentLinkRedemption failing = redemption.withStepUp(broken);

    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class,
        failure(redeem(failing, emergencyLink(ADMIN))));

    assertEquals(List.of(EmergencyAccessRejected.Reason.UNAVAILABLE), emergencyRefusals());
    assertEquals(List.of(), audited(EmergencyAccessRedeemed.class));
    assertEquals(List.of(), audited(EnrolmentLinkRedeemed.class));
    assertEquals(List.of("admin:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET), changes,
        "the removal comes after the sessions were revoked");
  }

  @Test
  @DisplayName("SC040: a failing code retirement fails closed before any key is revoked")
  void failingCodeRetirement_failsClosedBeforeKeys() {
    hardwareKey(ADMIN);
    int codes = adminCodes();
    EnrolmentLinkRedemption failing = redemption.withRecoveryCodes(failingRetireAllOf(recoveryCodes));

    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class,
        failure(redeem(failing, emergencyLink(ADMIN))));

    assertEquals(List.of(EmergencyAccessRejected.Reason.UNAVAILABLE), emergencyRefusals());
    assertEquals(1, keys.listFor(TENANT, ADMIN, RP_ID).size(), "codes before keys");
    assertEquals(codes, recoveryCodes.remaining(TENANT, ADMIN));
    assertEquals(List.of(), changes, "the listener was not reached");
    assertEquals(List.of(), audited(EmergencyAccessRedeemed.class));
  }

  @Test
  @DisplayName("SC040: without the step-up service an emergency link is refused before consumption")
  void withoutStepUp_refusesBeforeConsumption() {
    hardwareKey(ADMIN);
    EnrolmentLinkRedemption incomplete = unconfigured
        .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause))
        .withEmergencyRevocation(EmergencyKeyRevocation.over(keys))
        .withRecoveryCodes(recoveryCodes);
    assertRefusedBeforeConsumption(incomplete);
  }

  @Test
  @DisplayName("SC040: without a decision on recovery codes an emergency link is refused before "
      + "consumption")
  void withoutRecoveryDecision_refusesBeforeConsumption() {
    hardwareKey(ADMIN);
    EnrolmentLinkRedemption incomplete = unconfigured
        .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause))
        .withEmergencyRevocation(EmergencyKeyRevocation.over(keys))
        .withStepUp(stepUp);
    assertRefusedBeforeConsumption(incomplete);
  }

  private void assertRefusedBeforeConsumption(EnrolmentLinkRedemption incomplete) {
    assertFalse(incomplete.redeemsEmergencyLinks());
    SecretValue link = emergencyLink(ADMIN);
    assertInstanceOf(EnrolmentRedemptionError.Unavailable.class,
        failure(redeem(incomplete, link)));
    assertEquals(1, links.openFor(TENANT, ADMIN).size(), "the link was not consumed");
    assertEquals(1, keys.listFor(TENANT, ADMIN, RP_ID).size(), "no key was revoked");
    assertEquals(List.of(), changes);
    assertEquals(List.of(EmergencyAccessRejected.Reason.UNAVAILABLE), emergencyRefusals());
  }

  @Test
  @DisplayName("SC040: the explicit waiver of recovery codes redeems and removes the key proofs")
  void withoutRecoveryCodes_redeems() {
    hardwareKey(ADMIN);
    keyProof(ATTACKER_SESSION);
    EnrolmentLinkRedemption noCodes = unconfigured
        .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause))
        .withEmergencyRevocation(EmergencyKeyRevocation.over(keys))
        .withStepUp(stepUp)
        .withoutRecoveryCodes();
    assertTrue(noCodes.redeemsEmergencyLinks());

    redeem(noCodes, emergencyLink(ADMIN)).getOrThrow();

    assertTrue(assurances.find(ATTACKER_SESSION).isEmpty());
    assertEquals(List.of(), keys.listFor(TENANT, ADMIN, RP_ID));
  }

  /** An assurance store that fails only on {@code removeAllFor} - a JDK dynamic proxy. */
  static AuthenticationAssuranceStore failingRemoveAllOf(AuthenticationAssuranceStore delegate) {
    return failing(AuthenticationAssuranceStore.class, delegate, "removeAllFor");
  }

  /** A recovery-code service that fails only on {@code retireAll} - a JDK dynamic proxy. */
  static RecoveryCodeService failingRetireAllOf(RecoveryCodeService delegate) {
    return failing(RecoveryCodeService.class, delegate, "retireAll");
  }

  static <T> T failing(Class<T> type, T delegate, String failingMethod) {
    return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
        (proxy, method, args) -> {
          if (method.getName().equals(failingMethod)) {
            throw new IllegalStateException("store down");
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        }));
  }
}
