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
package eu.jsentinel.jcustos.authentication.totp.service;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpGenerator;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.recovery.DefaultRecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Real building blocks of the TOTP service tests: the in-memory credential, enrolment and
 * assurance stores, AES-GCM with a fixed test key, the security-key policy with an optional, a
 * second-factor and a hardware role, in-memory role assignments, the sign-in path policies with
 * the credential-status gate, the in-memory security-key store and the real recovery-code service
 * (the other second factors an account may hold), and an "authenticator app" that reads the
 * Base32 key and computes codes with the real generator. No mocks.
 */
final class TotpFixture {

  static final TenantId TENANT = TenantId.DEFAULT;
  static final SubjectId ALICE = SubjectId.of("alice");
  static final SubjectId BOB = SubjectId.of("bob");
  static final SubjectId CAROL = SubjectId.of("carol");
  static final SubjectId ADMIN = SubjectId.of("admin");
  static final String PASSWORD = "correct horse battery";
  static final String ISSUER = "jCustos Demo";
  static final RoleName EDITOR = new RoleName("editor");
  static final RoleName FINANCE = new RoleName("finance");
  static final RoleName OFFICE = new RoleName("office");
  static final UUID NITROKEY = UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a");
  static final String RP_ID = "login.example.com";

  final CredentialTestKit kit = new CredentialTestKit();
  final InMemoryTotpCredentialStore credentials = new InMemoryTotpCredentialStore();
  final InMemorySingleUseTokenStore<TotpEnrolmentRecord> enrolments =
      new InMemorySingleUseTokenStore<>();
  final AesGcmTotpSecretCipher cipher = cipher("totp-k1", (byte) 0x11);
  final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  final InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
  final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(OFFICE, Set.of(NITROKEY)),
          RoleSecurityKeyRule.requiredSecondFactor(FINANCE),
          RoleSecurityKeyRule.optional(EDITOR))));
  final TotpEligibility eligibility = TotpEligibility.byRoles(evaluator,
      (tenant, subject) -> roles.findRoles(new RoleAssignmentKey(tenant, subject)),
      () -> NoopRoleHierarchy.INSTANCE);
  final StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
      TotpProofMethods.including(AvailableProofMethods.accepted(), credentials, eligibility),
      AssuranceVocabulary.standard(), kit.audit, kit.clock);
  final SignInPathPolicies paths;
  final InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
  final InMemorySingleUseTokenStore<RecoveryCodeRecord> recoveryCodeStore =
      new InMemorySingleUseTokenStore<>();
  final DefaultRecoveryCodeService recoveryCodes;
  final OtherSecondFactors otherFactors;
  /** The security versions the administration's revoking listener raises (SC009). */
  final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();

  TotpFixture() {
    for (SubjectId subject : List.of(ALICE, BOB, CAROL, ADMIN)) {
      kit.register(subject.value(), PASSWORD, CredentialStatus.ACTIVE);
    }
    paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy(
            LoginAttemptConfiguration.defaults(), kit.clock, kit.audit))
        .clock(kit.clock)
        .auditService(kit.audit)
        .signInGate(new CredentialStatusSignInGate(kit.credentials, kit.lifecycle()))
        .build();
    recoveryCodes = new DefaultRecoveryCodeService(recoveryCodeStore, kit.hashing,
        (tenant, subject) -> Result.success(Boolean.TRUE), stepUp, paths)
        .withClock(kit.clock).withAudit(kit.audit);
    otherFactors = OtherSecondFactors.securityKeys(keys, RP_ID)
        .or(OtherSecondFactors.recoveryCodes(recoveryCodes));
    roles.setRoles(new RoleAssignmentKey(TENANT, ALICE), Set.of(EDITOR));
    roles.setRoles(new RoleAssignmentKey(TENANT, BOB), Set.of(FINANCE));
    roles.setRoles(new RoleAssignmentKey(TENANT, CAROL), Set.of(OFFICE));
    roles.setRoles(new RoleAssignmentKey(TENANT, ADMIN), Set.of(EDITOR));
  }

  static AesGcmTotpSecretCipher cipher(String keyId, byte fill) {
    byte[] key = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    Arrays.fill(key, fill);
    return AesGcmTotpSecretCipher.builder().activeKey(keyId, key).build();
  }

  /** The enrolment service as an application wires it: it knows the keys and recovery codes. */
  TotpEnrolmentService enrolment() {
    return new TotpEnrolmentService(credentials, enrolments, cipher, eligibility, stepUp, paths,
        ISSUER).withClock(kit.clock).withAudit(kit.audit).withOtherSecondFactors(otherFactors);
  }

  /** Registers a security key for the subject in the key store and moves it to {@code status}. */
  WebAuthnCredentialRecord addSecurityKey(SubjectId subject, KeyStatus status) {
    byte[] id = ("key-of-" + subject.value()).getBytes(StandardCharsets.US_ASCII);
    byte[] publicKey = new byte[77];
    Arrays.fill(publicKey, (byte) 7);
    WebAuthnCredentialRecord key = new WebAuthnCredentialRecord(TENANT, subject, RP_ID,
        new CredentialId(id), UserHandle.random(new SecureRandom()), publicKey, 0,
        Optional.of(NITROKEY), Set.of(KeyTransport.USB), "packed",
        AttestationTrust.TRUSTED_ANCHOR, Optional.of(true), true, false, false,
        "key of " + subject.value(), KeyStatus.ACTIVE, kit.clock.instant(), Optional.empty(), 0L);
    WebAuthnCredentialRecord added = keys.add(key).getOrThrow();
    return status == KeyStatus.ACTIVE
        ? added
        : keys.update(added, added.withStatus(status)).getOrThrow();
  }

  TotpVerificationService verification() {
    return new TotpVerificationService(credentials, cipher, eligibility, stepUp, paths)
        .withClock(kit.clock).withAudit(kit.audit);
  }

  /**
   * The administration as an application wires it (SC009): a fail-closed
   * {@link RevokingCredentialChangeListener} over {@link #versions}; without one every reset is
   * refused.
   */
  TotpAdministration administration() {
    return new TotpAdministration(credentials, enrolments, stepUp)
        .withClock(kit.clock).withAudit(kit.audit)
        .withChangeListener(RevokingCredentialChangeListener.builder().versionStore(versions)
            .failClosed().build());
  }

  static SessionId session(SubjectId subject) {
    return SessionId.of(SessionRef.of("session-of-" + subject.value()));
  }

  static LoginAttemptContext attempt(SubjectId subject) {
    return new LoginAttemptContext(subject.value(), "198.51.100.7", "sid-" + subject.value(),
        CredentialTestKit.T0);
  }

  /** Records a fresh proof of {@code proof}'s kind in the subject's session. */
  void prove(SubjectId subject, AuthenticationProof proof) {
    assertTrue(stepUp.recordProof(session(subject), TENANT, subject, proof).isSuccess());
  }

  void freshPassword(SubjectId subject) {
    prove(subject, AuthenticationProof.password(kit.clock.instant()));
  }

  void freshTotpProof(SubjectId subject) {
    prove(subject, AuthenticationProof.totp(kit.clock.instant()));
  }

  void advance(Duration step) {
    kit.clock.advance(step);
  }

  /** Moves to the next 30-second step, so the app shows a new code. */
  void nextStep() {
    advance(TotpParameters.DEFAULT_PERIOD);
  }

  <E extends AuditEvent> List<E> events(Class<E> type) {
    return kit.audit.events.stream().filter(type::isInstance).map(type::cast).toList();
  }

  static <T, E> E error(Result<T, E> result) {
    assertTrue(result.isFailure(), "expected a refusal, was " + result);
    return result.fold(ignored -> null, failure -> failure);
  }

  static SecretValue secret(String value) {
    return SecretValue.ofString(value);
  }

  /** The authenticator app: holds the secret it read from the manual key. */
  static final class App {
    private final byte[] secret;
    private final TotpGenerator generator;

    App(TotpEnrolment enrolment) {
      this.secret = base32Decode(new String(enrolment.manualKey().asChars()));
      this.generator = new TotpGenerator(enrolment.parameters());
    }

    String codeAt(Instant instant) {
      return generator.codeAt(secret, instant);
    }

    String codeFor(long step) {
      return generator.codeFor(secret, step);
    }

    long stepAt(Instant instant) {
      return generator.stepAt(instant);
    }
  }

  /** RFC 4648 Base32 without padding, upper case - what an app reads from the manual key. */
  static byte[] base32Decode(String text) {
    String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    byte[] out = new byte[text.length() * 5 / 8];
    int buffer = 0;
    int bits = 0;
    int next = 0;
    for (char c : text.toCharArray()) {
      int value = alphabet.indexOf(c);
      if (value < 0) {
        throw new IllegalArgumentException("not Base32: " + c);
      }
      buffer = (buffer << 5) | value;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out[next++] = (byte) (buffer >>> bits);
      }
    }
    return out;
  }
}
