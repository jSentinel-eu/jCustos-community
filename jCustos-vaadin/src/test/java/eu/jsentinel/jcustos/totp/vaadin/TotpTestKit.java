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
package eu.jsentinel.jcustos.totp.vaadin;

import com.svenruppert.functional.result.Result;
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
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministration;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEligibility;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolment;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentRecord;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService;
import eu.jsentinel.jcustos.authentication.totp.service.TotpProofMethods;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The real TOTP services of the Vaadin tests (T4 of 00.86.00): the in-memory credential and
 * enrolment stores, AES-256-GCM with a fixed test key, the store-backed step-up service over the
 * assurance store the Vaadin session uses, the sign-in path policies, an eligibility that refuses
 * the accounts in {@link #hardware} and keeps the accounts in {@link #required}, and a clock the
 * tests move. {@link App} is the authenticator app: it reads the secret from the scanned
 * {@code otpauth} URI and computes codes with the real generator. No mocks.
 */
public final class TotpTestKit {

  /** The issuer the app shows. */
  public static final String ISSUER = "jCustos Demo";

  /** The clock of every service; starts at a fixed instant in the middle of a time step. */
  public final MutableClock clock = new MutableClock(Instant.parse("2026-12-14T10:00:10Z"));
  public final RecordingAuditSink audit = new RecordingAuditSink();
  public final InMemoryTotpCredentialStore credentials = new InMemoryTotpCredentialStore();
  public final InMemorySingleUseTokenStore<TotpEnrolmentRecord> enrolments =
      new InMemorySingleUseTokenStore<>();
  public final AesGcmTotpSecretCipher cipher = cipher();
  public final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  /** Accounts treated as holding a role with a hardware requirement: TOTP is never accepted. */
  public final Set<SubjectId> hardware = ConcurrentHashMap.newKeySet();
  /** Accounts whose rule needs a second factor: TOTP may not be removed. */
  public final Set<SubjectId> required = ConcurrentHashMap.newKeySet();
  public final TotpEligibility eligibility = new TotpEligibility() {
    @Override
    public Result<Boolean, String> allows(TenantId tenant, SubjectId subject) {
      return Result.success(!hardware.contains(subject));
    }

    @Override
    public Result<Boolean, String> mayRemove(TenantId tenant, SubjectId subject) {
      return Result.success(!required.contains(subject));
    }
  };
  public final StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
      TotpProofMethods.including(AvailableProofMethods.accepted(), credentials, eligibility),
      AssuranceVocabulary.standard(), audit, clock);
  public final SignInPathPolicies paths;
  /** Accounts here count as holding a second factor besides TOTP. */
  public final Set<SubjectId> otherFactorHolders = ConcurrentHashMap.newKeySet();
  public final TotpEnrolmentService enrolment;
  public final TotpVerificationService verification;
  /** The security versions the administration's revoking listener raises (SC009). */
  public final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  /** The listener as the Vaadin guide wires it; without one every reset is refused (SC009). */
  public final RevokingCredentialChangeListener revoking = RevokingCredentialChangeListener
      .builder().versionStore(versions).failClosed().build();
  public final TotpAdministration administration =
      new TotpAdministration(credentials, enrolments, stepUp).withClock(clock).withAudit(audit)
          .withChangeListener(revoking);

  /** The kit with the default limits of the TOTP path: five failures in 15 minutes. */
  public TotpTestKit() {
    this(null);
  }

  /**
   * The kit with other limits of the TOTP path.
   *
   * @param totpLimits the limits of the TOTP path; {@code null} for the defaults
   */
  public TotpTestKit(LoginAttemptLimits totpLimits) {
    SignInPathPolicies.Builder builder = SignInPathPolicies.builder(
            new InMemoryLoginAttemptPolicy(LoginAttemptConfiguration.defaults(), clock, audit))
        .clock(clock)
        .auditService(audit);
    if (totpLimits != null) {
      builder.path(SignInPath.TOTP, new InMemoryLoginAttemptPolicy(totpLimits, clock, audit));
    }
    paths = builder.build();
    enrolment = new TotpEnrolmentService(credentials, enrolments, cipher, eligibility, stepUp,
        paths, ISSUER)
        .withClock(clock)
        .withAudit(audit)
        .withOtherSecondFactors((tenant, subject) ->
            Result.success(otherFactorHolders.contains(subject)));
    verification = new TotpVerificationService(credentials, cipher, eligibility, stepUp, paths)
        .withClock(clock).withAudit(audit);
  }

  private static AesGcmTotpSecretCipher cipher() {
    byte[] key = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    Arrays.fill(key, (byte) 0x2A);
    return AesGcmTotpSecretCipher.builder().activeKey("totp-test-key", key).build();
  }

  /** Records a fresh proof for {@code subject} in {@code session} at the kit's time. */
  public void prove(SessionId session, SubjectId subject, AuthenticationProof proof) {
    stepUp.recordProof(session, TenantId.DEFAULT, subject, proof).getOrThrow();
  }

  /**
   * Enrols {@code subject} outside a Vaadin request and returns the app that holds the secret.
   * The confirming code's step is the last accepted step afterwards.
   */
  public App enrolOutsideTheUi(SubjectId subject) {
    SessionId session = SessionId.of(SessionRef.of("totp-kit-session-" + subject.value()));
    prove(session, subject, AuthenticationProof.password(clock.instant()));
    TotpEnrolment started = enrolment.start(TenantId.DEFAULT, subject, session,
        subject.value()).getOrThrow();
    App app = App.fromOtpauth(new String(started.otpauthUri().asChars()));
    enrolment.confirm(TenantId.DEFAULT, subject,
        LoginAttemptContext.now(subject.value(), null, null),
        started.enrolmentToken(),
        SecretValue.ofString(app.code(clock.instant())))
        .getOrThrow();
    started.destroy();
    return app;
  }

  /** Moves to the next 30-second step, so the app shows a new code. */
  public void nextStep() {
    clock.advance(TotpParameters.DEFAULT_PERIOD);
  }

  /** A code that none of the steps of the window accepts. */
  public String wrongCode(App app) {
    List<String> valid = List.of(app.code(clock.instant().minus(TotpParameters.DEFAULT_PERIOD)),
        app.code(clock.instant()), app.code(clock.instant().plus(TotpParameters.DEFAULT_PERIOD)));
    for (String candidate : List.of("000000", "111111", "222222", "333333")) {
      if (!valid.contains(candidate)) {
        return candidate;
      }
    }
    throw new IllegalStateException("no wrong code found");
  }

  /** The authenticator app: holds the secret it read from the QR code. */
  public static final class App {
    private final byte[] secret;
    private final TotpGenerator generator;

    private App(byte[] secret, TotpParameters parameters) {
      this.secret = secret;
      this.generator = new TotpGenerator(parameters);
    }

    /** Reads an {@code otpauth://totp/...} URI as an app does: secret, digits, period. */
    public static App fromOtpauth(String uri) {
      URI parsed = URI.create(uri);
      if (!"otpauth".equals(parsed.getScheme()) || !"totp".equals(parsed.getHost())) {
        throw new IllegalArgumentException("not an otpauth TOTP URI");
      }
      String secret = null;
      for (String pair : parsed.getRawQuery().split("&")) {
        String[] parts = pair.split("=", 2);
        if (parts[0].equals("secret")) {
          secret = parts[1];
        }
      }
      if (secret == null) {
        throw new IllegalArgumentException("no secret");
      }
      return new App(base32Decode(secret), TotpParameters.DEFAULT);
    }

    public String code(Instant instant) {
      return generator.codeAt(secret, instant);
    }
  }

  /** RFC 4648 Base32 without padding, upper case. */
  public static byte[] base32Decode(String text) {
    String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    String cleaned = text.replace(" ", "");
    byte[] out = new byte[cleaned.length() * 5 / 8];
    int buffer = 0;
    int bits = 0;
    int next = 0;
    for (char c : cleaned.toCharArray()) {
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

  /** A clock the tests move forward. */
  public static final class MutableClock extends Clock {
    private volatile Instant now;

    MutableClock(Instant start) {
      this.now = start;
    }

    public void advance(Duration duration) {
      now = now.plus(duration);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
