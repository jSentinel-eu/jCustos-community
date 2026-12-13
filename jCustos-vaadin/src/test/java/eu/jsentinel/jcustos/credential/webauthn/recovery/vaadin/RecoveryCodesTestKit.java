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
package eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.recovery.DefaultRecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.IssuedRecoveryCodes;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;

import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The real recovery-code service of the Vaadin tests (S8 of 00.86.00): the in-memory single-use
 * token store, the password pipeline with a cheap PBKDF2 policy, the store-backed step-up
 * service, the sign-in path policies and an eligibility that refuses the accounts in
 * {@link #hardware}. No mocks.
 */
public final class RecoveryCodesTestKit {

  /** The session the kit issues codes for outside a Vaadin request. */
  public static final SessionId KIT_SESSION = SessionId.of(SessionRef.of("kit-session"));

  public final InMemorySingleUseTokenStore<RecoveryCodeRecord> store =
      new InMemorySingleUseTokenStore<>();
  public final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  public final RecordingAuditSink audit = new RecordingAuditSink();
  public final StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
      AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), audit, Clock.systemUTC());
  /** Accounts treated as holding a role with a hardware requirement. */
  public final Set<SubjectId> hardware = ConcurrentHashMap.newKeySet();
  public final SignInPathPolicies paths =
      SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).auditService(audit).build();
  public final DefaultRecoveryCodeService service = new DefaultRecoveryCodeService(store,
      hashing(), (tenant, subject) -> Result.success(!hardware.contains(subject)), stepUp, paths)
      .withAudit(audit);

  /** Records a fresh TOTP proof for {@code subject} in {@code session}. */
  public void freshProof(SessionId session, SubjectId subject) {
    stepUp.recordProof(session, TenantId.DEFAULT, subject,
        AuthenticationProof.totp(Clock.systemUTC().instant())).getOrThrow();
  }

  /** Issues a generation for {@code subject} outside a Vaadin request. */
  public IssuedRecoveryCodes issueFor(SubjectId subject) {
    freshProof(KIT_SESSION, subject);
    return service.regenerate(TenantId.DEFAULT, subject, KIT_SESSION).getOrThrow();
  }

  private static PasswordHashingService hashing() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return PasswordHashingServices.defaults(DefaultPasswordHashPolicy.builder()
            .policyVersion(1)
            .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
            .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
            .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
            .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
            .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
            .build(),
        NoLimitKdfExecutionLimiter.INSTANCE, NoOpPepperService.INSTANCE,
        VerificationCostFloor.of(Duration.ofMillis(1)));
  }
}
