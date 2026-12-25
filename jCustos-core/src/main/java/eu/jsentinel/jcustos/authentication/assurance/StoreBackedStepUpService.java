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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Clock;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * {@link StepUpService} over an {@link AuthenticationAssuranceStore} (00.86.00, S5a).
 *
 * <p>{@link #check} reads the session's assurance and applies
 * {@link StepUpRequirement#satisfiedBy}. It answers {@link StepUpCheck.Required} - fail closed -
 * when the session has no assurance, when the stored assurance belongs to another tenant or
 * subject (logged as a warning without the session id, CWE-384, CWE-532), and when the store or
 * the {@link AvailableProofMethods} fail. The methods offered in
 * {@link StepUpCheck.Required#available()} are the requirement's accepted methods that the
 * account can use.
 *
 * <p>{@code StepUpSatisfied} goes to the configured {@link JCustosAuditService}; a failing sink
 * never undoes a recorded proof.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class StoreBackedStepUpService implements StepUpService, HasLogger {

  private final AuthenticationAssuranceStore store;
  private final AvailableProofMethods availableMethods;
  private final AssuranceVocabulary vocabulary;
  private final Supplier<JCustosAuditService> audit;
  private final Clock clock;

  /**
   * A service with the defaults: every accepted method offered
   * ({@link AvailableProofMethods#accepted()}), the standard vocabulary, the registered audit
   * service ({@link JCustosServiceResolver#securityAuditService()}) and the UTC system clock.
   *
   * @param store the assurance store; non-null
   */
  public StoreBackedStepUpService(AuthenticationAssuranceStore store) {
    this(store, AvailableProofMethods.accepted(), AssuranceVocabulary.standard(),
        JCustosServiceResolver::securityAuditService, Clock.systemUTC());
  }

  /**
   * @param store            the assurance store; non-null
   * @param availableMethods the methods each account can use; non-null
   * @param vocabulary       rates the fresh proofs for a minimum level; non-null
   * @param audit            receives {@code StepUpSatisfied}; non-null
   * @param clock            the time of checks and records; non-null
   */
  public StoreBackedStepUpService(AuthenticationAssuranceStore store,
                                  AvailableProofMethods availableMethods,
                                  AssuranceVocabulary vocabulary,
                                  JCustosAuditService audit,
                                  Clock clock) {
    this(store, availableMethods, vocabulary, fixed(audit), clock);
  }

  private StoreBackedStepUpService(AuthenticationAssuranceStore store,
                                   AvailableProofMethods availableMethods,
                                   AssuranceVocabulary vocabulary,
                                   Supplier<JCustosAuditService> audit,
                                   Clock clock) {
    this.store = Objects.requireNonNull(store, "store must not be null");
    this.availableMethods = Objects.requireNonNull(availableMethods,
        "availableMethods must not be null");
    this.vocabulary = Objects.requireNonNull(vocabulary, "vocabulary must not be null");
    this.audit = Objects.requireNonNull(audit, "audit must not be null");
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
  }

  @Override
  public StepUpCheck check(SessionId session, TenantId tenant, SubjectId subject,
                           StepUpRequirement requirement) {
    Objects.requireNonNull(session, "session must not be null");
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(requirement, "requirement must not be null");
    return checkAt(session, tenant, subject, requirement, clock.instant());
  }

  @Override
  public Result<AuthenticationAssurance, AssuranceStoreRefusal> recordProof(SessionId session,
                                                                            TenantId tenant,
                                                                            SubjectId subject,
                                                                            AuthenticationProof proof) {
    Objects.requireNonNull(session, "session must not be null");
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(proof, "proof must not be null");
    return store.recordProof(session, tenant, subject, proof, clock.instant());
  }

  @Override
  public Result<StepUpCheck, AssuranceStoreRefusal> completeStepUp(SessionId session,
                                                                   TenantId tenant,
                                                                   SubjectId subject,
                                                                   AuthenticationProof proof,
                                                                   StepUpRequirement requirement,
                                                                   String route) {
    Objects.requireNonNull(requirement, "requirement must not be null");
    Result<AuthenticationAssurance, AssuranceStoreRefusal> recorded =
        recordProof(session, tenant, subject, proof);
    if (recorded.isFailure()) {
      return Result.failure(recorded.fold(ignored -> null, refusal -> refusal));
    }
    Instant now = clock.instant();
    StepUpCheck check = checkAt(session, tenant, subject, requirement, now);
    if (check instanceof StepUpCheck.Satisfied satisfied) {
      publish(tenant, new StepUpSatisfied(now, subject.value(), route, requirement.stepUpMethod(),
          satisfied.proof().method(), session.value()));
    }
    return Result.success(check);
  }

  @Override
  public int removeAllFor(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    return store.removeAllFor(tenant, subject);
  }

  private StepUpCheck checkAt(SessionId session, TenantId tenant, SubjectId subject,
                              StepUpRequirement requirement, Instant now) {
    Optional<AuthenticationAssurance> assurance;
    try {
      assurance = store.find(session);
    } catch (RuntimeException storeFailure) {
      // fail closed; the class only, the message may name the session (CWE-532)
      logger().warn("Step-up check: the assurance store failed ({}); the step-up is required",
          storeFailure.getClass().getName());
      return required(tenant, subject, requirement);
    }
    if (assurance.isEmpty()) {
      return required(tenant, subject, requirement);
    }
    if (!assurance.get().belongsTo(tenant, subject)) {
      // CWE-384: the assurance of somebody else never counts
      logger().warn("Step-up check: the session's assurance belongs to another subject; "
          + "the step-up is required");
      return required(tenant, subject, requirement);
    }
    return requirement.satisfiedBy(assurance.get(), now, vocabulary)
        .<StepUpCheck>map(StepUpCheck.Satisfied::new)
        .orElseGet(() -> required(tenant, subject, requirement));
  }

  private StepUpCheck.Required required(TenantId tenant, SubjectId subject,
                                        StepUpRequirement requirement) {
    Set<ProofMethod> available = EnumSet.noneOf(ProofMethod.class);
    try {
      Set<ProofMethod> ofAccount = availableMethods.availableFor(tenant, subject);
      if (ofAccount != null) {
        available.addAll(ofAccount);
      }
    } catch (RuntimeException sourceFailure) {
      logger().warn("Step-up check: the available proof methods could not be read ({}); "
          + "no method is offered", sourceFailure.getClass().getName());
      available.clear();
    }
    available.retainAll(requirement.accepted());
    return new StepUpCheck.Required(requirement, available);
  }

  private static Supplier<JCustosAuditService> fixed(JCustosAuditService audit) {
    Objects.requireNonNull(audit, "audit must not be null");
    return () -> audit;
  }

  private void publish(TenantId tenant, StepUpSatisfied event) {
    try {
      // SC022: the record carries the tenant of the account to consumers such as the bus bridge
      AuditTenant.run(tenant, () -> audit.get().publish(event));
    } catch (RuntimeException sinkFailure) {
      logger().warn("StepUpSatisfied could not be audited: {}", sinkFailure.getClass().getName());
    }
  }
}
