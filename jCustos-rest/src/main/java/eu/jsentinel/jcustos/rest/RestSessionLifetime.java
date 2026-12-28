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
package eu.jsentinel.jcustos.rest;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicies;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;

/**
 * The lifetime check the REST filters share: asks the registered {@link SessionPolicy}
 * through {@link SessionPolicy#evaluate(SessionMetadata)}.
 *
 * <p>SB28 (CWE-613, CWE-636): a custom policy that implements only
 * {@link SessionPolicy#beforeNavigation(eu.jsentinel.jcustos.session.SessionContext)}
 * inherits an {@code evaluate} that answers {@code Active} for every session, and once
 * registered it has displaced the resolver's enforcing secure default. The filters cannot
 * repair that, but they say so - once per filter and policy class - so a registration made
 * outside the bootstrap ({@link JCustosServiceResolver#setSessionPolicy(SessionPolicy)},
 * {@code META-INF/services}) is visible in the log as well.
 *
 * <p>SB60 (CWE-613): {@link #metadata} picks the session view to evaluate, falling back to
 * the session record when the resolver reports none.
 */
final class RestSessionLifetime {

  private RestSessionLifetime() {
  }

  /**
   * The session view the lifetime check evaluates: what the resolver reports through
   * {@link RestSubjectResolver#resolveSessionMetadata(RestRequest)}, otherwise - SB60
   * (CWE-613), since 00.84.30 - the view of the record the revocation check found
   * ({@link RestSessionRevocation.Check#recordedLifetime(Instant)}).
   *
   * @param resolver   the filter's subject resolver
   * @param request    the current request
   * @param revocation the outcome of the revocation check for the same request
   * @return the view to evaluate, or empty when neither the resolver nor the store knows the
   *         session - also when the store failed and the store-failure policy let the request
   *         proceed (SC084): the absolute lifetime of the record is then not checked
   */
  static Optional<SessionMetadata> metadata(RestSubjectResolver resolver,
                                            RestRequest request,
                                            RestSessionRevocation.Check revocation) {
    Optional<SessionMetadata> reported = resolver.resolveSessionMetadata(request);
    if (reported != null && reported.isPresent()) {
      return reported;
    }
    return revocation.recordedLifetime(Instant.now(Clock.systemUTC()));
  }

  /**
   * Evaluates {@code metadata} against the registered policy.
   *
   * @param metadata the session view to evaluate, as {@link #metadata} picked it
   * @param warned   the policy classes the calling filter has already warned about
   * @param site     the calling filter, named in the warning
   * @return the policy's decision; never {@code null}
   */
  static SessionPolicyDecision evaluate(SessionMetadata metadata, Set<Class<?>> warned, String site) {
    SessionPolicy<Object> policy = JCustosServiceResolver.sessionPolicy();
    if (SessionPolicies.inheritsDefaultEvaluate(policy) && warned.add(policy.getClass())) {
      HasLogger.staticLogger().warn(SessionPolicies.inheritedEvaluateMessage(policy, site));
    }
    return policy.evaluate(metadata);
  }
}
