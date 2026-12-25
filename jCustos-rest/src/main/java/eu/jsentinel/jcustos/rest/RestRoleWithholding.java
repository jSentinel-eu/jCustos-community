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
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceLookups;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.requirement.WithholdingAuthorizationService;

import java.util.Optional;
import java.util.Set;

/**
 * SC014 (CWE-863, CWE-308, since 00.87.00): applies the role withholding of
 * {@code .securityKeys(...)} to the subject a {@link RestSubjectResolver} reports.
 *
 * <p>A Vaadin view reads roles through the registered {@link AuthorizationService}, so the
 * {@link WithholdingAuthorizationService} the bootstrap registers takes effect there. A REST
 * resolver builds the {@link JCustosSubject} itself - often from a token claim or a directory -
 * and {@link RestAuthorizationFilter} decided on those roles unchanged. This helper restricts the
 * subject with the same decision:</p>
 * <ul>
 *   <li>no {@code WithholdingAuthorizationService} registered: the subject is returned
 *       unchanged - applications without a key-requiring role see no difference;</li>
 *   <li>a {@link RestAuthenticationAssurance} registered: its tenant, and the assurance it finds
 *       for the request's session and subject;</li>
 *   <li>otherwise: {@link TenantId#DEFAULT} and the decorator's own assurance source, which runs
 *       inside the request scope of the filter;</li>
 *   <li>a failure of the restriction takes every role and permission away (fail closed).</li>
 * </ul>
 */
final class RestRoleWithholding {

  private RestRoleWithholding() {
  }

  /**
   * The subject with the roles withheld in the request's session taken out.
   *
   * @param request the request being decided; non-null
   * @param subject the subject the resolver reported; non-null
   * @return the restricted subject, or {@code subject} when nothing is withheld
   */
  static JCustosSubject restrict(RestRequest request, JCustosSubject subject) {
    Optional<AuthorizationService<Object>> service;
    try {
      service = JCustosServiceResolver.findAuthorizationService();
    } catch (IllegalStateException ambiguous) {
      // several SPI services and none set: the bootstrap sets the withholding decorator
      // explicitly, which always wins over the SPI, so no withholding is registered here
      return subject;
    }
    if (service.isEmpty() || !(service.get() instanceof WithholdingAuthorizationService<?> withholding)) {
      return subject;
    }
    try {
      Optional<RestAuthenticationAssurance> lookup = registeredLookup();
      if (lookup.isPresent()) {
        return withholding.restrict(subject, lookup.get().tenant(),
            lookup.get().find(request, subject));
      }
      return withholding.restrict(subject, TenantId.DEFAULT);
    } catch (RuntimeException failure) {
      HasLogger.staticLogger().warn("The withheld roles of the request could not be decided "
          + "({}); the request is decided without roles", failure.getClass().getName());
      return withoutRoles(subject);
    }
  }

  /** The {@link RestAuthenticationAssurance} registered with {@link RestAuthenticationAssurance#install()}. */
  static Optional<RestAuthenticationAssurance> registeredLookup() {
    return AuthenticationAssuranceLookups.registered().stream()
        .filter(RestAuthenticationAssurance.class::isInstance)
        .map(RestAuthenticationAssurance.class::cast)
        .findFirst();
  }

  private static JCustosSubject withoutRoles(JCustosSubject subject) {
    return new JCustosSubject(subject.subjectId(), subject.displayName(), Set.of(), Set.of());
  }
}
