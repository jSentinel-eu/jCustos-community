/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.tenant;

import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;

/**
 * SPI that resolves the {@link PasswordHashPolicy} for a given
 * {@link TenantCredentialContext}.
 *
 * <p>The single-tenant shape is
 * {@link DefaultTenantAwarePasswordHashPolicyResolver}; a tenant-aware
 * implementation would switch algorithm / parameters / policyVersion per
 * tenant.</p>
 *
 * <p>The resolver MUST return a non-null policy for every input.
 * Unknown tenants fall back to the operator-configured default —
 * implementations must not throw, otherwise a public failure
 * could leak tenant existence (CWE-203).</p>
 *
 * <p><strong>Not wired in this release</strong> (SL117, CWE-684): no code of
 * the framework calls this resolver. {@code DefaultPasswordHashingService}
 * takes exactly one {@code PasswordHashPolicy} and one {@code PepperService},
 * and neither the hashing service, the credential store nor the change and
 * reset services take a {@link TenantCredentialContext}; every tenant is
 * hashed with the same policy and the same pepper. A multi-tenant deployment
 * that needs a policy or a pepper per tenant builds one hashing service per
 * tenant itself. See {@code docs/security/credentials/standards/gaps.md}.</p>
 */
@FunctionalInterface
public interface TenantAwarePasswordHashPolicyResolver {

  PasswordHashPolicy resolve(TenantCredentialContext context);
}
