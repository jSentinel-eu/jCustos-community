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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.Objects;

/**
 * Tenant scope of an in-flight credential operation.
 *
 * <p>{@link #SINGLE_TENANT_DEFAULT} is the context of a deployment
 * without tenants. A multi-tenant deployment would resolve the
 * {@link TenantId} from the inbound request (subdomain, header,
 * authenticated subject).</p>
 *
 * <p><strong>Not wired in this release</strong> (SL117, CWE-684): no
 * credential operation of the framework takes this context - the hashing
 * service, the credential store and the change and reset services have no
 * tenant parameter, and nothing calls the two tenant-aware resolvers. See
 * {@code docs/security/credentials/standards/gaps.md}.</p>
 *
 * <p>The context carries the {@code tenantId} only; it deliberately
 * does <em>not</em> embed the candidate username, the email
 * address, or any other personally identifying value. Tenant
 * routing decisions live at this scope; subject routing decisions
 * live in {@code AccessContext} / {@code PasswordContext}.</p>
 *
 * <p>Public failure surfaces must never reveal whether a given
 * tenant exists (CWE-203, CWE-209). The framework guarantees that
 * the {@link TenantId} is not formatted into
 * {@code CompromisedPasswordResult}, {@code AbuseDecision},
 * {@code CredentialVerificationResult} or any other adapter-neutral
 * verdict.</p>
 */
public record TenantCredentialContext(TenantId tenantId) {

  /**
   * Default value for tenant-unaware code paths and single-tenant
   * deployments.
   */
  public static final TenantCredentialContext SINGLE_TENANT_DEFAULT =
      new TenantCredentialContext(TenantId.DEFAULT);

  public TenantCredentialContext {
    Objects.requireNonNull(tenantId, "tenantId");
  }

  /**
   * Convenience factory.
   */
  public static TenantCredentialContext of(TenantId tenantId) {
    return new TenantCredentialContext(tenantId);
  }
}
