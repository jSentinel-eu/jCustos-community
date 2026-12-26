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

import eu.jsentinel.jcustos.credential.password.pepper.PepperReference;

import java.util.Optional;

/**
 * SPI that resolves the active {@link PepperReference} for a
 * tenant context.
 *
 * <p>Returning {@link Optional#empty()} means "no pepper for this
 * tenant" — a caller is to hash without a pepper application; this is
 * the shape for single-tenant deployments that have opted out of
 * pepper.</p>
 *
 * <p>A {@link PepperReference} carries no key bytes (since 00.85.00),
 * only the {@code keyId} and the {@code PepperMac} that computes the tag
 * where the key is kept. An implementation backed by a PKCS#11 / HSM
 * resolves the tenant to a key handle internally, for example through a
 * {@code KeyStorePepperService} in store mode
 * ({@code new PepperReference(keyId, input -> pepper.mac(keyId, input))}),
 * so the hot pepper key material never leaves the secure element — see
 * {@code docs/security/credentials/standards/pkcs11-hsm-pepper-key.md}.</p>
 *
 * <p>The resolver must not throw on unknown tenants; an unknown
 * tenant simply has no pepper binding (single-tenant fallback).</p>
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
public interface TenantAwarePepperReferenceResolver {

  Optional<PepperReference> activeReferenceFor(
      TenantCredentialContext context);
}
