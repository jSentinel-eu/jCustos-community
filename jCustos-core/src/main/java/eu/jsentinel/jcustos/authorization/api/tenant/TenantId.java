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
package eu.jsentinel.jcustos.authorization.api.tenant;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Locale;

/**
 * Identifier for the tenant scope of a security decision.
 * <p>
 * jCustos keeps multi-tenant support optional. Single-tenant
 * applications never need to think about {@code TenantId}: every
 * tenant-aware key, record, or context that ships in
 * {@code jCustos-core} carries {@link #DEFAULT} as a transparent
 * default, so existing single-tenant code keeps compiling and behaving
 * unchanged.
 *
 * <p>Multi-tenant applications opt in by:
 * <ul>
 *   <li>resolving the tenant of the inbound request (e.g. from a
 *       subdomain, a header, or the authenticated subject),</li>
 *   <li>constructing tenant-scoped keys / records explicitly with the
 *       resolved {@code TenantId}, and</li>
 *   <li>registering tenant-aware service implementations (stores,
 *       resolvers) through the usual SPI mechanism.</li>
 * </ul>
 *
 * <p>A tenant resolved from the request identifies the tenant the caller
 * <em>acts in</em>; put into a {@code ResourceRef} it is a claim about the
 * resource, not a property of it (SB16, CWE-639). Tenant isolation of
 * individual resources needs the stored tenant: a {@code ResourceResolver}
 * that implements {@code tenantOf(resource)}, which
 * {@code JCustosPolicies.sameTenant(..)} and the resolver registry consult
 * before they trust the tenant of a reference.
 *
 * <p>Nor is such a tenant the tenant of the <em>subject</em> (SC062,
 * CWE-639, CWE-863). It must not be put under
 * {@code JCustosPolicies.SUBJECT_TENANT_KEY} without having checked that the
 * signed-in subject is a member of it; the subject's tenant comes from a
 * trusted source - the user directory, the session, a verified token claim,
 * or {@code SubjectIdResolver.tenantFor(..)}. Since 00.87.00
 * {@code sameTenant(..)} denies a subject-tenant attribute that contradicts
 * the real tenant the registered resolver answers.
 *
 * <p>The {@code value} component is intentionally a free-form
 * {@code String} so applications can use whatever identifier shape
 * their persistence layer prefers (UUID, slug, opaque token). The
 * record only guarantees non-blank.
 *
 * <p><strong>The value {@code default} is reserved (SB69, CWE-1188,
 * CWE-694).</strong> It is the value of {@link #DEFAULT}, which stands for
 * the single-tenant case and for every call site that does not know a
 * tenant. A real tenant must never carry it: a tenant called
 * {@code default} would be indistinguishable from the fallback and would
 * reach every record stored without a tenant. Identifiers that come from
 * outside - a request, a claim, a registration form, a workspace slug -
 * therefore go through {@link #ofExternal(String)}, which refuses the
 * reserved value; {@link #isReserved(String)} lets a form validate the
 * same rule without an exception. The canonical constructor and
 * {@link #of(String)} keep accepting {@code default}, because
 * {@link #DEFAULT} itself is built through them and persisted data
 * contains it.
 *
 * @param value non-blank tenant identifier
 */
public record TenantId(String value) {

  /**
   * Sentinel tenant that single-tenant applications and tenant-unaware
   * call sites use without further configuration.
   * <p>
   * Its value {@code default} is reserved: it means "single-tenant
   * installation" or "tenant not established", never a real tenant (SB69).
   * Since 00.85.00 {@code JCustosPolicies.sameTenant(..)} treats it as an
   * unknown tenant and denies; single-tenant applications register
   * {@code JCustosPolicies.sameTenantAllowingDefault(..)} instead.
   */
  public static final TenantId DEFAULT = new TenantId("default");

  /**
   * Validates the record component.
   * <p>
   * Accepts the reserved value {@code default}; build identifiers that come
   * from a request, a claim or a registration with
   * {@link #ofExternal(String)} instead (SB69).
   *
   * @param value non-blank tenant identifier
   */
  public TenantId {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("value must not be blank");
    }
  }

  /**
   * Factory mirror of the canonical constructor — useful when readers
   * benefit from the explicit {@code TenantId.of("…")} shape, e.g. in
   * fluent builders.
   * <p>
   * Like the constructor it accepts the reserved value {@code default}.
   * For any identifier taken from a request, a claim or a registration use
   * {@link #ofExternal(String)} (SB69).
   *
   * @param value non-blank tenant identifier
   * @return new {@code TenantId}
   */
  public static TenantId of(String value) {
    return new TenantId(value);
  }

  /**
   * Builds a tenant from an identifier that comes from outside the
   * application - a request, a token claim, a registration form, a
   * self-chosen workspace slug - and refuses the reserved value
   * {@code default} (SB69, CWE-694).
   * <p>
   * The reserved value is recognised after {@link String#strip()} and
   * {@link String#toLowerCase(Locale) toLowerCase(Locale.ROOT)}, so
   * {@code " Default "} and {@code "DEFAULT"} are refused as well. The
   * returned tenant keeps {@code value} exactly as given; this factory does
   * not normalise identifiers.
   *
   * @param value non-blank tenant identifier from an external source
   * @return new {@code TenantId}
   * @throws IllegalArgumentException when {@code value} is blank or
   *                                  {@link #isReserved(String) reserved}
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static TenantId ofExternal(String value) {
    if (isReserved(value)) {
      throw new IllegalArgumentException(
          "the tenant identifier '" + DEFAULT.value() + "' is reserved for TenantId.DEFAULT");
    }
    return new TenantId(value);
  }

  /**
   * Tells whether {@code value} denotes the reserved identifier of
   * {@link #DEFAULT}, compared after {@link String#strip()} and
   * {@link String#toLowerCase(Locale) toLowerCase(Locale.ROOT)} (SB69).
   * Lets registration forms reject the identifier without catching an
   * exception.
   *
   * @param value candidate identifier; {@code null} is not reserved
   * @return {@code true} when a real tenant must not carry {@code value}
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public static boolean isReserved(String value) {
    return value != null && DEFAULT.value().equals(value.strip().toLowerCase(Locale.ROOT));
  }
}
