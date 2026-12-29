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
package eu.jsentinel.jcustos.credential.history;

import java.util.List;

/**
 * Persistence-neutral storage of historical password verifiers.
 *
 * <p>Implementations <strong>must</strong> bound the size per user
 * — see {@link #appendAndTrim(String, PasswordHistoryEntry, int)}.
 * Unbounded history risks an attacker-controlled growth vector
 * (CWE-400).</p>
 *
 * <h2>Tenancy (SC181)</h2>
 * <p>The key is the user name; no operation takes a
 * {@link eu.jsentinel.jcustos.authorization.api.tenant.TenantId}. One store serves one tenant
 * per instance: two tenants that share it share the history of every user name they both use,
 * so the reuse check of one tenant refuses the earlier passwords of the other. A multi-tenant
 * application keeps a store per tenant or qualifies the user name with the tenant (see
 * {@link eu.jsentinel.jcustos.credential.store.CredentialStore}).</p>
 */
public interface PasswordHistoryStore {

  /**
   * Returns the {@code max} most recent entries for {@code username},
   * newest first. An unknown user yields an empty list.
   */
  List<PasswordHistoryEntry> recent(String username, int max);

  /**
   * Appends {@code entry} and trims the per-user history to the
   * supplied retention size — the two operations run as a single
   * unit so concurrent inserts cannot bypass the cap.
   */
  void appendAndTrim(String username, PasswordHistoryEntry entry, int retainLast);
}
