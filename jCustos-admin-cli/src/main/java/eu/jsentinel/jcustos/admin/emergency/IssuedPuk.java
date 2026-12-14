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
package eu.jsentinel.jcustos.admin.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.time.Instant;
import java.util.Objects;

/**
 * A freshly generated PUK, handed out exactly once (00.86.00, S12): by the set-up and as the
 * successor of a used PUK. The caller shows it through a {@link PukOutput} and then calls
 * {@link #destroy()}; the store keeps only its hash.
 *
 * <p>{@link #toString()} never shows the PUK (CWE-532).</p>
 *
 * @param tenant     the tenant it opens the emergency access of; non-null
 * @param puk        the PUK in its displayed form; non-null
 * @param generation the number of the PUK, starting with 1
 * @param issuedAt   when it was generated; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record IssuedPuk(TenantId tenant, SecretValue puk, int generation, Instant issuedAt) {

  /** Validates the components. */
  public IssuedPuk {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(puk, "puk must not be null");
    if (generation < 1) {
      throw new IllegalArgumentException("generation must be at least 1");
    }
    Objects.requireNonNull(issuedAt, "issuedAt must not be null");
  }

  /** Overwrites the PUK in memory. */
  public void destroy() {
    puk.destroy();
  }

  /**
   * Masks the PUK (CWE-532).
   *
   * @return a description without the PUK
   */
  @Override
  public String toString() {
    return "IssuedPuk[tenant=" + tenant.value() + ", puk=***, generation=" + generation
        + ", issuedAt=" + issuedAt + "]";
  }
}
