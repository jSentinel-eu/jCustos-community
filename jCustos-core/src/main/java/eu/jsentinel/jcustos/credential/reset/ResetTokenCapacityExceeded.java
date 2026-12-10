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
package eu.jsentinel.jcustos.credential.reset;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Objects;

/**
 * Refusal of {@link ResetTokenStore#replaceOpenTokens(ResetTokenRecord)}: the store is full of
 * open links and the account holds none it could give up (CWE-770). A refusal has changed
 * nothing - above all, the link the account already holds stays valid (JS-SEC-074, NB04).
 *
 * @param code the store's stable capacity-exceeded code, e.g.
 *             {@code credential/reset-token-store-capacity-exceeded}
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public record ResetTokenCapacityExceeded(String code) {

  /** Validates the component. */
  public ResetTokenCapacityExceeded {
    Objects.requireNonNull(code, "code");
    if (code.isBlank()) {
      throw new IllegalArgumentException("code must not be blank");
    }
  }
}
