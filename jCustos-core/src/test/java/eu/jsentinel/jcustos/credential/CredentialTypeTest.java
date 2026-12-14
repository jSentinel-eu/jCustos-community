/*-
 * #%L
 * Security Core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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

package eu.jsentinel.jcustos.credential;


import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class CredentialTypeTest {

  @Test
  @DisplayName("PASSWORD, and since 00.86.00 WEBAUTHN, RECOVERY_CODE and EMERGENCY_PUK, in this order")
  void credentialTypes() {
    assertArrayEquals(
        new CredentialType[]{CredentialType.PASSWORD, CredentialType.WEBAUTHN,
            CredentialType.RECOVERY_CODE, CredentialType.EMERGENCY_PUK},
        CredentialType.values()
    );
  }

  @Test
  @DisplayName("CredentialType.PASSWORD is the canonical default")
  void passwordIsCanonicalDefault() {
    assertEquals("PASSWORD", CredentialType.PASSWORD.name());
  }
}
