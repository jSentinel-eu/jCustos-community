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

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Pins the declaration order, and so the ordinals, of
 * {@link InternalAuditEventType}. The constants travel inside persisted audit
 * events, and Eclipse Store refuses to load a stored enum whose ordinals a new
 * class version would shift: a constant inserted in the middle makes every
 * existing audit storage unreadable after the upgrade. New constants are
 * appended to this list and to the end of the enum; nothing else changes.
 */
@DisplayName("InternalAuditEventType - declaration order is append-only")
class InternalAuditEventTypeOrderTest {

  /** The released order; extend at the end only. */
  private static final List<String> DECLARED_ORDER = List.of(
      "VERIFICATION_SUCCESS",
      "VERIFICATION_FAILED_MISMATCH",
      "VERIFICATION_FAILED_DECODE_ERROR",
      "VERIFICATION_FAILED_UNSUPPORTED_FORMAT_VERSION",
      "VERIFICATION_FAILED_UNSUPPORTED_ALGORITHM",
      "VERIFICATION_FAILED_UNKNOWN_PROVIDER",
      "VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY",
      "VERIFICATION_FAILED_INVALID_PARAMETERS",
      "VERIFICATION_FAILED_PROVIDER_ERROR",
      "VERIFICATION_REJECTED_KDF_LIMIT",
      "VERIFICATION_DUMMY_PATH",
      // 00.84.00
      "REFRESH_TOKEN_REPLAY",
      // 00.84.30
      "REFRESH_TOKEN_ACCOUNT_INACTIVE",
      "REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE",
      "VERIFICATION_SUCCEEDED_BELOW_MINIMUM",
      "VERIFICATION_FAILED_NEWER_POLICY_VERSION",
      // 00.85.00
      "VERIFICATION_FAILED_PEPPER_UNAVAILABLE",
      // 00.87.00
      "VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED",
      "VERIFICATION_FAILED_PEPPER_REQUIRED",
      "VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED"
  );

  @Test
  @DisplayName("every constant keeps its ordinal; new ones are appended")
  void declarationOrderIsPinned() {
    List<String> actual = Arrays.stream(InternalAuditEventType.values())
        .map(Enum::name)
        .toList();
    assertEquals(DECLARED_ORDER, actual,
        "InternalAuditEventType is persisted by ordinal in Eclipse Store audit storages:"
            + " append new constants at the end, never insert, reorder or remove");
  }
}
