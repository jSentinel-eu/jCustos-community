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
package eu.jsentinel.jcustos.authentication.totp.service;

import eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * What an account page or an administration view shows of a TOTP credential: never the secret,
 * never the step (TOTP concept A.6 of 00.86.00).
 *
 * @param algorithm  the HMAC function; non-null
 * @param digits     the code length
 * @param createdAt  when the credential was activated; non-null
 * @param lastUsedAt when a code was last accepted after the activation; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpCredentialSummary(TotpAlgorithm algorithm, int digits, Instant createdAt,
                                    Optional<Instant> lastUsedAt) {

  /** Validates the components. */
  public TotpCredentialSummary {
    Objects.requireNonNull(algorithm, "algorithm");
    Objects.requireNonNull(createdAt, "createdAt");
    Objects.requireNonNull(lastUsedAt, "lastUsedAt");
  }

  /**
   * @param record the stored credential; non-null
   * @return its summary
   */
  public static TotpCredentialSummary of(TotpCredentialRecord record) {
    Objects.requireNonNull(record, "record");
    return new TotpCredentialSummary(record.algorithm(), record.digits(), record.createdAt(),
        record.lastUsedAt());
  }
}
