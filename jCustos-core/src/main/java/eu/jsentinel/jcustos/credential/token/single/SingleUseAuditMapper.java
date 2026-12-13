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
package eu.jsentinel.jcustos.credential.token.single;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Maps what a {@link SingleUseTokenService} did onto the audit events of the purpose (ER07-B).
 * Each specialised service supplies its own mapper - the reset of the credential store publishes
 * {@code PasswordResetRequested}, the e-mail verification {@code EmailVerificationRequested}, and
 * so on. A method that returns empty publishes nothing; every method returns empty by default.
 *
 * <p>A mapper may throttle refusals itself (as {@code RefusalAuditThrottle} does for the reset);
 * the service publishes whatever it returns.</p>
 *
 * @param <R> the record type
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface SingleUseAuditMapper<R extends SingleUseTokenRecord<R>> {

  /**
   * A token was issued.
   *
   * @param record          the stored record
   * @param retiredSiblings how many open siblings the issue retired
   * @param at              the issue time
   * @return the event to publish, or empty
   */
  default Optional<AuditEvent> issued(R record, int retiredSiblings, Instant at) {
    return Optional.empty();
  }

  /**
   * A generation of several tokens was issued at once
   * ({@link SingleUseTokenService#issueGeneration}). Called once per generation, not once per
   * token; {@link #issued} is not called for its records.
   *
   * @param records         the stored records, in the order of the tokens handed out
   * @param retiredSiblings how many open siblings the issue retired
   * @param at              the issue time
   * @return the event to publish, or empty
   * @since 00.86.00
   */
  default Optional<AuditEvent> generationIssued(List<R> records, int retiredSiblings,
                                                Instant at) {
    return Optional.empty();
  }

  /**
   * A request for a token was refused.
   *
   * @param owner   whom the token would have belonged to
   * @param refusal why it was refused
   * @param at      the time of the request
   * @return the event to publish, or empty
   */
  default Optional<AuditEvent> issueRefused(TokenOwner owner, IssueRefusal refusal, Instant at) {
    return Optional.empty();
  }

  /**
   * A token was redeemed.
   *
   * @param record          the consumed record
   * @param retiredSiblings how many open siblings the redemption retired
   * @param at              the time of the redemption
   * @return the event to publish, or empty
   */
  default Optional<AuditEvent> redeemed(R record, int retiredSiblings, Instant at) {
    return Optional.empty();
  }

  /**
   * A presented token was refused.
   *
   * @param refusal why it was refused
   * @param at      the time of the attempt
   * @return the event to publish, or empty
   */
  default Optional<AuditEvent> redeemRefused(RedeemRefusal<R> refusal, Instant at) {
    return Optional.empty();
  }

  /**
   * A mapper that publishes nothing.
   *
   * @param <R> the record type
   * @return the mapper
   */
  static <R extends SingleUseTokenRecord<R>> SingleUseAuditMapper<R> none() {
    return new SingleUseAuditMapper<>() {
    };
  }
}
