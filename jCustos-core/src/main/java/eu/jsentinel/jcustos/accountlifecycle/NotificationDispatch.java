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
package eu.jsentinel.jcustos.accountlifecycle;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import org.slf4j.Logger;

import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * Hands the notifications of {@link PasswordResetService} and {@link EmailVerificationService}
 * to the host's {@link JCustosNotificationSender} without letting a failing sender break the
 * lifecycle flow or reach the log with what it was sending (SC065, CWE-532, CWE-117, CWE-779).
 *
 * <p>A {@link RuntimeException} of the sender is counted and reported as WARN
 * {@value #FAILURE_CODE} - at most once per {@link SafeAuditPublisher#WARNING_INTERVAL}, with
 * the number of failures so far, the notification kind and the exception class. The exception
 * message and the stack trace stay out of the line: the notification carries the plain token
 * ({@code tokenPlain}) and the address, and a sender that renders the mail or the confirmation
 * link into its exception would otherwise write the token into the log.</p>
 *
 * <p>Thread-safe; one instance per service.</p>
 */
final class NotificationDispatch implements HasLogger {

  /** Key of the WARN line that reports a failed notification. */
  static final String FAILURE_CODE = "accountlifecycle/notification-failed";

  private final JCustosNotificationSender sender;
  private final Logger logger;
  private final RateLimitedWarning failures;

  /**
   * @param sender  the host's sender; must not be {@code null}
   * @param service the lifecycle service; its logger receives the WARN line
   */
  NotificationDispatch(JCustosNotificationSender sender, Class<?> service) {
    this.sender = requireNonNull(sender, "sender must not be null");
    this.logger = logger(requireNonNull(service, "service must not be null"));
    this.failures = new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);
  }

  /**
   * Builds and sends the notification. Never throws: the notification is built inside the
   * guard, so a {@link RuntimeException} of its constructor is reported like a failing sender.
   *
   * @param kind         the kind, named in the WARN line; must not be {@code null}
   * @param notification builds the notification; must not be {@code null}
   * @return {@code true} if the sender accepted it
   */
  boolean send(JCustosNotification.Kind kind, Supplier<JCustosNotification> notification) {
    requireNonNull(kind, "kind must not be null");
    requireNonNull(notification, "notification must not be null");
    try {
      sender.send(notification.get());
      return true;
    } catch (RuntimeException failure) {
      // senders must not block the lifecycle flow - but say so, without the message
      String type = failure.getClass().getName();
      failures.occurred(failed -> logger.warn("{}: notification sender failed during {} dispatch"
          + " ({} failed notification(s) so far): {}", FAILURE_CODE, kind, failed, type));
      return false;
    }
  }

  /** @return notifications the sender did not accept since this dispatch was built */
  long failures() {
    return failures.occurrences();
  }
}
