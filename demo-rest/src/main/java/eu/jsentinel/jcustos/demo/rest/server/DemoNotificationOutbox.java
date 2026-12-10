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
package eu.jsentinel.jcustos.demo.rest.server;

import eu.jsentinel.jcustos.accountlifecycle.JCustosNotification;
import eu.jsentinel.jcustos.accountlifecycle.JCustosNotificationSender;
import eu.jsentinel.jcustos.accountlifecycle.LoggingNotificationSender;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Objects;

/**
 * The demo's out-of-band channel for account-lifecycle notifications (SB73, NB03, since
 * 00.85.00): it stands in for the mail or SMS gateway a real deployment wires as its
 * {@link JCustosNotificationSender}.
 * <p>
 * Every notification is logged through {@link LoggingNotificationSender}, which masks the
 * plain token, and kept in a small in-memory outbox of at most {@link #CAPACITY} entries,
 * oldest dropped first. The outbox is not reachable over HTTP - it is the mailbox of the
 * account holder, not of the caller who asked for the link. The demo's integration tests read
 * the password-reset token from here instead of from the HTTP answer, the way a user would
 * read it from the mail.
 */
final class DemoNotificationOutbox implements JCustosNotificationSender {

  /** Number of notifications the outbox retains: {@value}. */
  static final int CAPACITY = 64;

  /** Attribute under which the account-lifecycle services pass the plain token. */
  static final String PLAIN_TOKEN_ATTRIBUTE = "tokenPlain";

  private final JCustosNotificationSender log;
  private final Deque<JCustosNotification> outbox = new ArrayDeque<>(CAPACITY);

  DemoNotificationOutbox() {
    this(new LoggingNotificationSender());
  }

  DemoNotificationOutbox(JCustosNotificationSender log) {
    this.log = Objects.requireNonNull(log, "log");
  }

  @Override
  public void send(JCustosNotification notification) {
    if (notification == null) {
      return;
    }
    synchronized (outbox) {
      if (outbox.size() == CAPACITY) {
        outbox.removeFirst();
      }
      outbox.addLast(notification);
    }
    log.send(notification);
  }

  /**
   * @param kind      the notification kind, for example
   *                  {@link JCustosNotification.Kind#PASSWORD_RESET_REQUESTED}
   * @param subjectId the account the notification was addressed to
   * @return the plain tokens delivered to {@code subjectId} with notifications of
   *     {@code kind} that the outbox still retains, oldest first; empty when there are none
   */
  List<String> plainTokens(JCustosNotification.Kind kind, String subjectId) {
    synchronized (outbox) {
      return outbox.stream()
          .filter(notification -> notification.kind() == kind)
          .filter(notification -> notification.subjectId().value().equals(subjectId))
          .map(notification -> notification.attributes().get(PLAIN_TOKEN_ATTRIBUTE))
          .filter(Objects::nonNull)
          .toList();
    }
  }
}
