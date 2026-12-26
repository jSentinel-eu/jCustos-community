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
package eu.jsentinel.jcustos.audit;

import java.time.Instant;

/**
 * SB67: entry point for {@link DefaultCompositeAuditServiceWarnLevelTest}, run in
 * a forked JVM whose slf4j-simple threshold is set by the parent. Publishes one
 * {@link RoleAssigned} through a {@link DefaultCompositeAuditService} and prints
 * what the service reports.
 */
public final class DefaultCompositeAuditServiceWarnLevelMain {

  /** Time of the published event (SL006). */
  static final Instant EVENT_TIME = Instant.parse("2026-01-02T03:04:05Z");

  private DefaultCompositeAuditServiceWarnLevelMain() { }

  public static void main(String[] args) {
    DefaultCompositeAuditService audit = new DefaultCompositeAuditService();
    // SL006: a fixed instant, so the parent can find it on the line
    audit.publish(new RoleAssigned(EVENT_TIME, "mallory", "ROLE_ADMIN", "mallory"));
    System.err.flush();
    System.out.println("RESULT loggingEffective=" + audit.isLoggingEffective()
        + " ringBuffer=" + audit.ringBuffer().query(AuditQuery.all()).size()
        + " suppressed=" + audit.loggingSink().suppressedEvents());
  }
}
