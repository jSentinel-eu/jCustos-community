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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.Arrays;
import java.util.Objects;
import java.util.function.Supplier;

/** Helpers shared by the TOTP services of this package. */
final class TotpServiceSupport {

  private TotpServiceSupport() {
    throw new AssertionError("no instances");
  }

  /** The owner of an account's pending enrolments: its tenant and subject id. */
  static TokenOwner ownerOf(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    return new TokenOwner(tenant, subject.value());
  }

  /**
   * Asks the eligibility; a failing or silent judge is read as undecidable (fail closed).
   *
   * @param verdict the question to the eligibility
   * @param what    what was asked, for the log
   * @return the verdict, or a failure when it cannot be decided
   */
  static Result<Boolean, String> judge(Supplier<Result<Boolean, String>> verdict, String what) {
    Result<Boolean, String> answer;
    try {
      answer = verdict.get();
    } catch (RuntimeException eligibilityFailure) {
      answer = Result.failure(eligibilityFailure.getClass().getName());
    }
    if (answer == null || (answer.isSuccess() && answer.getOrThrow() == null)) {
      answer = Result.failure("the eligibility answered null");
    }
    if (answer instanceof Result.Failure<Boolean, String> undecided) {
      HasLogger.staticLogger().warn(
          "totp/eligibility-undecidable: {} could not be decided; refused: {}", what,
          undecided.error());
    }
    return answer;
  }

  /**
   * The code as the holder typed it, without the blanks an authenticator app shows for
   * readability ({@code 123 456}). The caller overwrites the returned array.
   *
   * @param code the presented code; non-null, not destroyed
   * @return the characters without whitespace
   */
  static char[] compact(SecretValue code) {
    char[] raw = code.asChars();
    try {
      int length = 0;
      for (char c : raw) {
        if (!Character.isWhitespace(c)) {
          length++;
        }
      }
      char[] out = new char[length];
      int next = 0;
      for (char c : raw) {
        if (!Character.isWhitespace(c)) {
          out[next++] = c;
        }
      }
      return out;
    } finally {
      Arrays.fill(raw, '\0');
    }
  }

  /**
   * Publishes an audit event inside the audit tenant scope of {@code tenant} ({@link AuditTenant},
   * SC022); a failing sink is logged and never fails the flow.
   */
  static void publish(Supplier<JCustosAuditService> audit, TenantId tenant, AuditEvent event) {
    try {
      AuditTenant.run(tenant, () -> audit.get().publish(event));
    } catch (RuntimeException sinkFailure) {
      HasLogger.staticLogger().warn("totp/audit-failed: {} {}",
          event.getClass().getSimpleName(), sinkFailure.getClass().getName());
    }
  }
}
