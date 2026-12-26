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
package eu.jsentinel.jcustos.authentication;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

/**
 * What a {@link SubjectSignInGate} answered for one token, as the token
 * services act on it (SB08, RF04): only {@link #ADMITTED} lets the token pass,
 * only {@link #REFUSED} revokes the subject's tokens and is audited, and
 * {@link #UNDECIDABLE} refuses the token at hand and leaves everything else
 * alone.
 */
enum SignInGateAnswer {
  /** The account admits a sign-in without a password. */
  ADMITTED,
  /** The account positively does not admit one - unknown, disabled, locked, ... */
  REFUSED,
  /** The gate could not decide - its store failed, or the gate itself did. */
  UNDECIDABLE;

  /**
   * Asks {@code gate} through {@link SubjectSignInGate#judge}. A gate that
   * throws anyway or answers {@code null} counts as undecidable; the
   * undecidable case is logged with the code
   * {@code authentication/sign-in-gate-failed}.
   */
  static SignInGateAnswer ask(SubjectSignInGate gate, TenantId tenant, SubjectId subject) {
    Result<Boolean, String> verdict;
    try {
      verdict = gate.judge(tenant, subject);
    } catch (RuntimeException gateFailure) {
      verdict = Result.failure(gateFailure.toString());
    }
    if (verdict == null) {
      verdict = Result.failure("the sign-in gate answered null");
    }
    return verdict.fold(
        admitted -> Boolean.TRUE.equals(admitted) ? ADMITTED : REFUSED,
        failure -> {
          HasLogger.staticLogger().warn("authentication/sign-in-gate-failed: the sign-in gate "
              + "could not judge subject '{}'; the token is refused, nothing is revoked: {}",
              LogFieldScrubber.scrub(subject.value()), LogFieldScrubber.scrubMessage(failure));
          return UNDECIDABLE;
        });
  }
}
