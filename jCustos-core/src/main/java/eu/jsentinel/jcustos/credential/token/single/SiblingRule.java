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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * What happens to the other open records of the same owner and purpose - the siblings - when a
 * token is issued or redeemed (ER07-B, CWE-640). Siblings are retired ({@link SingleUseState#RETIRED}),
 * never deleted, so a displaced link presented later is refused and audited as displaced.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum SiblingRule {

  /**
   * Issuing retires the open siblings, and so does redeeming: only the newest token works, and
   * none works once one was used. Password reset, e-mail verification and enrolment links.
   */
  RETIRE_ON_ISSUE_AND_CLAIM(true, true),

  /**
   * Issuing retires the open siblings; redeeming leaves the others of the same issue open. One
   * generation of recovery codes holds several valid codes, and a new generation retires the old
   * one.
   */
  RETIRE_ON_ISSUE(true, false),

  /**
   * Siblings do not touch each other. WebAuthn ceremony challenges, of which a binding may hold
   * several at once; bound per owner by the store's capacity instead.
   */
  NONE(false, false);

  private final boolean retiresOnIssue;
  private final boolean retiresOnClaim;

  SiblingRule(boolean retiresOnIssue, boolean retiresOnClaim) {
    this.retiresOnIssue = retiresOnIssue;
    this.retiresOnClaim = retiresOnClaim;
  }

  /** @return {@code true} when issuing retires the open siblings */
  public boolean retiresOnIssue() {
    return retiresOnIssue;
  }

  /** @return {@code true} when redeeming retires the open siblings */
  public boolean retiresOnClaim() {
    return retiresOnClaim;
  }
}
