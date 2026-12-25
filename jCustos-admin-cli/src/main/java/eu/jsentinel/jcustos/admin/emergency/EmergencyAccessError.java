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
package eu.jsentinel.jcustos.admin.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukFormat;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Why the emergency access refused (00.86.00, S12). Every refusal has a stable code of the form
 * {@code emergency/…}. The command runs on the host, for an operator who has the host anyway,
 * so the refusals are told apart; none of them carries a secret.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface EmergencyAccessError
    permits EmergencyAccessError.PukAlreadySet, EmergencyAccessError.NoPuk,
    EmergencyAccessError.Malformed, EmergencyAccessError.PukRejected,
    EmergencyAccessError.NotEligible, EmergencyAccessError.Throttled,
    EmergencyAccessError.LinkFailed, EmergencyAccessError.PukUncertain,
    EmergencyAccessError.Unavailable, EmergencyAccessError.PukUnverifiable {

  /** @return the stable code of the refusal */
  String code();

  /**
   * The tenant has a PUK already; a lost PUK is replaced only at the level of the data store.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record PukAlreadySet() implements EmergencyAccessError {
    @Override
    public String code() {
      return "emergency/puk-already-set";
    }
  }

  /**
   * No PUK is set up for the tenant; the attempt was counted all the same.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record NoPuk() implements EmergencyAccessError {
    @Override
    public String code() {
      return "emergency/no-puk";
    }
  }

  /**
   * The presented PUK cannot be read - usually a misread printout; not counted as an attempt.
   *
   * @param malformation why; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Malformed(EmergencyPukFormat.Malformation malformation) implements EmergencyAccessError {

    /** Validates the component. */
    public Malformed {
      Objects.requireNonNull(malformation, "malformation must not be null");
    }

    @Override
    public String code() {
      return "emergency/puk-malformed";
    }
  }

  /**
   * The PUK does not match, or it was used by a concurrent command first.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record PukRejected() implements EmergencyAccessError {
    @Override
    public String code() {
      return "emergency/puk-rejected";
    }
  }

  /**
   * The account does not exist, lacks the administration permission or holds no role with a
   * hardware requirement. The PUK stays valid.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record NotEligible() implements EmergencyAccessError {
    @Override
    public String code() {
      return "emergency/not-eligible";
    }
  }

  /**
   * The attempt limit of the host refused the attempt.
   *
   * @param retryAt when the next attempt may be admitted; non-null
   * @param lockedOut {@code true} for a lockout after wrong PUKs, {@code false} for a full
   *                  window
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Throttled(Instant retryAt, boolean lockedOut) implements EmergencyAccessError {

    /** Validates the component. */
    public Throttled {
      Objects.requireNonNull(retryAt, "retryAt must not be null");
    }

    @Override
    public String code() {
      return "emergency/throttled";
    }
  }

  /**
   * The PUK was used and replaced, but the enrolment link could not be issued - the link store
   * is full or failed. The replacement PUK is carried here, so that it can still be shown;
   * a PUK shown nowhere would be lost. Run the command again with it.
   *
   * @param nextPuk the PUK that replaced the used one; non-null
   * @param detail  a short, secret-free description; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record LinkFailed(IssuedPuk nextPuk, String detail) implements EmergencyAccessError {

    /** Validates the components. */
    public LinkFailed {
      Objects.requireNonNull(nextPuk, "nextPuk must not be null");
      Objects.requireNonNull(detail, "detail must not be null");
    }

    @Override
    public String code() {
      return "emergency/link-failed";
    }
  }

  /**
   * The PUK was correct, but the store failed while replacing it, and whether the replacement
   * was written - or, when it reads back, whether it survives a crash - is unknown; no link
   * was issued. The candidate PUK is carried here so that it
   * can be shown: keep it beside the old PUK - exactly one of the two is in effect - and check
   * the data store before the next emergency. Withholding it could leave a stored PUK nobody
   * knows; showing it costs nothing, because the operator has just proved the old one.
   *
   * @param candidatePuk the PUK that may have replaced the used one; non-null
   * @param detail       a short, secret-free description; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record PukUncertain(IssuedPuk candidatePuk, String detail) implements EmergencyAccessError {

    /** Validates the components. */
    public PukUncertain {
      Objects.requireNonNull(candidatePuk, "candidatePuk must not be null");
      Objects.requireNonNull(detail, "detail must not be null");
    }

    @Override
    public String code() {
      return "emergency/puk-uncertain";
    }
  }

  /**
   * A store, the user store or the KDF could not answer; nothing was issued (fail closed).
   *
   * @param detail a short, secret-free description; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  record Unavailable(String detail) implements EmergencyAccessError {

    /** Validates the component. */
    public Unavailable {
      Objects.requireNonNull(detail, "detail must not be null");
    }

    @Override
    public String code() {
      return "emergency/unavailable";
    }
  }

  /**
   * The stored PUK hash cannot be verified by the current password pipeline (SC003) - for
   * example the pepper key it names was removed after a rotation, or the policy's maximum
   * parameters were lowered below those of the hash. Any PUK, the right one included, is
   * refused; the attempt was <em>not</em> counted as a failure. Restore the old key or algorithm
   * read-only, or replace the PUK as described under "PUK lost" in the operations guide.
   *
   * @param reason      the pipeline's internal classification; non-null
   * @param pepperKeyId the pepper key the stored hash names, when readable; non-null
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  record PukUnverifiable(InternalAuditEventType reason, Optional<String> pepperKeyId)
      implements EmergencyAccessError {

    /** Validates the components. */
    public PukUnverifiable {
      Objects.requireNonNull(reason, "reason must not be null");
      Objects.requireNonNull(pepperKeyId, "pepperKeyId must not be null");
    }

    @Override
    public String code() {
      return "emergency/puk-unverifiable";
    }
  }
}
