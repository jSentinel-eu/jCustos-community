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

/**
 * The optional bundle count of the audit records whose producers bundle refusals (SL206): a
 * single refusal is stored as {@code null}, so the record keeps the shape it had before the
 * component existed, and a count below one is refused.
 */
final class AuditRefusals {

  private AuditRefusals() {
    throw new AssertionError("no instances");
  }

  /**
   * @param refusals the count a producer passed; may be {@code null}
   * @return {@code null} for {@code null} and {@code 1}, the count otherwise
   * @throws IllegalArgumentException for a count below one
   */
  static Integer normalised(Integer refusals) {
    if (refusals != null && refusals < 1) {
      throw new IllegalArgumentException("refusals must be >= 1, was " + refusals);
    }
    return refusals == null || refusals == 1 ? null : refusals;
  }

  /**
   * @param refusals the stored count; may be {@code null}
   * @return {@code 1} for {@code null}, the count otherwise
   */
  static int count(Integer refusals) {
    return refusals == null ? 1 : refusals;
  }
}
