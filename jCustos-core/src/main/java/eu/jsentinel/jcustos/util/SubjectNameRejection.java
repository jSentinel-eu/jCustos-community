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
package eu.jsentinel.jcustos.util;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Why a {@link SubjectNamePolicy} refuses a user name (SC060).
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public enum SubjectNameRejection {

  /** The name is empty once canonicalised: nothing but whitespace or invisible characters. */
  EMPTY("subject-name/empty"),

  /**
   * The name holds a control, format, private-use or unassigned character, or an unpaired
   * surrogate.
   */
  INVALID_CHARACTER("subject-name/invalid-character"),

  /** The name mixes scripts beyond UTS #39 "Highly Restrictive", such as Latin and Cyrillic. */
  MIXED_SCRIPTS("subject-name/mixed-scripts");

  private final String code;

  SubjectNameRejection(String code) {
    this.code = code;
  }

  /**
   * @return the stable code of the refusal, for logs and error responses; it names no part of
   *     the refused name
   */
  public String code() {
    return code;
  }
}
