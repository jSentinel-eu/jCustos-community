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
package eu.jsentinel.jcustos.admin.cli;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC090 (CWE-598): the command line recognises an enrolment URL that carries its token in the
 * query, the form whose token reaches the access logs, and leaves the fragment form alone.
 */
@DisplayName("SC090 - the CLI recognises a token in the query of the enrolment URL")
class JCustosAdminCliTokenInQueryTest {

  @Test
  @DisplayName("?token= and &token= in the query are recognised")
  void queryForm() {
    assertTrue(JCustosAdminCli.tokenInQuery("https://login.example.com/enrolment?token=abc"));
    assertTrue(JCustosAdminCli.tokenInQuery("https://login.example.com/enrolment?x=1&token=abc"));
    assertTrue(JCustosAdminCli.tokenInQuery(
        "https://login.example.com/enrolment?token=abc#token=def"));
  }

  @Test
  @DisplayName("the fragment form, a bare token and other parameters are not")
  void otherForms() {
    assertFalse(JCustosAdminCli.tokenInQuery("https://login.example.com/enrolment#token=abc"));
    assertFalse(JCustosAdminCli.tokenInQuery("https://login.example.com/enrolment?lang=de#token=a"));
    assertFalse(JCustosAdminCli.tokenInQuery("https://login.example.com/enrolment?tokens=abc"));
    assertFalse(JCustosAdminCli.tokenInQuery("abc"));
    assertFalse(JCustosAdminCli.tokenInQuery(null));
  }
}
