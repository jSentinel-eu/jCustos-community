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
package eu.jsentinel.jcustos.bruteforce;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** S3: the stable codes of {@link SignInPath}, their parsing and the audit roles per path. */
@DisplayName("S3 - SignInPath: codes, parsing, audit roles")
class SignInPathTest {

  @Test
  @DisplayName("the five paths and their stable codes")
  void codes() {
    assertEquals(List.of("password", "security-key", "totp", "recovery-code", "enrolment-link"),
        Arrays.stream(SignInPath.values()).map(SignInPath::code).toList());
  }

  @Test
  @DisplayName("parse reads the code, the constant name, any case and surrounding blanks")
  void parse() {
    for (SignInPath path : SignInPath.values()) {
      assertEquals(path, SignInPath.parse(path.code()).getOrThrow());
      assertEquals(path, SignInPath.parse(" " + path.name() + " ").getOrThrow());
    }
    assertEquals(SignInPath.SECURITY_KEY, SignInPath.parse("Security-Key").getOrThrow());
  }

  @Test
  @DisplayName("an unknown or missing code is a failure that does not echo the input")
  void parseFailures() {
    for (String text : new String[] {null, "", "  ", "sms", "<script>"}) {
      String error = SignInPath.parse(text).fold(ok -> "", e -> e);
      assertTrue(error.startsWith("unknown sign-in path"), String.valueOf(text));
      assertTrue(!error.contains("<script>"));
    }
  }

  @Test
  @DisplayName("audit roles: unchanged for the password, suffixed by the code otherwise")
  void auditRoles() {
    assertEquals(LoginAttemptAdministration.AUDIT_ROLE_ACCOUNT_LOCKOUT,
        SignInPath.PASSWORD.accountLockoutAuditRole());
    assertEquals(LoginAttemptAdministration.AUDIT_ROLE_ADDRESS_LOCKOUT,
        SignInPath.PASSWORD.addressLockoutAuditRole());
    assertEquals("jcustos:login-lockout:totp", SignInPath.TOTP.accountLockoutAuditRole());
    assertEquals("jcustos:address-lockout:enrolment-link",
        SignInPath.ENROLMENT_LINK.addressLockoutAuditRole());
  }
}
