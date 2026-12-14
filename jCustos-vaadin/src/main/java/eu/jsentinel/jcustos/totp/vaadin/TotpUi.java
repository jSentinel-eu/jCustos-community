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
package eu.jsentinel.jcustos.totp.vaadin;

import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import eu.jsentinel.jcustos.session.SessionId;

import java.util.Optional;

/**
 * What the TOTP components share: the code field, the reading of a typed code and the counter
 * key of the TOTP path.
 */
final class TotpUi {

  /** Longest input the code field takes: eight digits with blanks between groups. */
  static final int MAX_CODE_INPUT = 11;

  private TotpUi() {
  }

  /**
   * A field for a TOTP code: digits and blanks only, no spell check, the browser's
   * {@code one-time-code} autofill and a numeric keyboard on mobile devices.
   */
  static TextField codeField(String id) {
    TextField field = new TextField();
    field.setId(id);
    field.setAllowedCharPattern("[0-9 ]");
    field.setMaxLength(MAX_CODE_INPUT);
    field.getElement().setAttribute("autocomplete", "one-time-code");
    field.getElement().setAttribute("inputmode", "numeric");
    field.getElement().setAttribute("spellcheck", "false");
    return field;
  }

  /**
   * The typed code without blanks (TOTP concept A.2; apps show "123 456"); empty when nothing
   * but blanks was typed. The services ignore blanks as well - removing them here keeps the
   * field's value out of the comparison either way.
   */
  static Optional<SecretValue> codeOf(String typed) {
    if (typed == null) {
      return Optional.empty();
    }
    StringBuilder digits = new StringBuilder(typed.length());
    for (int i = 0; i < typed.length(); i++) {
      char c = typed.charAt(i);
      if (!Character.isWhitespace(c) && !Character.isSpaceChar(c)) {
        digits.append(c);
      }
    }
    if (digits.isEmpty()) {
      return Optional.empty();
    }
    SecretValue code = SecretValue.ofString(digits.toString());
    digits.setLength(0);
    return Optional.of(code);
  }

  /**
   * The counter key of the TOTP path: the account's subject id - the same for the sign-in, the
   * step-up and the confirmation of an enrolment, so that the five failures of the path count
   * per account (TOTP concept A.5) - with the client address and the session for the audit.
   */
  static LoginAttemptContext attempt(SubjectId subject, String sessionId) {
    return LoginAttemptContext.now(subject.value(), VaadinClientAddress.current().orElse(null),
        sessionId);
  }

  /** The key of the current session in the assurance store; empty without a session. */
  static Optional<SessionId> currentSession() {
    VaadinSession session = VaadinSession.getCurrent();
    return session == null
        ? Optional.empty()
        : VaadinAuthenticationAssurance.sessionIdOf(session);
  }
}
