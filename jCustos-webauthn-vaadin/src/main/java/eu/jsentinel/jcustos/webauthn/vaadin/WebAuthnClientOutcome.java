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
package eu.jsentinel.jcustos.webauthn.vaadin;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.Serializable;
import java.util.Objects;

/**
 * What the browser answered to a {@link WebAuthnBridge} call (00.86.00, S4b; Architecture 7.1):
 * the credential JSON of the authenticator, or why there is none. Cancellation,
 * {@code InvalidStateError}, a browser without WebAuthn and an insecure context are cases of
 * their own, so the adapters can tell the user what happened; none of them has been checked by
 * the server - only {@link Credential} goes on to the ceremony service.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface WebAuthnClientOutcome extends Serializable
    permits WebAuthnClientOutcome.Credential, WebAuthnClientOutcome.Cancelled,
            WebAuthnClientOutcome.AlreadyRegistered, WebAuthnClientOutcome.Unsupported,
            WebAuthnClientOutcome.InsecureContext, WebAuthnClientOutcome.Failed {

  /** Prefix of a successful answer of the JavaScript module. */
  String OK_PREFIX = "ok:";
  /** Prefix of a failed answer of the JavaScript module. */
  String ERROR_PREFIX = "error:";
  /**
   * Upper bound on the length of an answer, in characters. A {@code PublicKeyCredential} with
   * an attestation chain stays far below it; anything longer is refused unread (CWE-770).
   */
  int MAX_ANSWER_LENGTH = 64 * 1024;

  /**
   * The authenticator answered; the JSON still has to be verified by the ceremony service.
   *
   * @param json the {@code PublicKeyCredential} as JSON ({@code toJSON()} form); non-blank
   */
  record Credential(String json) implements WebAuthnClientOutcome {
    /** Validates the component. */
    public Credential {
      Objects.requireNonNull(json, "json must not be null");
      if (json.isBlank()) {
        throw new IllegalArgumentException("json must not be blank");
      }
    }

    @Override
    public String toString() {
      // the JSON names the key and carries client data (CWE-532)
      return "Credential[length=" + json.length() + "]";
    }
  }

  /** The user cancelled, the dialog timed out or no key was offered ({@code NotAllowedError}). */
  record Cancelled() implements WebAuthnClientOutcome {
  }

  /** The authenticator already holds a key of this account ({@code InvalidStateError}). */
  record AlreadyRegistered() implements WebAuthnClientOutcome {
  }

  /** The browser has no WebAuthn. */
  record Unsupported() implements WebAuthnClientOutcome {
  }

  /** The page is no secure context (HTTPS, or {@code localhost}); WebAuthn is not available. */
  record InsecureContext() implements WebAuthnClientOutcome {
  }

  /**
   * The call failed for another reason - the browser reported another error, the answer could
   * not be read, or the JavaScript call itself failed.
   *
   * @param reason a short token without client data, for the log; non-null
   */
  record Failed(String reason) implements WebAuthnClientOutcome {
    /** Validates the component. */
    public Failed {
      Objects.requireNonNull(reason, "reason must not be null");
    }
  }

  /**
   * Reads the single string the JavaScript module answers with: {@code ok:<json>} or
   * {@code error:<token>}. Anything else, an empty credential or an answer longer than
   * {@link #MAX_ANSWER_LENGTH} is {@link Failed}.
   *
   * @param answer the answer; may be {@code null}
   * @return the outcome, never {@code null}
   */
  static WebAuthnClientOutcome parse(String answer) {
    if (answer == null) {
      return new Failed("no-answer");
    }
    if (answer.length() > MAX_ANSWER_LENGTH) {
      return new Failed("too-large");
    }
    if (answer.startsWith(OK_PREFIX)) {
      String json = answer.substring(OK_PREFIX.length());
      return json.isBlank() ? new Failed("empty-credential") : new Credential(json);
    }
    if (answer.startsWith(ERROR_PREFIX)) {
      return switch (answer.substring(ERROR_PREFIX.length())) {
        case "cancelled" -> new Cancelled();
        case "invalid-state" -> new AlreadyRegistered();
        case "unsupported" -> new Unsupported();
        case "insecure-context" -> new InsecureContext();
        default -> new Failed("browser-error");
      };
    }
    return new Failed("unreadable-answer");
  }
}
