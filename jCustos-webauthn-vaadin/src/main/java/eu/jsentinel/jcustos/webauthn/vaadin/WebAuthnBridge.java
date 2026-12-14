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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.Tag;
import com.vaadin.flow.component.dependency.JsModule;
import com.vaadin.flow.function.SerializableConsumer;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.Serial;
import java.util.Objects;

/**
 * The bridge between Vaadin and {@code navigator.credentials} (00.86.00, S4b; Architecture
 * 7.1). It loads the JavaScript module {@value #MODULE} and calls
 * {@code navigator.credentials.create()} or {@code get()} through {@code Element.executeJs};
 * the browser's answer comes back as the result of that call - over Vaadin's UIDL channel,
 * which Vaadin's CSRF token protects (Architecture 6.10). There is no HTTP endpoint of its own.
 *
 * <p>The module uses {@code PublicKeyCredential.parseCreationOptionsFromJSON},
 * {@code parseRequestOptionsFromJSON} and {@code toJSON()} where the browser has them and its own
 * base64url conversion otherwise. It answers with one string (see {@link WebAuthnClientOutcome})
 * and reports cancellation ({@code NotAllowedError}), {@code InvalidStateError}, a browser
 * without WebAuthn and an insecure context as cases of their own.</p>
 *
 * <p>The bridge is an invisible element; the components of this module add it to themselves.
 * It decides nothing: every {@link WebAuthnClientOutcome.Credential} goes to the ceremony
 * service, which verifies it.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@Tag(WebAuthnBridge.TAG)
@JsModule(WebAuthnBridge.MODULE)
public class WebAuthnBridge extends Component implements HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** The element name of the bridge. */
  public static final String TAG = "jcustos-webauthn-bridge";

  /** The JavaScript module of the bridge, below {@code META-INF/resources/frontend}. */
  public static final String MODULE = "./jcustos/webauthn.js";

  /** The JavaScript expression of a registration; {@code $0} is the options JSON. */
  public static final String CREATE_EXPRESSION = "return window.jcustosWebAuthn.create($0)";

  /** The JavaScript expression of a sign-in; {@code $0} is the options JSON. */
  public static final String GET_EXPRESSION = "return window.jcustosWebAuthn.get($0)";

  /** An invisible bridge. */
  public WebAuthnBridge() {
    // not setVisible(false): Vaadin holds back JavaScript calls on a hidden element
    getElement().getStyle().set("display", "none");
  }

  /**
   * Runs {@code navigator.credentials.create()} with the options of a registration.
   *
   * @param optionsJson the {@code publicKeyOptionsJson} of the ceremony; non-null
   * @param callback    receives the outcome, once; non-null
   */
  public void create(String optionsJson, SerializableConsumer<WebAuthnClientOutcome> callback) {
    call(CREATE_EXPRESSION, optionsJson, callback);
  }

  /**
   * Runs {@code navigator.credentials.get()} with the options of a sign-in.
   *
   * @param optionsJson the {@code publicKeyOptionsJson} of the ceremony; non-null
   * @param callback    receives the outcome, once; non-null
   */
  public void get(String optionsJson, SerializableConsumer<WebAuthnClientOutcome> callback) {
    call(GET_EXPRESSION, optionsJson, callback);
  }

  private void call(String expression, String optionsJson,
                    SerializableConsumer<WebAuthnClientOutcome> callback) {
    Objects.requireNonNull(optionsJson, "optionsJson must not be null");
    Objects.requireNonNull(callback, "callback must not be null");
    getElement().executeJs(expression, optionsJson).then(String.class,
        answer -> deliver(callback, WebAuthnClientOutcome.parse(answer)),
        error -> {
          // the message comes from the browser; only its presence is logged
          logger().warn("webauthn/bridge-failed: the JavaScript call of the bridge failed");
          deliver(callback, new WebAuthnClientOutcome.Failed("javascript-error"));
        });
  }

  private void deliver(SerializableConsumer<WebAuthnClientOutcome> callback,
                       WebAuthnClientOutcome outcome) {
    try {
      callback.accept(outcome);
    } catch (RuntimeException callbackFailure) {
      logger().warn("webauthn/bridge-callback-failed: {}", callbackFailure.getClass().getName());
    }
  }
}
