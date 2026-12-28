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

import com.vaadin.flow.component.Component;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.PendingSecondFactor;
import eu.jsentinel.jcustos.authorization.SecondFactorView;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Optional;

/**
 * A {@link SecondFactorView} that offers the security key (00.86.00, S4b; Architecture 7.1):
 * for {@link ProofMethod#SECURITY_KEY} it shows a {@link SecurityKeySecondFactor} wired to the
 * view's {@code completeLogin} and {@code reportFailedFactor}; every other factor comes from
 * {@link #otherFactorComponent(ProofMethod, PendingSecondFactor)}.
 *
 * <pre>{@code
 * @Route("second-factor")
 * @PublicRoute
 * public class MySecondFactorView extends SecurityKeySecondFactorView {
 *   @Override protected SecurityKeyCeremonies securityKeyCeremonies() { return CEREMONIES; }
 *   @Override protected Optional<Component> otherFactorComponent(ProofMethod factor,
 *                                                               PendingSecondFactor pending) {
 *     return factor == ProofMethod.RECOVERY_CODE
 *         ? Optional.of(recoveryCodeComponent(recoveryCodes, pending))
 *         : Optional.empty();
 *   }
 *   @Override protected Class<? extends Component> loginNavigationTarget() { return MyLoginView.class; }
 *   @Override public void navigateToApp() { UI.getCurrent().navigate(MainView.class); }
 * }
 * }</pre>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public abstract class SecurityKeySecondFactorView extends SecondFactorView {

  /** Assembles the view; see {@link SecondFactorView}. */
  protected SecurityKeySecondFactorView() {
    super();
  }

  /**
   * The ceremony service, tenant and origin the security key runs with.
   *
   * @return the ceremonies; non-null
   */
  protected abstract SecurityKeyCeremonies securityKeyCeremonies();

  @Override
  protected Optional<Component> factorComponent(ProofMethod factor, PendingSecondFactor pending) {
    if (factor == ProofMethod.SECURITY_KEY) {
      return Optional.of(securityKeyComponent(pending));
    }
    return otherFactorComponent(factor, pending);
  }

  /**
   * The security-key component for {@code pending}, wired to this view. Before the ceremony
   * starts and before the key's answer is checked it asks the view's
   * {@code confirmStillPending} (SC098): an expired or replaced login checks no key, and the
   * view refuses it as it does for TOTP and recovery codes.
   *
   * @param pending the pending login {@code factorComponent} received; non-null
   * @return the component
   */
  protected final Component securityKeyComponent(PendingSecondFactor pending) {
    return new SecurityKeySecondFactor(securityKeyCeremonies(), pending, this::completeLogin,
        this::reportFailedFactor, this::confirmStillPending);
  }

  /**
   * The component of a factor other than the security key. The default offers none.
   *
   * @param factor  the chosen factor; never {@link ProofMethod#SECURITY_KEY}
   * @param pending the pending login; non-null
   * @return the component, or empty
   */
  protected Optional<Component> otherFactorComponent(ProofMethod factor,
                                                     PendingSecondFactor pending) {
    return Optional.empty();
  }
}
