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
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.authorization.LoginContinuation;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.BiFunction;

/** The routes of the browserless tests: a login view with both entries and the second-factor view. */
final class TestViews {

  /** The wiring the views use; set by each test before it navigates. */
  static SecurityKeyFixture fixture;

  /**
   * Finds the subject of an account for the passwordless sign-in; by default the account id
   * itself (the subjects of the tests are their user names).
   */
  static BiFunction<TenantId, SubjectId, Optional<?>> subjects =
      (tenant, subject) -> Optional.of(subject.value());

  /**
   * SC020: runs in the rotation hook of {@link KeyLoginView}, after the key proved the account
   * and its version was read, before the snapshot is recorded.
   */
  static Runnable whileRotating = () -> { };

  private TestViews() {
  }

  /**
   * A login view as an application writes it: the password form of {@link LoginView} with the
   * policy-driven hook of S4a, and the passwordless button of S4b.
   */
  @Route("test/s4b-login")
  public static class KeyLoginView extends LoginView {
    boolean navigated;
    int failedReactions;
    final List<String> rotations = new ArrayList<>();
    final SecurityKeyLoginSupport passkey;

    public KeyLoginView() {
      passkey = new SecurityKeyLoginSupport(fixture.ceremonies,
          (tenant, subject) -> subjects.apply(tenant, subject), this::navigateToApp)
          .onSessionRotated((previous, current) -> {
            rotations.add(previous);
            rotations.add(current);
            whileRotating.run();
          });
      setCustomElements(passkey);
    }

    @Override public boolean checkCredentials() {
      boolean ok = SecurityKeyFixture.PASSWORD.equals(password());
      if (ok) {
        SubjectStores.subjectStore().setCurrentSubject(username(), String.class);
      }
      return ok;
    }

    @Override protected LoginContinuation afterCredentialsVerified() {
      return LoginContinuation.forAccount(fixture.evaluator, fixture.inventory(), TenantId.DEFAULT,
          SubjectId.of(username()), fixture.rolesOf(username()), KeySecondFactorView.class);
    }

    @Override public void navigateToApp() {
      navigated = true;
    }

    @Override public void reactOnFailedLogin() {
      failedReactions++;
    }
  }

  /** The second-factor view with the security key of S4b. */
  @Route("test/s4b-second-factor")
  public static class KeySecondFactorView extends SecurityKeySecondFactorView {
    boolean navigated;
    final List<String> refusals = new ArrayList<>();

    @Override protected SecurityKeyCeremonies securityKeyCeremonies() {
      return fixture.ceremonies;
    }

    @Override protected Class<? extends Component> loginNavigationTarget() {
      return KeyLoginView.class;
    }

    @Override protected void reactOnSecondFactorRefused(String code) {
      refusals.add(code);
      super.reactOnSecondFactorRefused(code);
    }

    @Override public void navigateToApp() {
      navigated = true;
    }
  }
}
