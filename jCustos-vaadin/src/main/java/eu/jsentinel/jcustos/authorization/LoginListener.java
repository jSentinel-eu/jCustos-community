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
package eu.jsentinel.jcustos.authorization;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.impl.RouteRestrictionResolver;
import eu.jsentinel.jcustos.authorization.impl.VaadinNavigationAccessDecisionMapper;
import eu.jsentinel.jcustos.authorization.navigation.NavigationAccessDecision;
import eu.jsentinel.jcustos.authorization.navigation.NavigationAccessDecisionService;
import eu.jsentinel.jcustos.authorization.navigation.NavigationJCustosContext;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterListener;
import com.vaadin.flow.router.RouterLayout;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serial;
import java.util.List;


/**
 * The final implementation inside a project must be "activated" with its FQN
 * in a file META-INF/services/eu.jsentinel.jcustos.authorization.LoginListener.
 * <p>
 * Delegates authentication-phase navigation decisions to
 * {@link NavigationAccessDecisionService}, keeping this class as a thin
 * Vaadin adapter.
 * <p>
 * <strong>Serialisation (ER42, CWE-579):</strong> the listener is registered on every UI by
 * {@code ApplicationServiceInitListener} and travels with the Vaadin session when the container
 * persists or replicates it. Its collaborators are transient and rebuilt on deserialisation, so
 * a deserialised listener decides as the original. Fields a subclass adds must be serialisable
 * or transient as well.
 *
 * @param <U> the type that is used for the subject in the current project. It is the same as
 *            the result type of the method - public Class U  subjectType();
 */
public abstract class LoginListener<U>
    implements BeforeEnterListener, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /**
   * Decision service for authentication-phase navigation checks. Transient, as are the other
   * collaborators: none of them is serialisable (ER42); rebuilt on deserialisation.
   */
  private transient NavigationAccessDecisionService decisionService;

  /**
   * Resolves the restrictions of a navigation - the same class the
   * {@code AuthorizationListener} enforces with (JS-SEC-154), so both listeners agree on
   * what "restricted" means: a restriction on the target, inherited, composed, or declared
   * on a layout of the chain.
   */
  private transient RouteRestrictionResolver restrictions;

  /** Maps authentication-phase decisions to Vaadin navigation operations. */
  private transient VaadinNavigationAccessDecisionMapper decisionMapper;

  /** Creates a new login listener. */
  protected LoginListener() {
    initCollaborators();
  }

  /**
   * ER42 (CWE-579): rebuilds the transient collaborators, so a listener serialised with its UI
   * decides on the node it is deserialised on exactly as the original did. Until 00.87.00
   * serialising a UI with the login listener failed with
   * {@link java.io.NotSerializableException}.
   *
   * @param in the stream the listener is read from
   * @throws IOException            if the stream cannot be read
   * @throws ClassNotFoundException if a class of the serialised form cannot be found
   */
  @Serial
  private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
    in.defaultReadObject();
    initCollaborators();
  }

  private void initCollaborators() {
    decisionService = new NavigationAccessDecisionService();
    restrictions = new RouteRestrictionResolver();
    decisionMapper = new VaadinNavigationAccessDecisionMapper();
  }

  @Override
  public void beforeEnter(BeforeEnterEvent beforeEnterEvent) {
    final Class<?> navigationTarget = beforeEnterEvent.getNavigationTarget();
    final boolean isRestricted =
        isRestrictedTarget(navigationTarget, beforeEnterEvent.getLayouts());
    final boolean isLoginView = navigationTarget.equals(loginNavigationTarget());
    // JS-SEC-097 (CWE-1041): the shared facade. A subject store that cannot be resolved or
    // read counts as "no subject": a restricted target goes to the login view, never past
    // it. Until 00.84.00 the lookup threw out of the navigation instead.
    final boolean subjectAvailable = CurrentSubject.current().isPresent();

    NavigationJCustosContext ctx = new NavigationJCustosContext(
        navigationTarget, isRestricted, subjectAvailable, isLoginView);

    NavigationAccessDecision decision = decisionService.evaluateAuthentication(ctx);

    handleAllowedDecision(decision, navigationTarget, isRestricted);
    decisionMapper.apply(
        decision,
        beforeEnterEvent,
        this::loginNavigationTarget,
        this::defaultNavigationTarget);
  }

  private void handleAllowedDecision(NavigationAccessDecision decision,
                                     Class<?> navigationTarget,
                                     boolean isRestricted) {
    if (decision instanceof NavigationAccessDecision.Allowed) {
      if (!isRestricted) {
        notARestrictedTarget(navigationTarget);
      } else {
        logger().info("User is already logged in");
      }
    }
  }

  private boolean isRestrictedTarget(Class<?> navigationTarget,
                                     List<Class<? extends RouterLayout>> layouts) {
    return !restrictions.resolve(navigationTarget, layouts).isEmpty();
  }

  /**
   * Called when no restriction applies to the navigation: neither the navigation target
   * nor a router layout it is rendered in carries a restriction annotation. Until 00.84.00
   * only the target was looked at, so the method was also called for a route protected
   * through its layout (JS-SEC-154).
   *
   * @param navigationTarget the unrestricted target class
   */
  public abstract void notARestrictedTarget(Class<?> navigationTarget);

  /**
   * The LoginView that should be used.
   *
   * @return the class with the Route Annotation for the login view
   */
  public abstract Class<? extends LoginView> loginNavigationTarget();


  /**
   * The class with the Route Annotation that will point to the default view in the current project.
   * Mostly this is the view that should be used after a login.
   *
   * @return the class with the Route Annotation for the default (main) view
   */
  public abstract Class<? extends Component> defaultNavigationTarget();
}
