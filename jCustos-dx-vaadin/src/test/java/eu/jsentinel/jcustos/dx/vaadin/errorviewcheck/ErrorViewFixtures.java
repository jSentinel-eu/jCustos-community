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
package eu.jsentinel.jcustos.dx.vaadin.errorviewcheck;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.ErrorParameter;
import com.vaadin.flow.router.HasErrorParameter;
import com.vaadin.flow.router.ParentLayout;
import com.vaadin.flow.router.RouterLayout;

import java.io.Serial;

/**
 * Error views and layouts for the SB62 diagnostic. Each error view handles an exception type
 * of its own, so Vaadin accepts them side by side in one route registry.
 */
final class ErrorViewFixtures {

  private ErrorViewFixtures() {
  }

  /** The application shell, restricted to administrators. */
  @RequiresRole("ADMIN")
  public static class AdminShell extends Div implements RouterLayout {
  }

  /** A layout nested in the restricted shell. */
  @ParentLayout(AdminShell.class)
  public static class InnerShell extends Div implements RouterLayout {
  }

  /** A layout without a restriction. */
  public static class PublicShell extends Div implements RouterLayout {
  }

  /** Raised for the access-denied page. */
  public static class AreaDenied extends RuntimeException {
    @Serial
    private static final long serialVersionUID = 1L;
  }

  /** Raised for the error view that is restricted itself. */
  public static class StaffFailure extends RuntimeException {
    @Serial
    private static final long serialVersionUID = 1L;
  }

  /** Raised for the unrestricted error view. */
  public static class PlainFailure extends RuntimeException {
    @Serial
    private static final long serialVersionUID = 1L;
  }

  /** The access-denied page, rendered two layouts deep in the restricted shell. */
  @ScopedErrorViewFilter.Scoped
  @ParentLayout(InnerShell.class)
  public static class AccessDeniedView extends Div implements HasErrorParameter<AreaDenied> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event, ErrorParameter<AreaDenied> parameter) {
      return HttpStatus.FORBIDDEN.code();
    }
  }

  /** An error view without a layout that carries a restriction of its own. */
  @ScopedErrorViewFilter.Scoped
  @RequiresRole("STAFF")
  public static class StaffErrorView extends Div implements HasErrorParameter<StaffFailure> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event, ErrorParameter<StaffFailure> parameter) {
      return HttpStatus.INTERNAL_SERVER_ERROR.code();
    }
  }

  /** An error view in a layout without a restriction. */
  @ScopedErrorViewFilter.Scoped
  @ParentLayout(PublicShell.class)
  public static class PlainErrorView extends Div implements HasErrorParameter<PlainFailure> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event, ErrorParameter<PlainFailure> parameter) {
      return HttpStatus.INTERNAL_SERVER_ERROR.code();
    }
  }
}
