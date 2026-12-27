/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.vaadin.routes;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.Tag;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.ErrorParameter;
import com.vaadin.flow.router.HasErrorParameter;

/**
 * SL209: error views of a denied navigation for the tests - components implementing
 * {@code HasErrorParameter<SecurityException>}, as {@code .errorView(...)} requires - and
 * classes that are no such view. Every error view is {@code Scoped}, so the class-path scan of
 * the other Browserless tests does not register it.
 */
public final class AccessDeniedTestViews {

  private AccessDeniedTestViews() {
  }

  /** An access-denied view that answers 403. */
  @eu.jsentinel.jcustos.dx.vaadin.errorviewcheck.ScopedErrorViewFilter.Scoped
  @Tag(Tag.DIV)
  public static class FirstAccessDeniedView extends Component
      implements HasErrorParameter<SecurityException> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event,
                                 ErrorParameter<SecurityException> parameter) {
      getElement().setText("first access denied");
      return HttpStatus.FORBIDDEN.code();
    }
  }

  /** A second, different access-denied view. */
  @eu.jsentinel.jcustos.dx.vaadin.errorviewcheck.ScopedErrorViewFilter.Scoped
  @Tag(Tag.DIV)
  public static class SecondAccessDeniedView extends Component
      implements HasErrorParameter<SecurityException> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event,
                                 ErrorParameter<SecurityException> parameter) {
      getElement().setText("second access denied");
      return HttpStatus.FORBIDDEN.code();
    }
  }

  /** An error view for {@code Exception}: it would take over every navigation error. */
  @eu.jsentinel.jcustos.dx.vaadin.errorviewcheck.ScopedErrorViewFilter.Scoped
  @Tag(Tag.DIV)
  public static class ExceptionErrorView extends Component
      implements HasErrorParameter<Exception> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event, ErrorParameter<Exception> parameter) {
      return HttpStatus.INTERNAL_SERVER_ERROR.code();
    }
  }

  /** A component that is no error view. */
  @Tag(Tag.DIV)
  public static class NotAnErrorView extends Component {
  }
}
