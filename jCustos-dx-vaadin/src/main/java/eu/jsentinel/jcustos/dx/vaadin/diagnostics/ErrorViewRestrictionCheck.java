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
package eu.jsentinel.jcustos.dx.vaadin.diagnostics;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.impl.RouteRestrictionResolver;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.router.RouterLayout;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.startup.ApplicationRouteRegistry;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static java.util.Objects.requireNonNull;

/**
 * Finds the application error views a restriction applies to (SB62, CWE-636, CWE-285).
 * <p>
 * The authorisation listener enforces a restriction on an error view
 * ({@code HasErrorParameter}) and on every {@code RouterLayout} the error view is rendered
 * in. A visitor that restriction denies is not shown the error view: its own error view is
 * the error view for the denial, so the listener aborts the error navigation and Vaadin falls
 * back to its built-in error page. The typical cause is an access-denied or not-found page
 * that carries {@code @ParentLayout} of the restricted application shell. The bootstrap and
 * the diagnostics report each such error view, so it can be moved out of the restricted
 * layout before the first visitor ends on Vaadin's error page.
 * <p>
 * The check reads the error views of the application-scope route registry at the moment it
 * runs, and resolves restrictions with the same {@link RouteRestrictionResolver} the listener
 * uses.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class ErrorViewRestrictionCheck {

  /**
   * An error view a restriction applies to.
   *
   * @param errorView    the error view class
   * @param restrictedBy the classes that carry the restriction - layouts of the error view
   *                     (outermost first) and the error view itself; never empty
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public record RestrictedErrorView(Class<?> errorView, List<Class<?>> restrictedBy) {

    /** Validates and copies the components. */
    public RestrictedErrorView {
      requireNonNull(errorView, "errorView must not be null");
      requireNonNull(restrictedBy, "restrictedBy must not be null");
      restrictedBy = List.copyOf(restrictedBy);
      if (restrictedBy.isEmpty()) {
        throw new IllegalArgumentException("restrictedBy must not be empty");
      }
    }
  }

  private ErrorViewRestrictionCheck() {
    // utility
  }

  /**
   * Checks every error view registered in the application-scope route registry.
   *
   * @return the restricted error views, ordered by class name, as success; a failure with
   *     the reason when the registry cannot be read - no {@code VaadinService} is current, as
   *     in a {@code ServletContextListener} or a {@code main} method
   */
  public static Result<List<RestrictedErrorView>, String> check() {
    Collection<Class<? extends Component>> errorViews;
    try {
      VaadinService service = VaadinService.getCurrent();
      if (service == null) {
        return Result.failure("no VaadinService is current");
      }
      errorViews = List.copyOf(ApplicationRouteRegistry.getInstance(service.getContext())
          .getConfiguration().getExceptionHandlers().values());
    } catch (RuntimeException unreadable) {
      return Result.failure("the route registry could not be read: "
          + unreadable.getClass().getSimpleName());
    }
    return Result.success(check(errorViews));
  }

  /**
   * Checks the given error views.
   *
   * @param errorViews the error view classes; non-null, duplicates are checked once
   * @return the restricted error views, ordered by class name; empty when none is restricted
   */
  public static List<RestrictedErrorView> check(Collection<? extends Class<?>> errorViews) {
    requireNonNull(errorViews, "errorViews must not be null");
    RouteRestrictionResolver resolver = new RouteRestrictionResolver();
    Set<Class<?>> distinct = new LinkedHashSet<>(errorViews);
    List<RestrictedErrorView> restricted = new ArrayList<>();
    distinct.stream()
        .sorted(Comparator.comparing(Class::getName))
        .forEach(errorView -> {
          List<Class<?>> restrictedBy = restrictedBy(resolver, errorView);
          if (!restrictedBy.isEmpty()) {
            restricted.add(new RestrictedErrorView(errorView, restrictedBy));
          }
        });
    return List.copyOf(restricted);
  }

  /**
   * Lists the classes of the error view's chain - outermost layout first, the error view
   * last - that carry a restriction. A class with conflicting restrictions counts as
   * restricted: the listener rejects it at run time as well.
   */
  private static List<Class<?>> restrictedBy(RouteRestrictionResolver resolver,
                                             Class<?> errorView) {
    List<Class<? extends RouterLayout>> layouts =
        RouteRestrictionResolver.errorViewLayoutChain(errorView);
    List<Class<?>> chain = new ArrayList<>();
    for (int i = layouts.size() - 1; i >= 0; i--) {
      chain.add(layouts.get(i));
    }
    chain.add(errorView);
    List<Class<?>> restrictedBy = new ArrayList<>();
    for (Class<?> type : chain) {
      try {
        if (!resolver.resolve(type, List.of()).isEmpty()) {
          restrictedBy.add(type);
        }
      } catch (IllegalStateException conflicting) {
        restrictedBy.add(type);
      }
    }
    return restrictedBy;
  }

  /**
   * Message of the finding {@link VaadinDiagnosticContributor#ERROR_VIEW_RESTRICTED}, shared
   * with the bootstrap.
   *
   * @param finding the restricted error view
   * @return the finding's message
   */
  public static String message(RestrictedErrorView finding) {
    requireNonNull(finding, "finding must not be null");
    return "The error view " + finding.errorView().getName() + " is rendered under a "
        + "restriction (declared on " + finding.restrictedBy().stream().map(Class::getName)
        .toList() + "). A visitor that restriction denies never sees this error view: the "
        + "error navigation is aborted and Vaadin shows its built-in error page instead.";
  }
}
