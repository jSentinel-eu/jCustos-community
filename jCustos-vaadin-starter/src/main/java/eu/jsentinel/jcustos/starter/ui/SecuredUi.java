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
package eu.jsentinel.jcustos.starter.ui;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.ActionDenied;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.components.ComponentTarget;
import eu.jsentinel.jcustos.components.SecuredBindingRegistry;
import eu.jsentinel.jcustos.components.SecuredButton;
import eu.jsentinel.jcustos.components.SecuredMenuItem;
import eu.jsentinel.jcustos.components.SecuredRouterLink;
import eu.jsentinel.jcustos.components.SecuredVisibility;
import eu.jsentinel.jcustos.components.SecuredVisibilityMode;
import eu.jsentinel.jcustos.starter.stepup.StepUpGuard;
import com.vaadin.flow.component.ClickNotifier;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.ComponentEventListener;
import com.vaadin.flow.component.ClickEvent;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.contextmenu.MenuItem;
import com.vaadin.flow.component.menubar.MenuBar;
import com.vaadin.flow.router.RouterLink;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;

/**
 * Declarative fluent builders over the V00.71 {@link SecuredButton},
 * {@link SecuredRouterLink} and {@link SecuredMenuItem} components.
 *
 * <p>Discipline:
 * <ul>
 *   <li>Exactly one of {@code requiresRole}, {@code requiresPermission}
 *       or {@code requiresPolicy} must be set before {@code build()}.</li>
 *   <li>{@code requiresRole} and {@code requiresPermission} need at least
 *       one name. An empty array - typically read from configuration -
 *       is rejected with {@link IllegalArgumentException} instead of
 *       meaning "everyone, including anonymous visitors" (JS-SEC-135).</li>
 *   <li>Exactly one of {@code hideWhenDenied()} or
 *       {@code disableWhenDenied()} may be set.</li>
 *   <li>Single-use: a second {@code build()} throws.</li>
 *   <li>{@code requiresPolicy(...)} evaluates the named policy through
 *       {@code PolicyRegistry} (V00.73). The component's visibility is
 *       set per the chosen {@code hideWhenDenied()} /
 *       {@code disableWhenDenied()} mode on every attach. See
 *       {@code PolicyVisibility} (package-private) for the differentiated
 *       log codes ({@code secured-ui/no-subject},
 *       {@code secured-ui/policy-denied},
 *       {@code secured-ui/unknown-policy},
 *       {@code secured-ui/step-up-required}).</li>
 * </ul>
 *
 * <p>The builders decide what a control <em>shows</em>. A click listener passed to
 * {@code button(...).onClick(...)} runs whenever Vaadin delivers the click.
 * {@link #action(Component, ComponentEventListener) action(...)} also decides what a click
 * <em>does</em>: it evaluates the requirement again when the click arrives and refuses it when
 * the subject no longer satisfies it (since 00.84.00). Since 00.86.00 (S5b) an action with
 * {@code requiresPolicy(...)} whose policy lacks only a fresh proof
 * ({@code JCustosPolicies.requireFreshProof}) stays usable while the UI has a
 * {@link StepUpGuard}: the click opens the step-up dialog, and after the proof the policy is
 * evaluated again and the click repeated only when it allows it now. Without a guard the
 * action is refused as before.
 *
 * <p>Every binding registers with the {@code SecuredBindingRegistry} of its UI, so
 * {@code SecuredVisibility.refreshAll(UI)} evaluates all of them again after a change of the
 * subject's roles (R8, JS-SEC-167).
 *
 * @since 00.72.00
 */
public final class SecuredUi {

  private SecuredUi() {
  }

  public static SecuredButtonBuilder button(String label) {
    return new SecuredButtonBuilder(label);
  }

  public static SecuredRouterLinkBuilder link() {
    return new SecuredRouterLinkBuilder();
  }

  public static SecuredMenuItemBuilder menuItem(MenuBar parent, String label) {
    return new SecuredMenuItemBuilder(parent, label);
  }

  /**
   * V00.74: generic builder that secures any Vaadin {@link Component}.
   * Use this for {@code FormLayout}, {@code Details}, {@code Tab},
   * {@code Dialog}, {@code Notification} or anything else with a
   * {@code setVisible} / {@code setEnabled} surface.
   *
   * <p>Returns the underlying component from {@code bind()} so the
   * builder fits cleanly into layout-construction chains:
   *
   * <pre>
   *   FormLayout form = new FormLayout();
   *   layout.add(SecuredUi.component(form).requiresRole("ADMIN").bind());
   * </pre>
   *
   * <p>The binding protects the component and its children. It does not protect content that a
   * parent container assigns to the component: the content of a {@code TabSheet} tab, or what
   * a {@code SelectedChangeListener} of {@code Tabs} shows when the tab is selected. Since
   * 00.84.30 a denied component is disabled in both modes where it supports
   * {@code HasEnabled}, so {@code Tabs} refuses a client-side selection of a denied
   * {@code Tab} (SB64). Bind the content container with the same requirement as well:
   *
   * <pre>
   *   Div adminPanel = new Div();
   *   Tab adminTab = sheet.add("Administration", adminPanel);
   *   SecuredUi.component(adminTab).requiresRole("ADMIN").bind();
   *   SecuredUi.component(adminPanel).requiresRole("ADMIN").bind();
   * </pre>
   *
   * @param component non-null Vaadin component
   * @param <C>       concrete component type — preserved through bind()
   * @return secured-component builder
   * @since 00.74.00
   */
  public static <C extends Component> SecuredComponentBuilder<C> component(C component) {
    return new SecuredComponentBuilder<>(component);
  }

  /**
   * Secures what a click <em>does</em>, not only what the control shows (JS-SEC-168,
   * CWE-1188). The requirement is evaluated when the control is bound, on every attach, from
   * {@code SecuredVisibility.refreshAll(UI)} - and once more when a click arrives. Only a click
   * of a subject that satisfies the requirement at that moment reaches {@code onClick}.
   * <p>
   * A control rendered while the subject held a permission stays clickable in the browser
   * until the page is refreshed, also after the permission was withdrawn. Vaadin refuses
   * events of a disabled or hidden component, but it does not know that this one should have
   * been disabled by now. A refused click does not run {@code onClick}; the control is
   * re-evaluated at once (disabled or hidden, as configured), the refusal is logged as
   * {@code secured-ui/action-refused} and audited as {@link ActionDenied}, whose action names
   * the requirement - {@code requiresPermission(doc:delete)}, for example.
   * <pre>
   *   Button delete = SecuredUi.action(new Button("Delete"), click -> documents.delete(id))
   *       .requiresPermission("doc:delete")
   *       .bind();
   * </pre>
   * The default on denial is {@code disableWhenDenied()}, as for {@link #button(String)}. The
   * service behind {@code onClick} still enforces its own rules; this is the guard of the UI
   * event, not of the operation.
   *
   * @param component the clickable control - a {@link Button}, or any component with
   *                  {@link ClickNotifier}; non-null
   * @param onClick   what a permitted click does; non-null
   * @param <C>       the component type, preserved through {@code bind()}
   * @return the action builder
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public static <C extends Component & ClickNotifier<C>> SecuredActionBuilder<C> action(
      C component, ComponentEventListener<ClickEvent<C>> onClick) {
    return new SecuredActionBuilder<>(component, onClick);
  }


  /** Common configuration shared by the three builders. */
  abstract static class AbstractSecuredUiBuilder<B extends AbstractSecuredUiBuilder<B>> {
    Set<RoleName> roles;
    Set<PermissionName> permissions;
    String policyName;
    SecuredVisibilityMode mode;
    boolean used;

    @SuppressWarnings("unchecked")
    final B self() {
      return (B) this;
    }

    /**
     * Requires every listed role.
     *
     * @param roleNames at least one role name
     * @return this builder
     * @throws IllegalArgumentException if no role name is given (JS-SEC-135)
     */
    public B requiresRole(String... roleNames) {
      Objects.requireNonNull(roleNames, "roleNames");
      // JS-SEC-135 (CWE-636, CWE-863): an empty array used to yield an empty requirement,
      // which admitted every visitor - anonymous ones included.
      if (roleNames.length == 0) {
        throw new IllegalArgumentException(
            "requiresRole(...) needs at least one role; an empty requirement would not "
                + "restrict the component at all (JS-SEC-135)");
      }
      assertNoCheckYet();
      Set<RoleName> tmp = new LinkedHashSet<>();
      for (String r : roleNames) {
        tmp.add(new RoleName(Objects.requireNonNull(r, "role")));
      }
      this.roles = tmp;
      return self();
    }

    /**
     * Requires every listed permission.
     *
     * @param permissionNames at least one permission name
     * @return this builder
     * @throws IllegalArgumentException if no permission name is given (JS-SEC-135)
     */
    public B requiresPermission(String... permissionNames) {
      Objects.requireNonNull(permissionNames, "permissionNames");
      // JS-SEC-135 (CWE-636, CWE-863): see requiresRole.
      if (permissionNames.length == 0) {
        throw new IllegalArgumentException(
            "requiresPermission(...) needs at least one permission; an empty requirement "
                + "would not restrict the component at all (JS-SEC-135)");
      }
      assertNoCheckYet();
      Set<PermissionName> tmp = new LinkedHashSet<>();
      for (String p : permissionNames) {
        tmp.add(new PermissionName(Objects.requireNonNull(p, "permission")));
      }
      this.permissions = tmp;
      return self();
    }

    public B requiresPolicy(String policy) {
      Objects.requireNonNull(policy, "policy");
      assertNoCheckYet();
      this.policyName = policy;
      return self();
    }

    public B hideWhenDenied() {
      assertModeNotSet();
      this.mode = SecuredVisibilityMode.HIDE;
      return self();
    }

    public B disableWhenDenied() {
      assertModeNotSet();
      this.mode = SecuredVisibilityMode.DISABLE;
      return self();
    }

    final SecuredVisibility.Requirement requirement() {
      if (roles == null && permissions == null && policyName == null) {
        throw new IllegalStateException(
            "Exactly one of requiresRole / requiresPermission / requiresPolicy must be set");
      }
      // V00.73: policy path is handled by PolicyVisibility; only the
      // role/permission path uses SecuredVisibility.Requirement.
      SecuredVisibility.Requirement requirement = new SecuredVisibility.Requirement(roles, permissions);
      // JS-SEC-135 (CWE-636, CWE-863): the role/permission path never hands out an empty
      // requirement - the setters reject an empty array, this is the second line.
      if (!isPolicyMode() && requirement.isEmpty()) {
        throw new IllegalStateException(
            "requiresRole / requiresPermission must name at least one role or permission");
      }
      return requirement;
    }

    /** @return {@code true} when {@code requiresPolicy(...)} was set. */
    final boolean isPolicyMode() {
      return policyName != null;
    }

    final String policyName() {
      return policyName;
    }

    final SecuredVisibilityMode modeOrDefault(SecuredVisibilityMode defaultMode) {
      return mode == null ? defaultMode : mode;
    }

    final void markUsed() {
      if (used) {
        throw new IllegalStateException("build() may only be called once on the same builder");
      }
      used = true;
    }

    private void assertNoCheckYet() {
      if (roles != null || permissions != null || policyName != null) {
        throw new IllegalStateException(
            "Only one of requiresRole / requiresPermission / requiresPolicy may be set");
      }
    }

    private void assertModeNotSet() {
      if (mode != null) {
        throw new IllegalStateException(
            "Only one of hideWhenDenied() / disableWhenDenied() may be set");
      }
    }
  }

  // ---- Button -------------------------------------------------------------

  public static final class SecuredButtonBuilder
      extends AbstractSecuredUiBuilder<SecuredButtonBuilder> {
    private final String label;
    private ComponentEventListener<ClickEvent<Button>> clickListener;

    SecuredButtonBuilder(String label) {
      this.label = Objects.requireNonNull(label, "label");
    }

    /**
     * Attaches the click listener of the button. The requirement decides only what the button
     * shows; the listener runs whenever Vaadin delivers the click and is <em>not</em> checked
     * again - also after the permission was withdrawn while the page stayed open. Bind a
     * button that performs a privileged operation with
     * {@link SecuredUi#action(Component, ComponentEventListener)}, or check in the listener
     * ({@code PermissionGuard.require*}, a secured service) (SC175).
     *
     * @param listener what a click does; non-null
     * @return this builder
     */
    public SecuredButtonBuilder onClick(ComponentEventListener<ClickEvent<Button>> listener) {
      this.clickListener = Objects.requireNonNull(listener, "listener");
      return this;
    }

    public Button build() {
      markUsed();
      if (isPolicyMode()) {
        Button b = new Button(label);
        if (clickListener != null) {
          b.addClickListener(clickListener);
        }
        PolicyVisibility.install(b, policyName(), modeOrDefault(SecuredVisibilityMode.DISABLE));
        return b;
      }
      SecuredButton b = new SecuredButton(label, requirement(), modeOrDefault(SecuredVisibilityMode.DISABLE));
      if (clickListener != null) {
        b.addClickListener(clickListener);
      }
      return b;
    }
  }

  // ---- RouterLink ---------------------------------------------------------

  public static final class SecuredRouterLinkBuilder
      extends AbstractSecuredUiBuilder<SecuredRouterLinkBuilder> {
    private String text;
    private Class<? extends Component> target;

    SecuredRouterLinkBuilder() {
    }

    public SecuredRouterLinkBuilder to(Class<? extends Component> route) {
      this.target = Objects.requireNonNull(route, "route");
      return this;
    }

    public SecuredRouterLinkBuilder text(String text) {
      this.text = Objects.requireNonNull(text, "text");
      return this;
    }

    public RouterLink build() {
      markUsed();
      if (target == null) {
        throw new IllegalStateException("SecuredUi.link() requires .to(<route>)");
      }
      String effectiveText = text == null ? target.getSimpleName() : text;
      if (isPolicyMode()) {
        RouterLink link = new RouterLink(effectiveText, target);
        PolicyVisibility.install(link, policyName(), modeOrDefault(SecuredVisibilityMode.HIDE));
        return link;
      }
      return new SecuredRouterLink(effectiveText, target, requirement(),
          modeOrDefault(SecuredVisibilityMode.HIDE));
    }
  }

  // ---- MenuItem -----------------------------------------------------------

  public static final class SecuredMenuItemBuilder
      extends AbstractSecuredUiBuilder<SecuredMenuItemBuilder> {
    private final MenuBar parent;
    private final String label;
    private ComponentEventListener<ClickEvent<MenuItem>> clickListener;

    SecuredMenuItemBuilder(MenuBar parent, String label) {
      this.parent = Objects.requireNonNull(parent, "parent");
      this.label = Objects.requireNonNull(label, "label");
    }

    /**
     * Attaches the click listener of the menu item. As for
     * {@link SecuredButtonBuilder#onClick(ComponentEventListener)}, the listener is <em>not</em>
     * checked again when the click arrives; bind a menu item that performs a privileged
     * operation with {@link SecuredUi#action(Component, ComponentEventListener)} (SC175).
     *
     * @param listener what a click does; non-null
     * @return this builder
     */
    public SecuredMenuItemBuilder onClick(ComponentEventListener<ClickEvent<MenuItem>> listener) {
      this.clickListener = Objects.requireNonNull(listener, "listener");
      return this;
    }

    public MenuItem build() {
      markUsed();
      MenuItem item = clickListener == null
          ? parent.addItem(label)
          : parent.addItem(label, clickListener);
      if (isPolicyMode()) {
        PolicyVisibility.install(item, policyName(), modeOrDefault(SecuredVisibilityMode.HIDE));
        return item;
      }
      SecuredMenuItem.bind(item, requirement(), modeOrDefault(SecuredVisibilityMode.HIDE));
      return item;
    }
  }

  // ---- Generic Component (V00.74) -----------------------------------------

  /**
   * Generic secured-component builder. Use for {@code FormLayout},
   * {@code Details}, {@code Tab}, {@code Dialog}, {@code Notification}
   * — any Vaadin {@link Component}. The component is returned from
   * {@link #bind()} so the builder fits into layout-construction
   * chains.
   *
   * <p>If the component implements {@link com.vaadin.flow.component.HasEnabled}
   * (most do), {@code disableWhenDenied()} flips
   * {@code setEnabled(false)}. Otherwise the disabled-mode falls back
   * to hide. A denied component without {@code HasEnabled} - a
   * {@code Composite}, a custom {@code @Tag} component, an {@code Icon} -
   * is hidden in both modes (JS-SEC-153). In the default mode (hide) a
   * denied component with {@code HasEnabled} is disabled as well as
   * hidden, since 00.84.30 (SB64): {@code Tabs} and {@code TabSheet}
   * accept a client-side selection of a hidden, enabled {@code Tab}.
   *
   * <p>The binding protects the component and its children, not content
   * a parent container assigns to it (the content of a {@code TabSheet}
   * tab, content shown by a {@code SelectedChangeListener}). Bind that
   * content with the same requirement too; see
   * {@link SecuredUi#component(Component)}.
   *
   * @param <C> concrete component type — preserved through {@code bind()}
   *
   * @since 00.74.00
   */
  public static final class SecuredComponentBuilder<C extends Component>
      extends AbstractSecuredUiBuilder<SecuredComponentBuilder<C>> {

    private final C component;

    SecuredComponentBuilder(C component) {
      this.component = Objects.requireNonNull(component, "component");
    }

    /**
     * Wires the visibility/enabled-state on this component and
     * returns the component back for chaining into layouts.
     */
    public C bind() {
      markUsed();
      if (isPolicyMode()) {
        PolicyVisibility.install(component, policyName(),
            modeOrDefault(SecuredVisibilityMode.HIDE));
        return component;
      }
      Runnable apply = visibilityOf(component, requirement(), modeOrDefault(SecuredVisibilityMode.HIDE));
      apply.run();
      // R8 (JS-SEC-167): evaluated again on every attach, as the secured components are, and
      // from SecuredVisibility.refreshAll(UI). Until 00.84.00 it was applied once at bind().
      component.addAttachListener(attach -> apply.run());
      SecuredBindingRegistry.register(component, apply);
      return component;
    }
  }

  // ---- Action (00.84.00) ---------------------------------------------------

  /**
   * Builder of {@link #action(Component, ComponentEventListener) SecuredUi.action(...)}: the
   * requirement decides the control's state and, at the click, whether {@code onClick} runs.
   *
   * @param <C> the component type, preserved through {@link #bind()}
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public static final class SecuredActionBuilder<C extends Component & ClickNotifier<C>>
      extends AbstractSecuredUiBuilder<SecuredActionBuilder<C>> {

    private final C component;
    private final ComponentEventListener<ClickEvent<C>> onClick;

    SecuredActionBuilder(C component, ComponentEventListener<ClickEvent<C>> onClick) {
      this.component = Objects.requireNonNull(component, "component");
      this.onClick = Objects.requireNonNull(onClick, "onClick");
    }

    /**
     * Applies the requirement to the control, registers it for refreshes and adds the guarded
     * click listener.
     *
     * @return the control, for layout chains
     */
    public C bind() {
      markUsed();
      SecuredVisibilityMode mode = modeOrDefault(SecuredVisibilityMode.DISABLE);
      Runnable reapply;
      BooleanSupplier permitted;
      String action;
      String stepUpPolicy = null;
      if (isPolicyMode()) {
        String policy = policyName();
        // S5b: an action may offer the step-up - it evaluates the policy again at the click
        PolicyVisibility.install(component, policy, mode, true);
        reapply = () -> PolicyVisibility.applyOnce(component, policy, mode, true);
        // SL218: the click is a policy decision and audited as one (PolicyEvaluated)
        permitted = () -> PolicyVisibility.isClickAllowed(policy);
        action = "requiresPolicy(" + policy + ")";
        stepUpPolicy = policy;
      } else {
        SecuredVisibility.Requirement requirement = requirement();
        reapply = visibilityOf(component, requirement, mode);
        reapply.run();
        component.addAttachListener(attach -> reapply.run());
        SecuredBindingRegistry.register(component, reapply);
        permitted = () -> SecuredVisibility.currentJCustosView()
            .map(view -> SecuredVisibility.isAllowed(requirement, view.roles(), view.permissions()))
            .orElse(false);
        action = describe(requirement);
      }
      String policyOfStepUp = stepUpPolicy;
      component.addClickListener(click -> {
        if (isPermitted(permitted, action)) {
          onClick.onComponentEvent(click);
          return;
        }
        if (policyOfStepUp != null
            && offerStepUp(policyOfStepUp, action, () -> {
              // the click is repeated only when the policy allows it now
              if (isPermitted(permitted, action)) {
                onClick.onComponentEvent(click);
                return;
              }
              refuse(action);
              reapply.run();
            }, reapply)) {
          return;
        }
        refuse(action);
        reapply.run();
      });
      return component;
    }
  }

  /**
   * 00.86.00 (S5b): when the policy only lacks a fresh proof and the UI has a
   * {@link StepUpGuard}, the guard asks for the step-up instead of refusing the click.
   *
   * @return {@code true} when the step-up was offered
   */
  private static boolean offerStepUp(String policy, String action, Runnable afterProof,
                                     Runnable afterCancel) {
    Optional<StepUpGuard> guard = StepUpGuard.current();
    if (guard.isEmpty()) {
      return false;
    }
    Optional<StepUpRequirement> requirement;
    try {
      requirement = PolicyVisibility.stepUpRequirement(policy);
    } catch (RuntimeException checkFailure) {
      return false;
    }
    if (requirement.isEmpty()) {
      return false;
    }
    HasLogger.staticLogger().info("secured-ui/action-step-up: {} needs a fresh proof", action);
    guard.get().challenge(requirement.get(), action, afterProof, afterCancel);
    return true;
  }

  /** The visibility binding of a role or permission requirement. */
  private static Runnable visibilityOf(Component component,
                                       SecuredVisibility.Requirement requirement,
                                       SecuredVisibilityMode mode) {
    return () -> SecuredVisibility.apply(new ComponentTarget(component), requirement, mode);
  }

  /** A check that cannot be evaluated refuses the click (fail closed). */
  private static boolean isPermitted(BooleanSupplier permitted, String action) {
    try {
      return permitted.getAsBoolean();
    } catch (RuntimeException checkFailure) {
      HasLogger.staticLogger().warn("secured-ui/action-refused: {} could not be evaluated ({})",
          action, checkFailure.getClass().getName());
      return false;
    }
  }

  /** JS-SEC-168 (CWE-1188): a click the current subject may no longer make is refused. */
  private static void refuse(String action) {
    String subjectId = CurrentSubject.current().map(CurrentSubject::subjectIdOf).orElse(null);
    HasLogger.staticLogger().info("secured-ui/action-refused: {} is not satisfied at the click", action);
    try {
      JCustosServiceResolver.securityAuditService()
          .publish(new ActionDenied(Instant.now(), subjectId, action));
    } catch (RuntimeException auditFailure) {
      // the click is refused regardless
      HasLogger.staticLogger().warn("secured-ui/action-refused could not be audited ({})",
          auditFailure.getClass().getName());
    }
  }

  /** @return the requirement as the action name of the audit event, e.g. {@code requiresRole(ADMIN)} */
  private static String describe(SecuredVisibility.Requirement requirement) {
    if (!requirement.requiredRoles().isEmpty()) {
      return "requiresRole(" + requirement.requiredRoles().stream().map(RoleName::roleName)
          .sorted().collect(Collectors.joining(",")) + ")";
    }
    return "requiresPermission(" + requirement.requiredPermissions().stream()
        .map(PermissionName::permissionName).sorted().collect(Collectors.joining(",")) + ")";
  }
}
