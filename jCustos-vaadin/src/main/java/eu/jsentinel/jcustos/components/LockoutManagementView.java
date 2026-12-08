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
package eu.jsentinel.jcustos.components;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.html.H1;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.UnlockError;
import eu.jsentinel.jcustos.bruteforce.UnlockOutcome;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;

import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.Optional;

import static java.util.Objects.requireNonNull;

/**
 * Reusable "locked accounts" UI for security administrators (SB07, CWE-645).
 *
 * <p>Whoever knows a user name can lock that account through the login throttle, from any
 * address, and keep it locked with a handful of requests; a successful login never lifts a
 * lockout in force. This view lists the lockouts of a {@link LoginAttemptAdministration} - the
 * account, (account, address) and address counters that are locked right now - and offers an
 * Unlock button per row. An account row is lifted with
 * {@link LoginAttemptAdministration#unlock}, which resets every counter of that account; an
 * address row with {@link LoginAttemptAdministration#unlockAddress}. The unlock is audited by the
 * policy, with the subject id of the administrator who clicked as the actor.
 *
 * <p>Apps integrate by subclassing, annotating with {@code @Route(...)} and the permission
 * {@link LoginAttemptAdministration#PERMISSION}:
 * <pre>{@code
 *   @Route("admin/lockouts")
 *   @RequiresPermission(LoginAttemptAdministration.PERMISSION)
 *   public class AdminLockoutsView extends LockoutManagementView {
 *     public AdminLockoutsView() {
 *       super(LoginAttemptAdministration.of(JCustosServiceResolver.loginAttemptPolicy())
 *           .orElseThrow());
 *     }
 *   }
 * }</pre>
 *
 * <p><strong>Who may unlock.</strong> As with {@link SessionManagementView}, a hidden or disabled
 * button is not a security boundary. The two-argument constructor takes a {@link Requirement};
 * when it is non-empty the Unlock handler re-checks the current subject against it and audits a
 * refused attempt as {@code AccessDenied}. An unlock is always attributed: without a resolvable
 * current subject the policy refuses it with {@link UnlockError.MissingActor}.
 *
 * <p>The grid snapshots the lockouts on construction, after every unlock and on
 * {@link #refresh()}; it lists at most {@link #MAX_LISTED_LOCKOUTS} of them.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public class LockoutManagementView extends Composite<VerticalLayout> implements HasLogger {

  /** The most lockouts the grid lists: {@value}. */
  public static final int MAX_LISTED_LOCKOUTS = 500;

  /** Resource name the unlock guard audits under. */
  static final String AUDIT_ROUTE = "lockout-management";
  /** Audit reason when the unlock guard refuses. */
  static final String REASON_REQUIREMENT_NOT_MET = "lockout-management:requirement-not-met";

  private static final DateTimeFormatter TIMESTAMP_FORMAT = DateTimeFormatter.ISO_INSTANT;

  private final LoginAttemptAdministration administration;
  private final Requirement requirement;
  private final Grid<LockoutInfo> grid;
  private final Span status = new Span();

  /**
   * Creates a view without a view-level unlock guard. Protect the route with
   * {@code @RequiresPermission(LoginAttemptAdministration.PERMISSION)}.
   *
   * @param administration the administration of the resolved login-attempt policy; non-null
   */
  public LockoutManagementView(LoginAttemptAdministration administration) {
    this(administration, Requirement.none());
  }

  /**
   * Creates a view whose Unlock handler re-checks {@code requirement} against the current
   * subject before it unlocks.
   *
   * @param administration the administration of the resolved login-attempt policy; non-null
   * @param requirement    roles and permissions a subject must hold to unlock; non-null,
   *                       {@link Requirement#none()} disables the guard
   */
  public LockoutManagementView(LoginAttemptAdministration administration,
                               Requirement requirement) {
    this.administration = requireNonNull(administration, "administration must not be null");
    this.requirement = requireNonNull(requirement, "requirement must not be null");
    this.grid = buildGrid();

    VerticalLayout root = getContent();
    root.addClassName("lockout-management-view");
    root.setSizeFull();
    root.add(new H1("Locked Accounts"));
    root.add(new Paragraph(
        "Login lockouts in force. Unlock resets the failures, the lockout and its escalation "
            + "level of the account - from every address - or of the address. Attempts that are "
            + "being checked at that moment keep their slot. Every unlock is audited."));
    root.add(status, grid);

    refresh();
  }

  private Grid<LockoutInfo> buildGrid() {
    Grid<LockoutInfo> g = new Grid<>(LockoutInfo.class, false);
    g.setSizeFull();
    g.addColumn(info -> info.scope().name()).setHeader("Scope").setAutoWidth(true);
    g.addColumn(info -> info.tenant().value()).setHeader("Tenant").setWidth("8em").setFlexGrow(0);
    g.addColumn(LockoutInfo::userName).setHeader("User").setAutoWidth(true);
    g.addColumn(LockoutInfo::address).setHeader("Address").setAutoWidth(true);
    g.addColumn(info -> Integer.toString(info.failedAttempts()))
        .setHeader("Failures").setWidth("7em").setFlexGrow(0);
    g.addColumn(info -> TIMESTAMP_FORMAT.format(info.lockedUntil()))
        .setHeader("Locked until").setAutoWidth(true);
    g.addColumn(info -> Integer.toString(info.lockoutLevel()))
        .setHeader("Level").setWidth("6em").setFlexGrow(0);
    g.addComponentColumn(info -> {
      Button unlock = new Button("Unlock", e -> {
        unlockIfAllowed(info);
        refresh();
      });
      unlock.addThemeVariants(ButtonVariant.LUMO_ERROR, ButtonVariant.LUMO_SMALL);
      return unlock;
    }).setKey("action").setHeader("Action").setWidth("9em").setFlexGrow(0);
    return g;
  }

  /**
   * Lifts the lockout of {@code info} if the current subject satisfies the requirement this view
   * was constructed with, attributing the unlock to that subject. A refused attempt is audited as
   * {@code AccessDenied} and changes nothing.
   *
   * @param info the lockout to lift
   * @return the outcome of the unlock; empty when the guard refused it
   */
  final Optional<Result<UnlockOutcome, UnlockError>> unlockIfAllowed(LockoutInfo info) {
    requireNonNull(info, "info must not be null");
    if (!requirement.isEmpty()) {
      boolean allowed = SecuredVisibility.currentJCustosView()
          .map(v -> SecuredVisibility.isAllowed(requirement, v.roles(), v.permissions()))
          .orElse(false);
      if (!allowed) {
        auditRefusedUnlock();
        status.setText("Unlock refused: missing permission.");
        return Optional.empty();
      }
    }
    String actor = CurrentSubject.currentJCustosSubject()
        .map(JCustosSubject::subjectId)
        .orElse(null);
    Result<UnlockOutcome, UnlockError> result = info.scope() == LockoutInfo.Scope.ADDRESS
        ? administration.unlockAddress(info.tenant(), info.address(), actor)
        : administration.unlock(info.tenant(), info.userName(), actor);
    status.setText(result.fold(
        outcome -> "Unlocked; " + outcome.keysReset() + " counter(s) reset.",
        error -> "Unlock failed: " + error.message()));
    return Optional.of(result);
  }

  private void auditRefusedUnlock() {
    try {
      JCustosAuditService sink = JCustosServiceResolver.securityAuditService();
      sink.publish(new AccessDenied(
          Instant.now(Clock.systemUTC()), null, AUDIT_ROUTE, REASON_REQUIREMENT_NOT_MET));
    } catch (RuntimeException auditFailure) {
      logger().warn("lockout-management: AccessDenied audit for a refused unlock failed: {}",
          auditFailure.toString());
    }
  }

  /** @return the requirement the Unlock guard enforces; empty when none */
  public final Requirement requirement() {
    return requirement;
  }

  /** Re-reads the lockouts and rebinds the grid. */
  public final void refresh() {
    grid.setItems(administration.lockouts(MAX_LISTED_LOCKOUTS));
  }

  /** @return the grid the view renders - exposed for tests */
  public final Grid<LockoutInfo> grid() {
    return grid;
  }

  /** @return the text of the last unlock's outcome - exposed for tests */
  public final String statusText() {
    return status.getText();
  }
}
