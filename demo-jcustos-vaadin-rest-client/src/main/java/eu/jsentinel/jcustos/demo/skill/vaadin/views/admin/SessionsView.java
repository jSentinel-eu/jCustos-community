package eu.jsentinel.jcustos.demo.skill.vaadin.views.admin;

import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.components.SessionManagementScope;
import eu.jsentinel.jcustos.components.SessionManagementView;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.HomeButton;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MainLayout;

/**
 * Admin-only session inventory + revoke. Re-uses the framework's
 * {@link SessionManagementView} composite — the only project-specific
 * glue is wiring it to {@link SessionStoreProvider} and to the library's
 * revoke.
 *
 * <p>The rows are the records {@code MyLoginView} writes in its
 * {@code onSessionRotated} hook on every login (SB72); a session the login
 * view did not record cannot be listed or revoked here.
 *
 * <p>The grid shows the reference of each session ({@code sref-…}), never
 * the session id: the records are stored under the reference
 * (JS-SEC-117, CWE-522), so an administrator cannot copy a session cookie
 * out of this view.
 *
 * <p>Revoke ends the session at the click (JS-SEC-131, CWE-613):
 * {@link VaadinSessionRevocation#revoke(SessionRecord)} marks the record
 * {@code REVOKED} and ends the live session of this node whose id has the record's
 * reference - subject dropped, {@code SessionInvalidated} audited with the
 * reason {@code Revoked}, Vaadin session closed, HTTP session invalidated.
 * The bootstrap registered the same store for the per-request check of
 * {@code SessionLifetimeListener}, so every other node that shares the
 * store refuses the session on its next request. A record another node or
 * a tool marks {@code REVOKED} ends the session the same way.
 *
 * <p>The view lists and revokes the sessions of the signed-in
 * administrator's tenant only (SC019, CWE-639): the scope
 * {@link SessionManagementScope#currentTenant()} reads
 * {@code SessionStore.findByTenant} and refuses to revoke a record of
 * another tenant. An operator view over every tenant passes
 * {@link SessionManagementScope#allTenants()} instead.
 *
 * <p>The permission {@link SessionManagementView#PERMISSION}
 * ({@code admin:sessions}) is checked twice: by the route annotation on
 * navigation, and by {@link SessionManagementView#DEFAULT_REQUIREMENT} on
 * the server for the listing and every revoke (SC092, CWE-862) - a refused
 * listing shows an empty grid and is audited as {@code AccessDenied}.
 *
 * <p>The constructor adds a Home button at the top of the content
 * layout via {@link HomeButton#forStandalone(Class)}: the button only
 * renders when this view is registered as a top-level {@code @Route}.
 * Once embedded in an {@code AppLayout} the helper returns empty and
 * the layout's drawer takes over navigation.
 */
@Route(value = SessionsView.NAV, layout = MainLayout.class)
@RequiresPermission(SessionManagementView.PERMISSION)
public class SessionsView extends SessionManagementView {

  public static final String NAV = "admin/sessions";

  public SessionsView() {
    // the route's @RequiresPermission guards the navigation; the requirement guards the
    // listing and every revoke on the server (SC092); the scope limits the rows (SC019)
    super(SessionStoreProvider.sessionStore(), VaadinSessionRevocation::revoke,
        SessionManagementView.DEFAULT_REQUIREMENT, SessionManagementScope.currentTenant());
    HomeButton.forStandalone(getClass())
        .ifPresent(home -> getContent().addComponentAsFirst(home));
  }
}
