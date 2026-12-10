package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinServiceInitListener;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.BackendRevokingLogoutService;

/**
 * Revokes the backend token of every Vaadin session that ends without a sign-out - a
 * timeout, a revocation in the session administration, a logout of all sessions of the
 * subject (SB79, CWE-613). The sign-out itself is covered by
 * {@link BackendRevokingLogoutService}, which the bootstrap listener registers with
 * {@code .logout(...)}.
 *
 * <p>Registered per Vaadin service via
 * {@code META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener}, next to the
 * bootstrap listener; the order of the two does not matter.
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public class BackendRevocationInitListener implements VaadinServiceInitListener {

  @Override
  public void serviceInit(ServiceInitEvent event) {
    BackendRevokingLogoutService.revokeOnSessionDestroy(event.getSource());
  }
}
