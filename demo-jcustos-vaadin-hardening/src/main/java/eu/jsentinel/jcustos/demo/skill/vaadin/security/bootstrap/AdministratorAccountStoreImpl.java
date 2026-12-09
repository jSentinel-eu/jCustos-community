package eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.bootstrap.AdministratorAccountStore;
import eu.jsentinel.jcustos.bootstrap.NewAdministrator;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;

import java.util.EnumSet;
import java.util.Objects;

/**
 * Adapter from {@link AdministratorAccountStore} (the bootstrap-flow
 * SPI) to the application's {@link UserDirectory}.
 *
 * <p>{@link NewAdministrator#passwordHash()} is already hashed by the
 * bootstrap service — this adapter calls
 * {@link UserDirectory#registerWithHashedPassword(String, String, Object)}
 * to bypass re-hashing.
 *
 * <p>Logs at {@code INFO} before and after the directory write and at
 * {@code ERROR} on failure — <em>before</em> rethrowing — because the
 * jCustos-Core {@code InitialAdminBootstrapService.createInitialAdmin}
 * catches blanket {@code RuntimeException} and converts to
 * {@code InternalError("could not persist administrator")} with no
 * cause attached. Without this local logging the operator sees only
 * the generic error message and can't diagnose persistence failures.
 *
 * <p>The administrator's id lies above every id the directory has ever
 * issued (RF10): a setup that runs again after the last administrator was
 * removed, also after a restart, never hands out the id of a deleted
 * account, so no session that outlived that account gains the new
 * administrator's roles.
 */
public final class AdministratorAccountStoreImpl
    implements AdministratorAccountStore, HasLogger {

  /** The lowest id an administrator created by the setup gets. */
  static final long FIRST_ADMINISTRATOR_ID = 1000L;

  private final UserDirectory directory;

  public AdministratorAccountStoreImpl(UserDirectory directory) {
    this.directory = Objects.requireNonNull(directory, "directory");
  }

  @Override
  public boolean hasAnyAdministrator() {
    return directory.hasAnyAdministrator();
  }

  @Override
  public void createAdministrator(NewAdministrator newAdministrator) {
    String displayName = newAdministrator.displayName() == null
        || newAdministrator.displayName().isBlank()
        ? newAdministrator.username()
        : newAdministrator.displayName();
    User user = new User(
        Math.max(FIRST_ADMINISTRATOR_ID, directory.highestIssuedId() + 1),
        displayName,
        EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
    logger().info("Persisting initial administrator: username='{}', id={}, roles={}",
        newAdministrator.username(), user.id(), user.roles());
    try {
      directory.registerWithHashedPassword(
          newAdministrator.username(),
          newAdministrator.passwordHash(),
          user);
      logger().info("Initial administrator '{}' (id={}) committed to {}",
          newAdministrator.username(), user.id(),
          directory.getClass().getSimpleName());
    } catch (RuntimeException failure) {
      logger().error("Failed to persist initial administrator '{}' (id={}): {}",
          newAdministrator.username(), user.id(), failure.toString(), failure);
      throw failure;
    }
  }
}
