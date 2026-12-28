package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.User;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryError;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.VerifiedLogin;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;

import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * A real directory whose credential check throws for one user name - the shape of a lookup that
 * breaks on a crafted input (XR09-6). Every other call reaches the directory underneath.
 */
final class BreakingUserDirectory implements UserDirectory {

  private final String breaksFor;
  private final UserDirectory delegate;

  BreakingUserDirectory(String breaksFor, UserDirectory delegate) {
    this.breaksFor = breaksFor;
    this.delegate = delegate;
  }

  @Override
  public Optional<VerifiedLogin> verifyCredentials(Credentials credentials) {
    if (breaksFor.equals(credentials.username())) {
      throw new IllegalStateException("the directory lookup failed on this input");
    }
    return delegate.verifyCredentials(credentials);
  }

  @Override
  public boolean isCredentialVersionCurrent(VerifiedLogin verified) {
    return delegate.isCredentialVersionCurrent(verified);
  }

  @Override
  public Optional<User> findById(Long id) {
    return delegate.findById(id);
  }

  @Override
  public Stream<User> all() {
    return delegate.all();
  }

  @Override
  public Result<User, UserDirectoryError> createUser(String username, String plaintextPassword,
                                                     String name, Set<AuthorizationRole> roles,
                                                     String actorId) {
    return delegate.createUser(username, plaintextPassword, name, roles, actorId);
  }

  @Override
  public Result<User, UserDirectoryError> addUser(String username, String plaintextPassword, User user) {
    return delegate.addUser(username, plaintextPassword, user);
  }

  @Override
  public void registerWithHashedPassword(String username, String passwordHash, User user) {
    delegate.registerWithHashedPassword(username, passwordHash, user);
  }

  @Override
  public Result<User, UserDirectoryError> changePassword(Long id, String plaintextPassword) {
    return delegate.changePassword(id, plaintextPassword);
  }

  @Override
  public Result<User, UserDirectoryError> deleteUser(Long id, String actorId) {
    return delegate.deleteUser(id, actorId);
  }

  @Override
  public boolean hasAnyAdministrator() {
    return delegate.hasAnyAdministrator();
  }

  @Override
  public Result<User, UserDirectoryError> assignRole(Long id, AuthorizationRole role, String actorId) {
    return delegate.assignRole(id, role, actorId);
  }

  @Override
  public Result<User, UserDirectoryError> revokeRole(Long id, AuthorizationRole role, String actorId) {
    return delegate.revokeRole(id, role, actorId);
  }

  @Override
  public PasswordHashingService hashingService() {
    return delegate.hashingService();
  }
}
