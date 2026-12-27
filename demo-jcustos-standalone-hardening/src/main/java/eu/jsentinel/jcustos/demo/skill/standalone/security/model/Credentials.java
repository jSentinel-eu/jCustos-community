package eu.jsentinel.jcustos.demo.skill.standalone.security.model;

/**
 * Username/password credentials passed into the AuthenticationService.
 *
 * <p>SL108 (CWE-226, since 00.87.00): the password is a {@code char[]}, which the CLI
 * overwrites once the login has run; until 00.87.00 it was an immutable {@code String} that
 * stayed in the heap until it was collected. The user directory works on a copy and
 * overwrites that copy itself. {@link #toString()} does not show the password.
 *
 * @param username the user name as entered
 * @param password the password as entered; the caller overwrites it after use
 */
public record Credentials(String username, char[] password) {

  /**
   * Masks the password (CWE-532).
   *
   * @return a description without the password
   */
  @Override
  public String toString() {
    return "Credentials[username=" + username + ", password=***]";
  }
}
