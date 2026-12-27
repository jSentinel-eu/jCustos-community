package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

/**
 * Username/password credentials passed into the AuthenticationService.
 * <p>
 * {@link #toString()} masks the password on purpose (SL072, CWE-532): the generated form would
 * print it into every log line, exception message or string concatenation that formats the
 * record. Keep the override.
 */
public record Credentials(String username, String password) {

  /** The user name and a fixed mask instead of the password. */
  @Override
  public String toString() {
    return "Credentials[username=" + username + ", password=***]";
  }
}
