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
package eu.jsentinel.jcustos.demo.rest.cli;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.PrintStream;
import java.net.http.HttpResponse;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Interactive command loop for the demo CLI. The loop reads single-line
 * commands, dispatches them to the demo server, and prints HTTP responses.
 * <p>
 * Important: this CLI never makes local authorization decisions. The list of
 * allowed operations always comes from the server.
 */
public final class CliCommandLoop {

  /**
   * Usage line of {@code login}; the password is never part of the command (SL075).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String LOGIN_USAGE =
      "Usage: login <username> (the password is asked for on the next prompt)";

  private final BufferedReader reader;
  private final PrintStream out;
  private final PrintStream prompts;
  private final CliOperationClient client;
  private final CliSession session = new CliSession();

  /**
   * A loop whose secret prompts go to {@link System#err}.
   *
   * @param reader the commands
   * @param out    the results
   * @param client the demo server
   */
  public CliCommandLoop(BufferedReader reader, PrintStream out, CliOperationClient client) {
    this(reader, out, System.err, client);
  }

  /**
   * A loop with its own stream for the prompts of secrets (SC005): without a console the warning
   * that the input will be visible must reach the operator even when {@code out} is redirected.
   *
   * @param reader  the commands
   * @param out     the results
   * @param prompts the prompts of secrets, standard error in the CLI
   * @param client  the demo server
   * @since 00.87.00
   */
  public CliCommandLoop(BufferedReader reader, PrintStream out, PrintStream prompts,
                        CliOperationClient client) {
    this.reader = reader;
    this.out = out;
    this.prompts = prompts;
    this.client = client;
  }

  public void run() throws IOException {
    out.println("Demo REST CLI. Type 'help' for available commands.");
    while (true) {
      out.print("> ");
      out.flush();
      String line = reader.readLine();
      if (line == null) return;
      String trimmed = line.trim();
      if (trimmed.isEmpty()) continue;
      String[] parts = trimmed.split("\\s+");
      try {
        boolean keepRunning = handleCommand(parts);
        if (!keepRunning) return;
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return;
      } catch (Exception e) {
        out.println("Error: " + e.getMessage());
      }
    }
  }

  private boolean handleCommand(String[] parts) throws IOException, InterruptedException {
    String command = parts[0];
    return switch (command) {
      case "help" -> {
        printHelp();
        yield true;
      }
      case "login" -> {
        login(parts);
        yield true;
      }
      case "me" -> {
        me();
        yield true;
      }
      case "operations" -> {
        operations();
        yield true;
      }
      case "call" -> {
        call(parts);
        yield true;
      }
      case "logout" -> {
        logout();
        yield true;
      }
      case "init-admin" -> {
        initAdmin();
        yield true;
      }
      case "exit", "quit" -> false;
      default -> {
        out.println("Unknown command: " + command + ". Type 'help'.");
        yield true;
      }
    };
  }

  private void printHelp() {
    out.println("Commands:");
    out.println("  login <username>        the password is asked for without echo");
    out.println("  me");
    out.println("  operations");
    out.println("  call <operation-id> [argument]");
    out.println("  logout");
    out.println("  init-admin              create the first administrator (interactive)");
    out.println("  help");
    out.println("  exit");
  }

  /**
   * {@code login <username>}, then the password on a prompt of its own (SL075, CWE-549): read
   * through {@link Console#readPassword} without echo, or - without a console - from the next
   * line after the "(input will be visible)" warning on the prompt stream. The password never
   * travels on the command line, so it does not appear in the echo of the command, and it may
   * contain spaces. The former form {@code login <username> <password>} is refused without a
   * request; a script passes the password on the line after the command instead.
   */
  private void login(String[] parts) throws IOException, InterruptedException {
    if (parts.length != 2) {
      out.println(LOGIN_USAGE);
      return;
    }
    char[] password = readPassword("Password");
    HttpResponse<String> response;
    try {
      response = client.login(parts[1], new String(password));
    } finally {
      Arrays.fill(password, '\0');
    }
    if (response.statusCode() != 200) {
      out.println(response.statusCode() + " " + response.body());
      return;
    }
    Map<String, Object> payload = DemoJson.decodeObject(response.body());
    session.setLogin(
        String.valueOf(payload.get("token")),
        String.valueOf(payload.get("displayName")));
    out.println("Login successful. Current user: " + session.displayName());
  }

  private void me() throws IOException, InterruptedException {
    if (requireLogin()) return;
    HttpResponse<String> response = client.me(session.token());
    out.println(response.statusCode() + " " + response.body());
  }

  private void operations() throws IOException, InterruptedException {
    if (requireLogin()) return;
    HttpResponse<String> response = client.operations(session.token());
    if (response.statusCode() != 200) {
      out.println(response.statusCode() + " " + response.body());
      return;
    }
    Map<String, Object> payload = DemoJson.decodeObject(response.body());
    Object opsValue = payload.get("operations");
    session.clearOperations();
    if (!(opsValue instanceof List<?> ops) || ops.isEmpty()) {
      out.println("No operations available.");
      return;
    }
    out.println("Available operations:");
    for (Object o : ops) {
      if (o instanceof Map<?, ?> m) {
        String id = String.valueOf(m.get("id"));
        String label = String.valueOf(m.get("label"));
        String method = String.valueOf(m.get("method"));
        String path = String.valueOf(m.get("path"));
        session.rememberOperation(id, label, method, path);
        out.printf("- %-18s %-6s %s (%s)%n", id, method, path, label);
      }
    }
  }

  private void call(String[] parts) throws IOException, InterruptedException {
    if (requireLogin()) return;
    if (parts.length < 2) {
      out.println("Usage: call <operation-id> [argument]");
      return;
    }
    String id = parts[1];
    CliSession.OperationEntry entry = session.operation(id);
    if (entry == null) {
      out.println("Unknown operation. Run 'operations' first to refresh the server-provided list.");
      return;
    }
    String path = entry.path();
    if (path.contains("{id}")) {
      if (parts.length < 3) {
        out.println("Operation '" + id + "' requires an argument: call " + id + " <id>");
        return;
      }
      path = path.replace("{id}", parts[2]);
    }
    String body = "POST".equals(entry.method())
        ? DemoJson.encode(Map.of("title", parts.length >= 3 ? parts[2] : "New document"))
        : null;
    HttpResponse<String> response = client.call(entry.method(), path, session.token(), body);
    out.println(response.statusCode() + " " + statusText(response.statusCode()));
    if (!response.body().isEmpty()) out.println(response.body());
  }

  private void logout() throws IOException, InterruptedException {
    if (!session.isLoggedIn()) {
      out.println("Not logged in.");
      return;
    }
    HttpResponse<String> response = client.logout(session.token());
    session.clear();
    out.println(response.statusCode() == 200 ? "Logged out." : "Logout failed: " + response.statusCode());
  }

  private boolean requireLogin() {
    if (!session.isLoggedIn()) {
      out.println("Not logged in. Use 'login <username>'.");
      return true;
    }
    return false;
  }

  // ── init-admin ─────────────────────────────────────────────

  private void initAdmin() throws IOException, InterruptedException {
    HttpResponse<String> status = client.bootstrapStatus();
    if (status.statusCode() != 200) {
      out.println("Could not query bootstrap status: " + status.statusCode());
      return;
    }
    Map<String, Object> body = DemoJson.decodeObject(status.body());
    if (!Boolean.TRUE.equals(body.get("bootstrapRequired"))) {
      out.println("Bootstrap is not required — an administrator already exists.");
      return;
    }
    out.println("Initial administrator setup. The bootstrap token must be obtained from");
    out.println("the server console (transient mode) or the token file (persistent mode).");

    String token = readSecret("Bootstrap token");
    if (token.isEmpty()) {
      out.println("Aborted: bootstrap token must not be empty.");
      return;
    }
    String username = prompt("Admin username [admin]");
    if (username.isEmpty()) username = "admin";
    char[] pwd = readPassword("New admin password");
    if (pwd.length == 0) {
      out.println("Aborted: password must not be empty.");
      return;
    }
    char[] confirm = readPassword("Repeat password");
    if (!Arrays.equals(pwd, confirm)) {
      Arrays.fill(pwd, '\0');
      Arrays.fill(confirm, '\0');
      out.println("Aborted: passwords do not match.");
      return;
    }
    String displayName = prompt("Display name (optional)");
    String email = prompt("Email (optional)");

    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("bootstrapToken", token);
    payload.put("username", username);
    payload.put("password", new String(pwd));
    if (!displayName.isEmpty()) payload.put("displayName", displayName);
    if (!email.isEmpty()) payload.put("email", email);

    try {
      HttpResponse<String> response = client.bootstrapAdmin(DemoJson.encode(payload));
      switch (response.statusCode()) {
        case 201 -> out.println("Administrator created. You can now log in with the chosen password.");
        case 409 -> out.println("System already initialized — bootstrap is no longer available.");
        case 403 -> out.println("Bootstrap token rejected.");
        case 400 -> {
          Map<String, Object> error = DemoJson.decodeObject(response.body());
          Object reason = error.get("reason");
          out.println("Setup rejected: " + error.getOrDefault("error", "bad_request")
              + (reason != null ? " — " + reason : ""));
        }
        default -> out.println("Unexpected response: " + response.statusCode());
      }
    } finally {
      Arrays.fill(pwd, '\0');
      Arrays.fill(confirm, '\0');
    }
  }

  private String prompt(String label) throws IOException {
    out.print(label + ": ");
    out.flush();
    String line = reader.readLine();
    return line == null ? "" : line.trim();
  }

  private String readSecret(String label) throws IOException {
    char[] chars = readPassword(label);
    String result = new String(chars);
    Arrays.fill(chars, '\0');
    return result;
  }

  private char[] readPassword(String label) throws IOException {
    Console console = System.console();
    if (console != null) {
      char[] chars = console.readPassword(label + ": ");
      return chars == null ? new char[0] : chars;
    }
    // SC005: on standard error, the operator's terminal, even when standard output is redirected
    prompts.print(label + " (input will be visible): ");
    prompts.flush();
    String line = reader.readLine();
    return line == null ? new char[0] : line.toCharArray();
  }

  private static String statusText(int status) {
    return switch (status) {
      case 200 -> "OK";
      case 201 -> "Created";
      case 204 -> "No Content";
      case 400 -> "Bad Request";
      case 401 -> "Unauthorized";
      case 403 -> "Forbidden";
      case 404 -> "Not Found";
      case 405 -> "Method Not Allowed";
      default -> "";
    };
  }
}
