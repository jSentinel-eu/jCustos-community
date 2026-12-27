package eu.jsentinel.jcustos.demo.skill.standalone;

import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.standalone.services.AuditReader;
import eu.jsentinel.jcustos.demo.skill.standalone.services.SecurityAuditReader;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneSecurity;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.ServiceLoader;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL069: the CLI's {@code audit} command reads through {@link AuditReader}, whose
 * {@code @RequiresPermission("audit:read")} the framework checks against the installed role
 * table and audits. Up to 00.86.00 {@code Main} compared the role name with {@code "ADMIN"}
 * inline - a refusal was not audited, a changed role table was not honoured - and listed the
 * whole retained history through {@code AuditQuery.all()}.
 */
class AuditCommandTest {

  private static final String ADMIN_PASSWORD = "Audit-admin-2026";
  private static final String USER_PASSWORD = "Audit-user-pass-2026";
  private static final java.util.regex.Pattern EVENT_LINE =
      java.util.regex.Pattern.compile("^  \\d{4}-\\d{2}-\\d{2}T");
  private static final String READER_ROUTE = AuditReader.class.getName() + "#recent";

  private static InMemoryUserDirectory directory;

  @BeforeAll
  static void install() {
    directory = new InMemoryUserDirectory();
    UserDirectoryProvider.setDirectory(directory);
    Main.installSecurity();
    directory.addUser("audit-admin", ADMIN_PASSWORD,
        new User(9001L, "Audit Admin", EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)));
    directory.addUser("audit-user", USER_PASSWORD,
        new User(9002L, "Audit User", EnumSet.of(AuthorizationRole.USER)));
  }

  @AfterEach
  void restoreStack() {
    Main.installSecurity();
  }

  @AfterAll
  static void reset() {
    UserDirectoryProvider.reset();
  }

  @Test
  @DisplayName("SL069: USER is refused by audit:read, and the refusal is audited as AccessDenied")
  void userIsRefusedAndAudited() throws IOException {
    long deniedBefore = deniedReads();
    String out = run("audit-user\n" + USER_PASSWORD + "\naudit\nquit\n");
    assertTrue(out.contains("DENIED"), out);
    assertTrue(out.contains("audit:read"), "the refusal names the permission: " + out);
    assertEquals(deniedBefore + 1, deniedReads(), "one AccessDenied on " + READER_ROUTE);
  }

  @Test
  @DisplayName("SL069: ADMIN lists the recent events, at most Main.AUDIT_LIMIT")
  void adminListsRecentEvents() throws IOException {
    publishSynthetic(Main.AUDIT_LIMIT + 20);
    String out = run("audit-admin\n" + ADMIN_PASSWORD + "\naudit\nquit\n");
    assertFalse(out.contains("DENIED"), out);
    long lines = out.lines().filter(line -> EVENT_LINE.matcher(line).find()).count();
    assertTrue(lines > 0, "events are listed: " + out);
    assertTrue(lines <= Main.AUDIT_LIMIT, lines + " lines: " + out);
  }

  @Test
  @DisplayName("SL069: the installed role table decides, not a role name in Main")
  void roleTableDecides() throws IOException {
    StandaloneSecurity.bootstrap()
        .mode(Main.MODE)
        .denyByDefault(true)
        .authentication(ServiceLoader.load(AuthenticationService.class).findFirst().orElseThrow())
        .authorization(new AuditReadForUsersOnly())
        .install();
    String user = run("audit-user\n" + USER_PASSWORD + "\naudit\nquit\n");
    assertFalse(user.contains("DENIED"), "USER holds audit:read in this table: " + user);
    String admin = run("audit-admin\n" + ADMIN_PASSWORD + "\naudit\nquit\n");
    assertTrue(admin.contains("DENIED"), "ADMIN does not hold audit:read in this table: " + admin);
  }

  @Test
  @DisplayName("SL069: the reader returns at most limit events of the recent window and refuses limit < 1")
  void readerIsBounded() {
    publishSynthetic(30);
    assertEquals(5, new SecurityAuditReader().recent(5).size());
    Clock later = Clock.offset(Clock.systemUTC(), SecurityAuditReader.RECENT_WINDOW.plus(Duration.ofHours(1)));
    assertTrue(new SecurityAuditReader(later).recent(Main.AUDIT_LIMIT).isEmpty(),
        "events older than the window are not read");
    assertThrows(IllegalArgumentException.class, () -> new SecurityAuditReader().recent(0));
  }

  @Test
  @DisplayName("SL069: with more than limit events in the window the newest are kept, the one just written included")
  void readerKeepsTheNewest() {
    String batch = "sl069-newest-" + System.nanoTime() + "-";
    int count = Main.AUDIT_LIMIT + 20;
    for (int i = 0; i < count; i++) {
      JCustosServiceResolver.securityAuditService().publish(
          new AccessDenied(Instant.now(), batch + i, "synthetic#sl069", "synthetic"));
    }

    List<AuditEvent> recent = new SecurityAuditReader().recent(Main.AUDIT_LIMIT);

    assertEquals(Main.AUDIT_LIMIT, recent.size());
    AuditEvent last = recent.get(recent.size() - 1);
    assertTrue(last instanceof AccessDenied denied && (batch + (count - 1)).equals(denied.subjectId()),
        "the event just written is the last one listed: " + last);
    List<String> subjects = recent.stream()
        .filter(AccessDenied.class::isInstance).map(event -> ((AccessDenied) event).subjectId()).toList();
    assertFalse(subjects.contains(batch + 0), "the oldest events of the window give way: " + subjects);
    for (int i = 1; i < recent.size(); i++) {
      assertFalse(recent.get(i).timestamp().isBefore(recent.get(i - 1).timestamp()), "listed oldest first");
    }
  }

  @Test
  @DisplayName("SL069: no demo or template compares a role name inline or reads AuditQuery.all()")
  void noInlineRoleCheck() throws IOException {
    Path root = repositoryRoot();
    List<Path> mains = new ArrayList<>();
    for (String module : List.of("demo-jcustos-standalone", "demo-jcustos-standalone-persistence",
        "demo-jcustos-standalone-hardening")) {
      mains.add(root.resolve(module).resolve("src/main/java/eu/jsentinel/jcustos/demo/skill/standalone/Main.java"));
    }
    for (String skill : List.of("jcustos-standalone", "jcustos-standalone-persistence")) {
      mains.add(root.resolve("docs/skills/claude").resolve(skill).resolve("references/Main.java.tmpl"));
    }
    for (Path main : mains) {
      String source = Files.readString(main);
      assertFalse(source.contains("equals(\"ADMIN\")"), main.toString());
      assertFalse(source.contains("AuditQuery.all()"), main.toString());
      assertTrue(source.contains("SecuredProxy.wrap(AuditReader.class"), main.toString());
    }
  }

  private static long deniedReads() {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.ofType(AccessDenied.class))
        .stream().filter(event -> READER_ROUTE.equals(((AccessDenied) event).route())).count();
  }

  private static void publishSynthetic(int count) {
    for (int i = 0; i < count; i++) {
      AuditEvent event = new AccessDenied(Instant.now(), "synthetic-" + i, "synthetic#sl069", "synthetic");
      JCustosServiceResolver.securityAuditService().publish(event);
    }
  }

  private static Path repositoryRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isDirectory(dir.resolve("docs/skills/claude"))) {
        return dir;
      }
    }
    return org.junit.jupiter.api.Assumptions.abort("the repository sources are not part of this tree");
  }

  private static String run(String input) throws IOException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      BufferedReader reader = new BufferedReader(new StringReader(input));
      // SL108: piped test input is read visibly; the terminal path is SecretPromptTest's
      new Main(reader, out, SecretPrompt.visibleInput(reader, out)).run();
    }
    return bytes.toString(StandardCharsets.UTF_8);
  }

  /** A role table of the test's own: audit:read for USER only, nothing for ADMIN. */
  private static final class AuditReadForUsersOnly implements AuthorizationService<User> {
    @Override
    public HasRoles rolesFor(User subject) {
      List<RoleName> roles = subject.roles().stream().map(role -> new RoleName(role.name())).toList();
      return () -> roles;
    }

    @Override
    public HasPermissions permissionsFor(User subject) {
      List<PermissionName> permissions = subject.roles().contains(AuthorizationRole.ADMIN)
          ? List.of()
          : Stream.of("audit:read", "doc:list").map(PermissionName::new).toList();
      return () -> permissions;
    }
  }
}
