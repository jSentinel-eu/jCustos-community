package eu.jsentinel.jcustos.demo.skill.standalone.services;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;

import java.time.Clock;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * {@link AuditReader} over the installed {@code JCustosAuditService}. Wrap it
 * with {@code SecuredProxy.wrap(AuditReader.class, ...)}; it checks nothing
 * itself (SL069).
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class SecurityAuditReader implements AuditReader {

  /** How far back {@link #recent(int)} reads. */
  public static final Duration RECENT_WINDOW = Duration.ofHours(1);

  /** {@link AuditQuery#limit()} for "no count limit"; the window bounds the query. */
  private static final int UNLIMITED = 0;

  private final Clock clock;

  /** Reads relative to the system clock. */
  public SecurityAuditReader() {
    this(Clock.systemUTC());
  }

  /** Reads relative to {@code clock} — for tests. */
  public SecurityAuditReader(Clock clock) {
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /**
   * Queries the window without a count limit and keeps the last
   * {@code limit} events. The audit stores answer oldest first and stop at
   * the first {@code limit} matches, so a query limit would show the oldest
   * events of the window and never the newest once more than {@code limit}
   * fall within it (SL069).
   */
  @Override
  public List<AuditEvent> recent(int limit) {
    if (limit < 1) {
      throw new IllegalArgumentException("limit must be at least 1: " + limit);
    }
    AuditQuery query = new AuditQuery(Set.of(), null,
        clock.instant().minus(RECENT_WINDOW), null, UNLIMITED);
    // sorted again (stable) so an audit service that merges several stores keeps the order too
    List<AuditEvent> window = JCustosServiceResolver.securityAuditService().query(query).stream()
        .sorted(Comparator.comparing(AuditEvent::timestamp))
        .toList();
    return List.copyOf(window.subList(Math.max(0, window.size() - limit), window.size()));
  }
}
