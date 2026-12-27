package eu.jsentinel.jcustos.demo.skill.standalone.services;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.List;

/**
 * Read access to the security audit, behind the permission {@code audit:read}
 * (SL069, CWE-863). The CLI calls it through {@code SecuredProxy.wrap(...)},
 * like {@link DocumentService}: the role table of the authorisation service
 * decides who may read, a refusal is audited as {@code AccessDenied}, and
 * deny-by-default holds. Until 00.86.00 the {@code audit} command compared the
 * role names of the login snapshot with {@code "ADMIN"} and queried the audit
 * service directly, so a changed role table did not reach it.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public interface AuditReader {

  /**
   * The newest {@code limit} events of the last
   * {@link SecurityAuditReader#RECENT_WINDOW}, listed oldest first. The time
   * window bounds the query, so a store-backed audit does not load its whole
   * history; within the window the newest events are kept, so the event just
   * written - an {@code AccessDenied}, say - is always among them.
   *
   * @param limit the most events to return; at least {@code 1}
   * @return the events, never {@code null}
   * @throws IllegalArgumentException if {@code limit} is below {@code 1}
   */
  @RequiresPermission("audit:read")
  List<AuditEvent> recent(int limit);
}
