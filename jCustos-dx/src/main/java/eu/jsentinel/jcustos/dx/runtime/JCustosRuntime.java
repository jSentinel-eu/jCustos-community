/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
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
package eu.jsentinel.jcustos.dx.runtime;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.dx.runtime.internal.JsonEncoder;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Result object returned by every adapter facade's {@code install()} call.
 * Lists every service the bootstrap registered, every diagnostic warning
 * the run accumulated and the operating mode that produced it.
 * <p>
 * Both {@link #services()} and {@link #warnings()} are unmodifiable.
 *
 * @since 00.72.00
 * @apiNote V00.73 — promoted to stable. Record shape and accessor set
 *          are unchanged since V00.72; additions remain non-breaking
 *          (record components cannot be removed without a SemVer bump).
 *          V00.74.10 — adds four instance methods ({@link #summary()},
 *          {@link #toMap()}, {@link #toJson()}, {@link #healthCheck()})
 *          marked {@link ExperimentalJCustosApi}. The record components
 *          stay byte-compatible.
 *          00.87.00 (SL123) — adds the status-only view {@link #toStatusMap()} /
 *          {@link #toStatusJson()} for public probes. The full report of
 *          {@link #log()}, {@link #toMap()}, {@link #toJson()} and
 *          {@link #healthCheck()} names the security services and the weaknesses
 *          of the installation; it is meant for operators and must only be served
 *          behind a permission check.
 */
public record JCustosRuntime(
    List<RegisteredJCustosService> services,
    List<JCustosBootstrapWarning> warnings,
    JCustosBootstrapMode mode) {

  /**
   * SL123: the one key of {@link #toStatusMap()} - the overall {@link Health} classification.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String STATUS_KEY = "status";

  public JCustosRuntime {
    Objects.requireNonNull(services, "services");
    Objects.requireNonNull(warnings, "warnings");
    Objects.requireNonNull(mode, "mode");
    services = List.copyOf(services);
    warnings = List.copyOf(warnings);
  }

  /**
   * Renders this runtime as a multiline human-readable string suitable
   * for logging at application startup. Contains only metadata
   * (SPI/impl class names, warning codes); never includes credentials,
   * tokens, pepper key material or anything user-supplied beyond the
   * stable {@code source} strings.
   * <p>
   * The text does name every security service with its implementation class and every
   * bootstrap finding, which includes the protections that are switched off (SL123,
   * CWE-497). It belongs in the application log, not in a response to a client.
   *
   * @return non-null multiline string ending with a final newline
   */
  public String log() {
    StringBuilder sb = new StringBuilder();
    sb.append("Security bootstrap diagnostics:\n");
    sb.append(" - mode = ").append(mode).append('\n');
    if (services.isEmpty()) {
      sb.append(" - services: (none)\n");
    } else {
      sb.append(" - services:\n");
      for (RegisteredJCustosService s : services) {
        sb.append("    * ").append(s.spi().getSimpleName())
            .append(": ").append(s.impl().getName())
            .append(" (").append(s.source());
        if (s.defaulted()) {
          sb.append(", default");
        }
        sb.append(")\n");
      }
    }
    sb.append(" - Warnings: ").append(warnings.size()).append('\n');
    for (JCustosBootstrapWarning w : warnings) {
      sb.append("    * [").append(w.severity()).append("] ")
          .append(w.code()).append(": ").append(w.message()).append('\n');
    }
    return sb.toString();
  }

  /**
   * One-line aggregated status suitable for a CLI banner or boot banner. It carries counts
   * only, no class names and no finding codes; for the body of a public probe use
   * {@link #toStatusJson()}, whose format is stable. Format:
   * <pre>{@code <status> | <N> services | <E> errors | <W> warnings | <I> INFO}</pre>
   * where {@code <status>} is {@code OK} when no {@link Severity#ERROR}
   * warnings exist and {@code FAIL} otherwise.
   * <p>
   * The format is informal and may shift across releases. Consumers that
   * need machine-stable output should use {@link #toMap()} or
   * {@link #toJson()} instead.
   *
   * @return non-null status line, without a trailing newline
   * @since 00.74.10
   */
  public String summary() {
    long errors = warnings.stream().filter(w -> w.severity() == Severity.ERROR).count();
    long warns = warnings.stream().filter(w -> w.severity() == Severity.WARNING).count();
    long infos = warnings.stream().filter(w -> w.severity() == Severity.INFO).count();
    String status = errors == 0 ? "OK" : "FAIL";
    return status
        + " | " + services.size() + " services"
        + " | " + errors + " errors"
        + " | " + warns + " warnings"
        + " | " + infos + " INFO";
  }

  /**
   * Immutable nested-map view of this runtime. Keys (in insertion order):
   * {@code mode}, {@code serviceCount}, {@code services}, {@code warningCount},
   * {@code warnings}. The output is the canonical data source for
   * {@link #toJson()} and for consumer-side serialisation through any other
   * JSON library.
   * <p>
   * Pure function of this record's contents — repeated calls return equal
   * maps.
   * <p>
   * <strong>For operators only (SL123, CWE-497, CWE-200).</strong> The map names the
   * implementation class and registration source of every security service and the
   * severity, code, message and suggested fix of every bootstrap finding - among them the
   * protections that are switched off, such as {@code bruteforce/noop-policy}. Serve it only
   * behind a permission check (for example a handler with
   * {@code @RequiresPermission("ops:health")}); a public probe of a load balancer gets
   * {@link #toStatusMap()}.
   *
   * @return non-null unmodifiable map preserving deterministic key order
   * @since 00.74.10
   */
  public Map<String, Object> toMap() {
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("mode", mode.name());
    out.put("serviceCount", services.size());
    out.put("services", services.stream()
        .map(JCustosRuntime::serviceToMap)
        .toList());
    out.put("warningCount", warnings.size());
    out.put("warnings", warnings.stream()
        .map(JCustosRuntime::warningToMap)
        .toList());
    return Collections.unmodifiableMap(out);
  }

  /**
   * Compact JSON serialisation of {@link #toMap()}.
   * <p>
   * The encoder is an internal RFC 8259 implementation; no Jackson or Gson
   * dependency is pulled in.
   * <p>
   * <strong>For operators only (SL123, CWE-497, CWE-200).</strong> The JSON is the full
   * bootstrap report of {@link #toMap()} and tells an anonymous caller which protections of
   * this installation are weak or absent. Write it from a diagnostics endpoint behind a
   * permission check (for example {@code /health/details} with
   * {@code @RequiresPermission(...)}); the public {@code /health} probe writes
   * {@link #toStatusJson()}.
   *
   * @return non-null JSON string
   * @since 00.74.10
   */
  public String toJson() {
    return JsonEncoder.encode(toMap());
  }

  /**
   * SL123 (CWE-497, CWE-200): the status-only view for a public probe - a load balancer, a
   * container orchestrator, an uptime monitor. One key, {@link #STATUS_KEY}, with the name of
   * the overall {@link Health} classification of {@link #healthCheck()}: {@code HEALTHY},
   * {@code DEGRADED} or {@code FAILED}. No class name, no finding code, message or suggested
   * fix, no service count and no mode, so the answer says nothing about the security
   * configuration of the installation.
   *
   * @return non-null unmodifiable map with the single key {@link #STATUS_KEY}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Map<String, Object> toStatusMap() {
    return Map.of(STATUS_KEY, healthCheck().overall().name());
  }

  /**
   * SL123: compact JSON serialisation of {@link #toStatusMap()}, for example
   * <code>{"status":"HEALTHY"}</code> - the body of a public {@code /health} probe, which may
   * carry {@code @PublicRoute}. The full report stays with {@link #toJson()} behind a
   * permission check.
   *
   * @return non-null JSON string
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public String toStatusJson() {
    return JsonEncoder.encode(toStatusMap());
  }

  /**
   * Structured health classification of the bootstrap. Pure function of
   * {@link #warnings()} plus a single wall-clock stamp on
   * {@link HealthStatus#inspectedAt()}.
   * <p>
   * The {@link HealthStatus#findings() findings} carry the code and message of every
   * bootstrap finding (SL123, CWE-497): the status is fit for deciding the HTTP status of a
   * probe, but the findings themselves are for operators only, behind a permission check. The
   * body of a public probe is {@link #toStatusJson()}.
   * <p>
   * Severity → overall classification:
   * <ul>
   *   <li>{@link Severity#ERROR} present ⇒ {@link Health#FAILED}.
   *   <li>{@link Severity#WARNING} present (no errors) ⇒ {@link Health#DEGRADED}.
   *   <li>Only {@link Severity#INFO} findings (or none) ⇒ {@link Health#HEALTHY}.
   * </ul>
   * INFO findings are intentionally non-degrading — they are
   * diagnostic-only.
   * <p>
   * The classification is a snapshot of the bootstrap: {@link #warnings()}
   * were collected once, at {@code install()}, and nothing is checked again
   * here. A finding that arises later — the warning ahead of a licence
   * expiry once its period begins, say — does not appear, and one that has
   * been resolved since (a renewed licence) stays until the next bootstrap.
   * For a status judged anew on every probe use a health check that runs its
   * indicators each time, such as the enterprise monitoring module's
   * {@code JCustosHealthCheck}.
   *
   * @return non-null health status snapshot
   * @since 00.74.10
   */
  public HealthStatus healthCheck() {
    List<HealthFinding> findings = warnings.stream()
        .map(w -> new HealthFinding(w.severity(), w.code(), w.message()))
        .toList();
    boolean anyError = findings.stream().anyMatch(f -> f.severity() == Severity.ERROR);
    boolean anyWarning = findings.stream().anyMatch(f -> f.severity() == Severity.WARNING);
    Health overall = anyError ? Health.FAILED : (anyWarning ? Health.DEGRADED : Health.HEALTHY);
    return new HealthStatus(overall, findings, services.size(), Instant.now());
  }

  // ── helpers ──────────────────────────────────────────────────────

  private static Map<String, Object> serviceToMap(RegisteredJCustosService s) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("spi", s.spi().getName());
    m.put("impl", s.impl().getName());
    m.put("source", s.source());
    m.put("defaulted", s.defaulted());
    return Collections.unmodifiableMap(m);
  }

  private static Map<String, Object> warningToMap(JCustosBootstrapWarning w) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("severity", w.severity().name());
    m.put("code", w.code());
    m.put("message", w.message());
    m.put("suggestedFix", w.suggestedFix());
    return Collections.unmodifiableMap(m);
  }
}
