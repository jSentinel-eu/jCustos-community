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
package eu.jsentinel.jcustos.demo.rest.server;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.ApiKeyDenied;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.ApiKeyAuthenticationService;
import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUser;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.BearerTokenExtractor;
import eu.jsentinel.jcustos.rest.RestClientAddress;
import eu.jsentinel.jcustos.rest.RestHeaders;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestJCustosVersionContext;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Demo {@link RestSubjectResolver} that resolves a {@code Bearer} token from
 * the {@code Authorization} header (parsed via {@link BearerTokenExtractor})
 * and looks it up in {@link DemoTokenStore}.
 * <p>
 * Also implements {@link #resolveSessionMetadata(RestRequest)}: builds a
 * {@link SessionMetadata} from the token's {@link DemoTokenStore.Metadata}
 * and reports the {@code lastActivityAt} as it stood <em>before</em> the
 * current request, so the {@code SessionPolicy.evaluate(...)} idle check
 * sees the actual idle gap.
 * <p>
 * SB33 (CWE-613): the resolver asks the registered {@link SessionPolicy} about that view
 * itself. A session past its idle timeout or absolute lifetime is revoked on the first
 * refused request ({@link DemoTokenStore#revoke(String)} drops the token and deletes its
 * session record). The view is returned either way, so the REST filter reaches the same
 * decision and writes the {@code SessionExpired} event and the {@code 401} as before. Until
 * 00.84.30 the refused request itself refreshed {@code lastActivityAt}, and the next request
 * with the same token was served again - the idle timeout only ever refused a single request.
 * <p>
 * SB39 (CWE-613): {@code resolveSessionMetadata} records no activity at all. The filters ask
 * for the metadata before they authorise the request, so activity recorded there was also
 * recorded for a request then refused with {@code 403}. {@link DemoHttpRouter} calls
 * {@link #recordActivity(RestRequest)} inside the handler callback, after the filter has
 * accepted the request. Copy this order into your own resolver and router: read the session
 * while deciding, record the activity once the request is accepted.
 * <p>
 * JS-SEC-131 (CWE-613) and JS-SEC-117 (CWE-522): {@link #resolveSessionId(RestRequest)}
 * names the session of a bearer token by its {@linkplain DemoTokenStore#sessionReference
 * session reference} - the key {@link DemoTokenStore} records the session under - so the
 * REST filters refuse a token whose record was revoked. The version context carries the
 * same reference, never the token.
 * <p>
 * SB32 (CWE-613, CWE-269): an {@value #API_KEY_HEADER} request is checked against the
 * account behind the key on every use, not only against the key record:
 * <ul>
 *   <li>A key whose account no longer exists resolves to no subject - the request is
 *       answered with {@code 401} unless it also carries a valid bearer token - and an
 *       {@link ApiKeyDenied} event with the reason {@value #REASON_SUBJECT_REMOVED} records
 *       the refusal - since 00.87.00 bundled per key and second like the refusals of the
 *       service (SL011, CWE-779).</li>
 *   <li>The subject of a key carries the key's scopes <em>intersected</em> with the
 *       permissions of the account's current role, so a role change narrows the key at
 *       once, and a key cannot grant its subject more than the subject's role does.</li>
 *   <li>{@link #resolveJCustosVersionContext(RestRequest)} follows the same precedence as
 *       {@link #resolveSubject(RestRequest)}: for a request served through its API key it
 *       reports the subject's security version from the moment the key was minted. Every
 *       later bump - a role change, a deletion, a disabled account - therefore answers the
 *       key with {@code 401 SessionStale}, as it does a bearer token issued before the bump.
 *       </li>
 * </ul>
 * {@link #resolveSessionId(RestRequest)} keeps naming the bearer token's session even when
 * an API key wins the subject: a request that carries a revoked bearer session stays
 * refused, whatever else it carries. An API key has no session record of its own.
 * <p>
 * Known narrow window: {@code RestJCustosVersionFilter} asks for the version context and the
 * subject in two separate calls. A key that expires or is revoked between them was checked
 * for its version, while the subject then falls back to a bearer token the same request
 * carries, whose version was not checked. Exploiting it needs a stale bearer token sent
 * alongside the key and a gap of milliseconds; the bearer token's revocation is still checked
 * ({@link #resolveSessionId(RestRequest)}). Closing it fully needs a per-request cache of
 * the resolved key, which {@code RestRequest} does not offer.
 * <p>
 * Only the constructor {@link DemoRestServer} uses wires the account check; the public
 * constructors without a user store refuse every API key (SB32).
 */
public final class DemoSubjectResolver implements RestSubjectResolver {

  /** Header carrying the long-lived API key (plain value). */
  public static final String API_KEY_HEADER = "X-Api-Key";

  /**
   * The {@link ApiKeyDenied} reason of a key whose account no longer exists: {@value}.
   *
   * @since 00.84.30
   */
  public static final String REASON_SUBJECT_REMOVED = "SubjectRemoved";

  /** Prefix of the session id an API key's version context carries. */
  static final String API_KEY_SESSION_PREFIX = "apikey:";

  /** Hex characters of the key hash the version context's session id carries. */
  private static final int API_KEY_SESSION_HASH_LENGTH = 16;

  private static final BearerTokenExtractor BEARER = new BearerTokenExtractor();

  private final DemoTokenStore tokens;
  private final DemoRolePermissionMapping mapping;
  private final ApiKeyAuthenticationService apiKeyAuth;
  private final DemoApiKeyIndex apiKeys;
  private final DemoUserStore users;
  /** SL011: at most one {@value #REASON_SUBJECT_REMOVED} event per key and second. */
  private final RefusalAuditThrottle<RemovedKey> subjectRemovedAudit = new RefusalAuditThrottle<>(
      RefusalAuditThrottle.INTERVAL, ApiKeyAuthenticationService.MAX_TRACKED_REFUSAL_KEYS);

  public DemoSubjectResolver(DemoTokenStore tokens, DemoRolePermissionMapping mapping) {
    this(tokens, mapping, null);
  }

  /**
   * Resolver without the account check of SB32.
   * <p>
   * Since 00.84.30 every API key is refused through this constructor: without the user
   * store the resolver cannot tell whether the key's account still exists, and a key that
   * outlives its account is what SB32 closes. {@link DemoRestServer} wires the account
   * check through the package's full constructor.
   *
   * @param apiKeyAuth ignored for the subject since 00.84.30; kept for compatibility
   */
  public DemoSubjectResolver(DemoTokenStore tokens,
                             DemoRolePermissionMapping mapping,
                             ApiKeyAuthenticationService apiKeyAuth) {
    this.tokens = tokens;
    this.mapping = mapping;
    this.apiKeyAuth = apiKeyAuth;
    this.apiKeys = null;
    this.users = null;
  }

  /**
   * Full wiring with the account check of SB32.
   *
   * @param apiKeyAuth authenticates the {@value #API_KEY_HEADER} value; non-null
   * @param apiKeys    version snapshots and issuers of the keys; non-null
   * @param users      the accounts behind the keys' subject ids; non-null
   */
  DemoSubjectResolver(DemoTokenStore tokens,
                      DemoRolePermissionMapping mapping,
                      ApiKeyAuthenticationService apiKeyAuth,
                      DemoApiKeyIndex apiKeys,
                      DemoUserStore users) {
    this.tokens = tokens;
    this.mapping = mapping;
    this.apiKeyAuth = Objects.requireNonNull(apiKeyAuth, "apiKeyAuth");
    this.apiKeys = Objects.requireNonNull(apiKeys, "apiKeys");
    this.users = Objects.requireNonNull(users, "users");
  }

  @Override
  public Optional<JCustosSubject> resolveSubject(RestRequest request) {
    // V00.70 Phase-7b API-key path takes precedence — a request that
    // ships a valid X-Api-Key uses the scopes recorded on the key, narrowed
    // to the permissions of its account's current role (SB32), as its
    // entire authorization surface (no role inheritance from any session token).
    Optional<JCustosSubject> apiKeySubject = resolveApiKeySubject(request);
    if (apiKeySubject.isPresent()) {
      return apiKeySubject;
    }
    return extractToken(request).flatMap(tokens::resolve).map(this::toSubject);
  }

  private Optional<JCustosSubject> resolveApiKeySubject(RestRequest request) {
    if (apiKeyAuth == null || users == null) {
      return Optional.empty();
    }
    // SL011 (CWE-779): the refusals of unknown keys are bundled per client address
    String clientAddress = RestClientAddress.resolve(request).orElse(null);
    Optional<ApiKeyRecord> record = RestHeaders.first(request, API_KEY_HEADER)
        .flatMap(plainKey -> apiKeyAuth.authenticate(plainKey, clientAddress));
    if (record.isEmpty()) {
      return Optional.empty();
    }
    Optional<DemoUser> account = users.findUser(record.get().subjectId().value());
    if (account.isEmpty()) {
      auditSubjectRemoved(record.get());
      return Optional.empty();
    }
    return Optional.of(toApiKeySubject(record.get(), account.get()));
  }

  /**
   * The API key a request is served through: the {@value #API_KEY_HEADER} value names an
   * active key whose account still exists. Mirrors the decision of
   * {@link #resolveSubject(RestRequest)} without its audit events.
   *
   * @return the key record, or empty when the request is not served through an API key
   */
  Optional<ApiKeyRecord> activeApiKey(RestRequest request) {
    if (apiKeyAuth == null || users == null) {
      return Optional.empty();
    }
    return RestHeaders.first(request, API_KEY_HEADER)
        .flatMap(plainKey -> apiKeys.findActive(plainKey, Instant.now(Clock.systemUTC())))
        .filter(record -> users.findUser(record.subjectId().value()).isPresent());
  }

  /** @return the key index of the full wiring; empty for the public constructors */
  Optional<DemoApiKeyIndex> apiKeyIndex() {
    return Optional.ofNullable(apiKeys);
  }

  /** @return the role-to-permission mapping the subjects are built with */
  DemoRolePermissionMapping mapping() {
    return mapping;
  }

  private JCustosSubject toApiKeySubject(ApiKeyRecord record, DemoUser account) {
    // SB32 (CWE-269): a key never grants more than its account's current role.
    Set<PermissionName> granted = mapping.permissionsFor(account.role().roleName());
    Set<PermissionName> effective = new LinkedHashSet<>(record.scopes());
    effective.retainAll(granted);
    return new JCustosSubject(
        record.subjectId().value(),
        record.name(),
        Set.of(),
        Set.copyOf(effective));
  }

  /**
   * SL011 (CWE-779): counts the refusal under the key and publishes what the throttle releases,
   * together with the held-back counts of other keys whose second is over. The log line follows
   * the published events, so it is bounded the same way.
   */
  private void auditSubjectRemoved(ApiKeyRecord record) {
    Instant now = Instant.now(Clock.systemUTC());
    List<RefusalAuditThrottle.Publication<RemovedKey>> publications = new ArrayList<>(
        subjectRemovedAudit.refused(
            new RemovedKey(record.keyHash(), record.subjectId().value()), now));
    publications.addAll(
        subjectRemovedAudit.flushDue(now, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP));
    for (RefusalAuditThrottle.Publication<RemovedKey> publication : publications) {
      ApiKeyDenied event = switch (publication) {
        case RefusalAuditThrottle.Publication.OfKey<RemovedKey> ofKey -> new ApiKeyDenied(now,
            ofKey.key().subjectId(), ofKey.key().keyHash(), REASON_SUBJECT_REMOVED,
            ofKey.refusals());
        case RefusalAuditThrottle.Publication.Aggregate<RemovedKey> aggregate -> new ApiKeyDenied(
            now, "", ApiKeyDenied.UNATTRIBUTED_KEY_HASH, REASON_SUBJECT_REMOVED,
            aggregate.refusals());
      };
      HasLogger.staticLogger().info("API key {} refused {} time(s): account {} no longer exists",
          SessionRef.of(event.keyHash()), event.refusalCount(), event.subjectId());
      try {
        JCustosServiceResolver.securityAuditService().publish(event);
      } catch (RuntimeException ignored) {
        // sinks must not block authentication
      }
    }
  }

  /**
   * Publishes every refusal of an API key still counted - by the service and by the
   * {@value #REASON_SUBJECT_REMOVED} throttle - for a server that shuts down (SL011).
   *
   * @return the number of events published
   */
  int flushRefusalAudit() {
    int published = apiKeyAuth == null ? 0 : apiKeyAuth.flushRefusalAudit();
    Instant now = Instant.now(Clock.systemUTC());
    for (RefusalAuditThrottle.Publication<RemovedKey> publication
        : subjectRemovedAudit.flushAll(now)) {
      ApiKeyDenied event = switch (publication) {
        case RefusalAuditThrottle.Publication.OfKey<RemovedKey> ofKey -> new ApiKeyDenied(now,
            ofKey.key().subjectId(), ofKey.key().keyHash(), REASON_SUBJECT_REMOVED,
            ofKey.refusals());
        case RefusalAuditThrottle.Publication.Aggregate<RemovedKey> aggregate -> new ApiKeyDenied(
            now, "", ApiKeyDenied.UNATTRIBUTED_KEY_HASH, REASON_SUBJECT_REMOVED,
            aggregate.refusals());
      };
      try {
        JCustosServiceResolver.securityAuditService().publish(event);
        published++;
      } catch (RuntimeException ignored) {
        // sinks must not block the shutdown
      }
    }
    return published;
  }

  /** Key hash and subject a {@value #REASON_SUBJECT_REMOVED} refusal is counted under. */
  private record RemovedKey(String keyHash, String subjectId) {
  }

  @Override
  public Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) {
    // SB32: the same precedence as resolveSubject - a request served through its API key
    // is checked against the key's version snapshot, not against the bearer token.
    Optional<ApiKeyRecord> apiKey = activeApiKey(request);
    if (apiKey.isPresent()) {
      ApiKeyRecord record = apiKey.get();
      return Optional.of(new RestJCustosVersionContext(
          record.subjectId(),
          TenantId.DEFAULT,
          apiKeys.snapshot(record.keyHash()),
          apiKeySessionId(record.keyHash())));
    }
    Optional<String> token = extractToken(request);
    return token
        .flatMap(s -> tokens.resolveMetadata(s)
        .map(metadata -> new RestJCustosVersionContext(
            SubjectId.of(metadata.user().username()),
            TenantId.DEFAULT,
            metadata.snapshot(),
            DemoTokenStore.sessionReference(s))));
  }

  /** The session id of an API key's version context: a prefix of the key's hash. */
  static String apiKeySessionId(String keyHash) {
    return API_KEY_SESSION_PREFIX
        + keyHash.substring(0, Math.min(API_KEY_SESSION_HASH_LENGTH, keyHash.length()));
  }

  @Override
  public Optional<SessionId> resolveSessionId(RestRequest request) {
    return extractToken(request)
        .map(token -> SessionId.of(DemoTokenStore.sessionReference(token)));
  }

  @Override
  public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
    Optional<String> token = extractToken(request);
    if (token.isEmpty()) {
      return Optional.empty();
    }
    Optional<DemoTokenStore.Metadata> metadata = tokens.resolveMetadata(token.get());
    if (metadata.isEmpty()) {
      return Optional.empty();
    }
    DemoTokenStore.Metadata m = metadata.get();
    // The snapshot carries lastActivityAt as it stood before this request - the gap the
    // policy needs to detect an idle timeout.
    SessionMetadata snapshot = new SessionMetadata(
        m.user().username(), m.createdAt(), m.lastActivityAt());
    // SB33 (CWE-613): an expired session is revoked now. TimeoutSessionPolicy.evaluate is a
    // pure query, so asking it here as well as in the filter audits nothing twice; the
    // filter refuses this request on the same snapshot, and every later request with the
    // token is unknown. SB39: no activity is recorded here - see recordActivity.
    SessionPolicyDecision decision = JCustosServiceResolver.sessionPolicy().evaluate(snapshot);
    if (!(decision instanceof SessionPolicyDecision.Active)) {
      tokens.revoke(token.get());
      HasLogger.staticLogger().info("Session {} of {} revoked: {}",
          DemoTokenStore.sessionReference(token.get()), m.user().username(),
          decision.getClass().getSimpleName());
    }
    return Optional.of(snapshot);
  }

  /**
   * Records that the bearer session of {@code request} served a request now.
   * <p>
   * SB39 (CWE-613): call it only after the REST filter has accepted the request - from the
   * handler it hands the request to, as {@link DemoHttpRouter} does. Called any earlier, a
   * request then refused with {@code 401} or {@code 403} would extend the session. As a
   * second guard a session the registered {@link SessionPolicy} no longer rates
   * {@link SessionPolicyDecision.Active Active} is left untouched: recording activity for it
   * would revive it (SB33). A request without a bearer token - an API key alone, say -
   * records nothing.
   *
   * @param request the accepted request
   * @return {@code true} when activity was recorded
   * @since 00.84.30
   */
  public boolean recordActivity(RestRequest request) {
    Optional<String> token = extractToken(request);
    Optional<DemoTokenStore.Metadata> metadata = token.flatMap(tokens::resolveMetadata);
    if (metadata.isEmpty()) {
      return false;
    }
    DemoTokenStore.Metadata m = metadata.get();
    SessionMetadata view = new SessionMetadata(
        m.user().username(), m.createdAt(), m.lastActivityAt());
    if (!(JCustosServiceResolver.sessionPolicy().evaluate(view)
        instanceof SessionPolicyDecision.Active)) {
      return false;
    }
    return tokens.markActivity(token.get()).isPresent();
  }

  static Optional<String> extractToken(RestRequest request) {
    return BEARER.extract(request);
  }

  private JCustosSubject toSubject(DemoUser user) {
    RoleName roleName = user.role().roleName();
    Set<PermissionName> permissions = mapping.permissionsFor(roleName);
    return new JCustosSubject(
        user.username(),
        user.displayName(),
        Set.of(roleName),
        permissions);
  }
}