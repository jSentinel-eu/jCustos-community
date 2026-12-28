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
package eu.jsentinel.jcustos.admin.emergency;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukHasher;
import eu.jsentinel.jcustos.credential.webauthn.emergency.FileEmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A real {@link EmergencyAccessBackend} for the tests: the emergency access in a
 * {@link FileEmergencyAccessStore} of a temporary data directory, enrolment links in memory
 * (shared with the redemption the tests run as "the application"), a real security-key policy
 * and the real password pipeline with a cheap PBKDF2 policy. No mocks.
 */
public final class EmergencyTestBackend implements EmergencyAccessBackend {

  public static final String RP_ID = "login.example.com";
  public static final Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  public static final String HOST = "host-a";
  /** A role with a hardware requirement. */
  public static final RoleName OFFICE = new RoleName("office");
  /** A role without one. */
  public static final RoleName EDITOR = new RoleName("editor");
  public static final UUID NITROKEY = UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a");
  public static final PermissionName ADMINISTRATION =
      EmergencyAccessService.DEFAULT_ADMIN_PERMISSION;

  /** Clock that only moves when the test says so. */
  public static final class MutableClock extends Clock {
    private final AtomicReference<Instant> now = new AtomicReference<>(T0);

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now.get();
    }

    public void advance(Duration step) {
      now.updateAndGet(instant -> instant.plus(step));
    }
  }

  /** Audit service that keeps every record. */
  public static class RecordingAudit implements JCustosAuditService {
    public final List<AuditEvent> events = new CopyOnWriteArrayList<>();
    /** {@link AuditTenant#current()} at each publish, by event identity (SC022). */
    private final Map<AuditEvent, Optional<TenantId>> tenants =
        Collections.synchronizedMap(new IdentityHashMap<>());

    @Override
    public void publish(AuditEvent event) {
      tenants.put(event, AuditTenant.current());
      events.add(event);
    }

    /**
     * The audit tenant scope {@code event} was published in.
     *
     * @param event a recorded event, compared by identity
     * @return the tenant of the scope, or empty when it was published outside a scope
     */
    public Optional<TenantId> tenantOf(AuditEvent event) {
      Optional<TenantId> tenant = tenants.get(event);
      if (tenant == null) {
        throw new AssertionError("not recorded: " + event.getClass().getSimpleName());
      }
      return tenant;
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }

    public <E extends AuditEvent> List<E> of(Class<E> type) {
      return events.stream().filter(type::isInstance).map(type::cast).toList();
    }
  }

  /** KDF limiter that admits every derivation and counts them. */
  public static final class CountingLimiter implements KdfExecutionLimiter {
    public final AtomicInteger leases = new AtomicInteger();

    @Override
    public Optional<Lease> acquire() {
      leases.incrementAndGet();
      return Optional.of(() -> { });
    }
  }

  public final MutableClock clock = new MutableClock();
  public final RecordingAudit audit = new RecordingAudit();
  public final List<MultiFactorAuditEvent> alarms = new CopyOnWriteArrayList<>();
  /** The tenant of every alarm, in the order of {@link #alarms} (SC011). */
  public final List<TenantId> alarmTenants = new CopyOnWriteArrayList<>();
  /** The tenant of every audit service the command resolved (SC011). */
  public final List<TenantId> auditTenants = new CopyOnWriteArrayList<>();
  public final CountingLimiter kdf = new CountingLimiter();
  public final FileEmergencyAccessStore store;
  public final EnrolmentLinkStore links = EnrolmentLinkStore.inMemory(clock);
  public final Map<String, EmergencyAccount> accounts = new ConcurrentHashMap<>();
  public final SecurityKeyPolicyEvaluator policy = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(OFFICE, Set.of(NITROKEY)),
          RoleSecurityKeyRule.optional(EDITOR))));
  private final PasswordHashingService hashing;
  public volatile boolean closed;

  public EmergencyTestBackend(Path dataDirectory) {
    this(dataDirectory, null);
  }

  public EmergencyTestBackend(Path dataDirectory, PasswordHashingService hashing) {
    this.store = new FileEmergencyAccessStore(
        dataDirectory.resolve("emergency-access.properties"));
    this.hashing = hashing != null ? hashing
        : PasswordHashingServices.defaults(fastPolicy(), kdf, NoOpPepperService.INSTANCE,
            VerificationCostFloor.of(Duration.ofMillis(1)));
  }

  /** Adds an account under {@code name}, with the subject id {@code name}. */
  public EmergencyTestBackend account(String name, Set<RoleName> roles,
                                      Set<PermissionName> permissions) {
    accounts.put(name, new EmergencyAccount(SubjectId.of(name), roles, permissions));
    return this;
  }

  /** An administrator whose role carries a hardware requirement. */
  public EmergencyTestBackend administrator(String name) {
    return account(name, Set.of(OFFICE), Set.of(ADMINISTRATION));
  }

  /** The service as the command wires it. */
  public EmergencyAccessService service() {
    return new EmergencyAccessService(store, links, new EmergencyPukHasher(hashing),
        accounts(), policy, RP_ID)
        .withClock(clock)
        .withTenantAudit(this::audit)
        .withAlarm(alarm());
  }

  @Override
  public String rpId() {
    return RP_ID;
  }

  @Override
  public EmergencyAccessStore emergencyAccessStore() {
    return store;
  }

  @Override
  public EnrolmentLinkStore enrolmentLinks() {
    return links;
  }

  @Override
  public EmergencyAccountLookup accounts() {
    return (tenant, name) -> Result.success(Optional.ofNullable(accounts.get(name)));
  }

  @Override
  public SecurityKeyPolicyEvaluator securityKeyPolicy() {
    return policy;
  }

  @Override
  public PasswordHashingService pukHashing() {
    return hashing;
  }

  @Override
  public JCustosAuditService audit() {
    return audit;
  }

  @Override
  public JCustosAuditService audit(TenantId tenant) {
    auditTenants.add(tenant);
    return audit;
  }

  @Override
  public EmergencyAlarm alarm() {
    return (tenant, record) -> {
      alarmTenants.add(tenant);
      alarms.add(record);
    };
  }

  @Override
  public Clock clock() {
    return clock;
  }

  @Override
  public Optional<String> enrolmentUrlOf(String token) {
    // SC090: the fragment form - a browser sends no fragment, so no access log sees the token
    return Optional.of("https://" + RP_ID + "/enrolment#token="
        + java.net.URLEncoder.encode(token, java.nio.charset.StandardCharsets.UTF_8));
  }

  @Override
  public TenantId defaultTenant() {
    return TenantId.DEFAULT;
  }

  @Override
  public void close() {
    closed = true;
  }

  static PasswordHashPolicy fastPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
        .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
        .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
        .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
        .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
        .build();
  }
}
