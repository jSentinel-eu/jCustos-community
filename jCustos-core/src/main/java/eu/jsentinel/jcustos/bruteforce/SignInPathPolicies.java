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
package eu.jsentinel.jcustos.bruteforce;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authentication.SubjectSignInGate;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Clock;
import java.util.Collections;
import java.util.EnumMap;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * One {@link LoginAttemptPolicy} per {@link SignInPath}, and the
 * {@link SubjectSignInGate} every path but the password asks (WebAuthn-6, Architecture 5.9 and
 * 6.6 of 00.86.00; TOTP concept A.5).
 *
 * <p><strong>Separate counters.</strong> Every path is throttled by its own policy instance with
 * its own counters - in memory its own tables, store-backed its own {@link LoginAttemptStore}.
 * Failed passwords therefore lock the password path only: whoever knows a user name and guesses
 * passwords does not lock the account holder out of a passwordless sign-in with a security key,
 * and failed one-time passwords or recovery codes do not lock the password. The
 * {@link LoginAttemptKey} is unchanged; a path is a policy instance, not a field of the key
 * (open point 8, decided 13.12.2026). {@link Builder#build()} refuses one policy instance, or
 * one store, for two paths, because two paths that share counters lock each other.
 *
 * <p><strong>The administrative lock covers every path.</strong> {@code CredentialStatus.LOCKED},
 * {@code DISABLED} and {@code COMPROMISED} are no counters. The password check judges the status
 * itself; every other path asks {@link #signInGate()} - for example a
 * {@link eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate} over the
 * credential store - in {@link #admit} and once more in {@link #confirmSuccess}, so a lock set
 * while a credential was being checked still refuses the sign-in. A gate that cannot judge the
 * account refuses as well (fail closed, RF04). Without a configured gate the default is
 * {@link SubjectSignInGate#allowAll()}, and the administrative lock does not reach the paths
 * beyond the password; {@link #hasAccountAwareSignInGate()} tells, and the DX bootstrap reports
 * it as the diagnosis {@code webauthn/sign-in-gate-allow-all}.
 *
 * <p><strong>Protocol of one attempt.</strong> As for a single {@link LoginAttemptPolicy}, an
 * admitted attempt is a reservation:
 * <ol>
 *   <li>{@link #admit} - before the credential (assertion, one-time password, recovery code, link)
 *       is checked. Anything but {@link SignInPathDecision.Admitted} means: do not check it, answer
 *       with the generic error of the path.</li>
 *   <li>Between admission and check, the path's {@link #credentialCheckGate(SignInPath)} bounds
 *       how many checks run at once (Architecture 6.6: it applies to signature checks too).</li>
 *   <li>Exactly one report: {@link #confirmSuccess} - and only on
 *       {@link SignInPathDecision.Admitted} may the session be established -,
 *       {@link #recordFailure} or {@link #abandonAttempt}.</li>
 * </ol>
 *
 * <p><strong>Tenant (SC008, CWE-307, CWE-639, since 00.87.00).</strong> Every call sets the
 * tenant it is given into the context before the policy counts it
 * ({@link LoginAttemptContext#withTenant}), so the account and (account, address) counters are
 * keyed on tenant, user name and address: an account of the same name in another tenant neither
 * clears nor locks them. A {@code null} tenant keeps the tenant of the context, and so does
 * {@link TenantId#DEFAULT} next to a context in another tenant: the more specific tenant keys the
 * counters and is the one the sign-in gate judges. A tenant other
 * than {@link TenantId#DEFAULT} that differs from a context tenant other than
 * {@link TenantId#DEFAULT} is refused with an {@link IllegalArgumentException} - the services
 * above answer {@code Unavailable}, fail closed. The address counter stays shared by all tenants.
 * The reports {@link #recordFailure(SignInPath, LoginAttemptContext, TenantId, String)} and
 * {@link #abandonAttempt(SignInPath, LoginAttemptContext, TenantId)} take the tenant like
 * {@link #admit} does; {@link #peek} asks with the same key.
 *
 * <p><strong>Administration.</strong> {@link #administration()} combines the
 * {@link LoginAttemptAdministration} of every path: {@link LockoutInfo#path()} names the path of
 * each lockout, and an unlock lifts one path or, without a path, all of them. The
 * {@code LockoutManagementView} (Vaadin) and the {@code RestLockoutAdministrationHandler} (REST)
 * take it in place of the administration of the password policy.
 *
 * <pre>{@code
 * SignInPathPolicies paths = SignInPathPolicies.builder(JCustosServiceResolver.loginAttemptPolicy())
 *     .signInGate(new CredentialStatusSignInGate(credentialStore))
 *     .build();
 * }</pre>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class SignInPathPolicies implements HasLogger {

  /**
   * Failures from one client address (or IPv6 prefix) within the window that lock the address on
   * a path whose policy the builder creates: {@value}. Four times the account threshold of
   * {@link LoginAttemptConfiguration#defaults()}, so that a few account holders behind one
   * address do not lock each other.
   */
  public static final int DEFAULT_ADDRESS_FAILURE_THRESHOLD = 20;

  private final Map<SignInPath, LoginAttemptPolicy> policies;
  private final SubjectSignInGate signInGate;
  private final LoginAttemptAdministration administration;

  private SignInPathPolicies(Map<SignInPath, LoginAttemptPolicy> policies,
                             SubjectSignInGate signInGate) {
    this.policies = Collections.unmodifiableMap(new EnumMap<>(policies));
    this.signInGate = signInGate;
    this.administration = new SignInPathAdministration(this.policies);
  }

  /**
   * A builder whose password path is throttled by {@code passwordPolicy} - usually the
   * application's {@link JCustosServiceResolver#loginAttemptPolicy()}.
   *
   * @param passwordPolicy policy of {@link SignInPath#PASSWORD}; non-null
   * @return a builder; every other path gets a policy of its own unless one is configured
   */
  public static Builder builder(LoginAttemptPolicy passwordPolicy) {
    return new Builder(passwordPolicy);
  }

  /**
   * Policies with {@code passwordPolicy} on the password path, an
   * {@link InMemoryLoginAttemptPolicy} with {@link #defaultLimits(SignInPath)} on every other path
   * and {@link SubjectSignInGate#allowAll()}.
   *
   * @param passwordPolicy policy of {@link SignInPath#PASSWORD}; non-null
   * @return the policies
   */
  public static SignInPathPolicies of(LoginAttemptPolicy passwordPolicy) {
    return builder(passwordPolicy).build();
  }

  /**
   * The limits of a policy the builder creates for a path without one: the account thresholds
   * of {@link LoginAttemptConfiguration#defaults()} - five failures within 15 minutes lock the
   * account on that path for 15 minutes, doubling up to four hours (TOTP concept A.5) - and an
   * address counter of {@link #DEFAULT_ADDRESS_FAILURE_THRESHOLD} failures with the same window
   * and lockouts.
   *
   * @param path the path; non-null
   * @return the default limits of {@code path}
   */
  public static LoginAttemptLimits defaultLimits(SignInPath path) {
    Objects.requireNonNull(path, "path");
    LoginAttemptConfiguration account = LoginAttemptConfiguration.defaults();
    return LoginAttemptLimits.of(account).withAddressLimit(new LoginAttemptLimits.AddressLimit(
        DEFAULT_ADDRESS_FAILURE_THRESHOLD, account.window(), account.initialLockout(),
        account.maxLockout()));
  }

  /**
   * @param path the path; non-null
   * @return the policy that throttles {@code path}; never {@code null}
   */
  public LoginAttemptPolicy policy(SignInPath path) {
    return policies.get(Objects.requireNonNull(path, "path"));
  }

  /**
   * @param path the path; non-null
   * @return the gate that bounds the concurrent credential checks of {@code path}
   */
  public CredentialCheckGate credentialCheckGate(SignInPath path) {
    return policy(path).credentialCheckGate();
  }

  /**
   * @return the gate every path but {@link SignInPath#PASSWORD} asks; never {@code null}
   */
  public SubjectSignInGate signInGate() {
    return signInGate;
  }

  /**
   * @return {@code false} when the gate is {@link SubjectSignInGate#allowAll()} - then an
   *         administrative lock of the account does not refuse the paths beyond the password
   */
  public boolean hasAccountAwareSignInGate() {
    return signInGate != SubjectSignInGate.allowAll();
  }

  /**
   * @return the combined administration of every path that offers one; see the type description
   */
  public LoginAttemptAdministration administration() {
    return administration;
  }

  /**
   * Admits an attempt on {@code path} before its credential is checked: first the path's
   * counter ({@link LoginAttemptPolicy#beforeAttempt}), then - on every path but the password -
   * the account through {@link #signInGate()}. A refusal by the gate gives the reservation back
   * without counting a failure: the credential was not checked.
   *
   * @param path    the path of the attempt; non-null
   * @param context user name and client address the counters are keyed on, together with the
   *                tenant (SC008); non-null
   * @param tenant  tenant of the account; {@code null} means the tenant of {@code context}
   * @param subject the account the attempt is for; non-null on every path but the password,
   *                ignored on the password path
   * @return {@link SignInPathDecision.Admitted} with a reservation the caller must report, or a
   *         refusal without one
   * @throws IllegalArgumentException when {@code tenant} and the tenant of {@code context} are two
   *                                  different tenants, neither of them {@link TenantId#DEFAULT}
   */
  public SignInPathDecision admit(SignInPath path, LoginAttemptContext context, TenantId tenant,
                                  SubjectId subject) {
    LoginAttemptPolicy policy = policy(path);
    LoginAttemptContext keyed = inTenant(context, tenant);
    if (path != SignInPath.PASSWORD) {
      Objects.requireNonNull(subject, "subject");
    }
    if (policy.beforeAttempt(keyed) instanceof LoginAttemptDecision.LockedOut lockedOut) {
      return new SignInPathDecision.LockedOut(path, lockedOut.remaining());
    }
    SignInPathDecision account = judgeAccount(path, keyed.tenant(), subject);
    if (!account.admitted()) {
      policy.abandonAttempt(keyed);
    }
    return account;
  }

  /**
   * Whether {@code path} is locked for the account of {@code context} in {@code tenant}, without
   * taking a reservation - the question a form asks before it offers the path. It forms the same
   * key as {@link #admit} (SC008).
   *
   * @param path    the path; non-null
   * @param context user name and client address; non-null
   * @param tenant  tenant of the account; {@code null} means the tenant of {@code context}
   * @return the decision of {@link LoginAttemptPolicy#peek}
   * @throws IllegalArgumentException as {@link #admit}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public LoginAttemptDecision peek(SignInPath path, LoginAttemptContext context, TenantId tenant) {
    return policy(path).peek(inTenant(context, tenant));
  }

  /**
   * Reports that the credential of an admitted attempt was accepted, and decides whether the
   * sign-in may complete. On every path but the password the account is judged once more, so
   * that an administrative lock set during the check refuses the sign-in; a refusal gives the
   * reservation back and keeps the failures of the path. Then
   * {@link LoginAttemptPolicy#confirmSuccess} decides: a lockout that came into force meanwhile
   * is kept, and the sign-in refused (JS-SEC-123).
   *
   * @param path    the path of the attempt; non-null
   * @param context the context {@link #admit} was called with; non-null
   * @param tenant  tenant of the account; {@code null} means the tenant of {@code context}
   * @param subject the account; non-null on every path but the password
   * @return {@link SignInPathDecision.Admitted} when the session may be established
   * @throws IllegalArgumentException as {@link #admit}
   */
  public SignInPathDecision confirmSuccess(SignInPath path, LoginAttemptContext context,
                                           TenantId tenant, SubjectId subject) {
    LoginAttemptPolicy policy = policy(path);
    LoginAttemptContext keyed = inTenant(context, tenant);
    if (path != SignInPath.PASSWORD) {
      Objects.requireNonNull(subject, "subject");
    }
    SignInPathDecision account = judgeAccount(path, keyed.tenant(), subject);
    if (!account.admitted()) {
      policy.abandonAttempt(keyed);
      return account;
    }
    if (policy.confirmSuccess(keyed) instanceof LoginAttemptDecision.LockedOut lockedOut) {
      return new SignInPathDecision.LockedOut(path, lockedOut.remaining());
    }
    return SignInPathDecision.Admitted.INSTANCE;
  }

  /**
   * Reports that the credential of an admitted attempt was rejected; counts on {@code path}
   * only. The policy publishes the {@code LoginFailed} event with the reason
   * {@code "<path code>: credentials rejected"}, for example {@code totp: credentials rejected}.
   *
   * @param path    the path of the attempt; non-null
   * @param context the context {@link #admit} was called with; non-null. Its tenant keys the
   *                counters - pass the tenant through
   *                {@link #recordFailure(SignInPath, LoginAttemptContext, TenantId, String)} when
   *                {@link #admit} was given it separately
   */
  public void recordFailure(SignInPath path, LoginAttemptContext context) {
    recordFailure(path, context, null, null);
  }

  /**
   * Reports that the credential of an admitted attempt was rejected, with the reason of the
   * {@code LoginFailed} event - for example that a one-time password was replayed.
   *
   * @param path    the path of the attempt; non-null
   * @param context the context {@link #admit} was called with; non-null
   * @param reason  reason for the audit event, without secrets; {@code null} or blank means
   *                {@code "<path code>: credentials rejected"}
   */
  public void recordFailure(SignInPath path, LoginAttemptContext context, String reason) {
    recordFailure(path, context, null, reason);
  }

  /**
   * Reports that the credential of an admitted attempt was rejected, in the tenant
   * {@link #admit} was given (SC008).
   *
   * @param path    the path of the attempt; non-null
   * @param context the context {@link #admit} was called with; non-null
   * @param tenant  the tenant {@link #admit} was called with; {@code null} means the tenant of
   *                {@code context}
   * @param reason  reason for the audit event, without secrets; {@code null} or blank means
   *                {@code "<path code>: credentials rejected"}
   * @throws IllegalArgumentException as {@link #admit}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public void recordFailure(SignInPath path, LoginAttemptContext context, TenantId tenant,
                            String reason) {
    LoginAttemptPolicy policy = policy(path);
    LoginAttemptContext keyed = inTenant(context, tenant);
    String effective = reason == null || reason.isBlank()
        ? path.code() + ": credentials rejected"
        : reason;
    policy.recordFailure(keyed, effective);
  }

  /**
   * Gives back an admitted attempt whose credential could not be checked (JS-SEC-126); the
   * counters of the path stay where they were.
   *
   * @param path    the path of the attempt; non-null
   * @param context the context {@link #admit} was called with; non-null
   */
  public void abandonAttempt(SignInPath path, LoginAttemptContext context) {
    abandonAttempt(path, context, null);
  }

  /**
   * Gives back an admitted attempt in the tenant {@link #admit} was given (SC008).
   *
   * @param path    the path of the attempt; non-null
   * @param context the context {@link #admit} was called with; non-null
   * @param tenant  the tenant {@link #admit} was called with; {@code null} means the tenant of
   *                {@code context}
   * @throws IllegalArgumentException as {@link #admit}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public void abandonAttempt(SignInPath path, LoginAttemptContext context, TenantId tenant) {
    policy(path).abandonAttempt(inTenant(context, tenant));
  }

  /**
   * SC008 (CWE-307, CWE-639): {@code context} in the tenant of the account - the context every
   * call of this class hands its policy. {@code null}, or {@link TenantId#DEFAULT} next to a
   * context in another tenant, keeps the tenant of the context; two different tenants, neither of
   * them the default, are refused - a caller that keys the counters on one tenant and judges the
   * account in another would let the accounts of two tenants share or skip a counter. A service
   * that hands the context on to further calls - a report after the check, an audit event - keys
   * it once with this method.
   *
   * @param context the context as the adapter built it; non-null
   * @param tenant  tenant of the account; {@code null} keeps the tenant of {@code context}
   * @return the context the counters are keyed on
   * @throws IllegalArgumentException when the two are different tenants, neither the default
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static LoginAttemptContext keyedContext(LoginAttemptContext context, TenantId tenant) {
    return inTenant(context, tenant);
  }

  private static LoginAttemptContext inTenant(LoginAttemptContext context, TenantId tenant) {
    Objects.requireNonNull(context, "context");
    if (tenant == null || tenant.equals(context.tenant())) {
      return context;
    }
    if (!TenantId.DEFAULT.equals(context.tenant()) && !TenantId.DEFAULT.equals(tenant)) {
      throw new IllegalArgumentException("the login-attempt context is in another tenant than "
          + "the account; pass the tenant of the account to both");
    }
    // a context built without a tenant takes the account's; a default tenant argument keeps the
    // context's, which is the more specific of the two
    return TenantId.DEFAULT.equals(tenant) ? context : context.withTenant(tenant);
  }

  /**
   * Whether the account may still sign in on {@code path}. The password path is not asked here:
   * its credential check judges the account status itself, and the gate's question - may the
   * subject sign in without a password - is not the password's.
   */
  private SignInPathDecision judgeAccount(SignInPath path, TenantId tenant, SubjectId subject) {
    if (path == SignInPath.PASSWORD) {
      return SignInPathDecision.Admitted.INSTANCE;
    }
    TenantId effectiveTenant = tenant == null ? TenantId.DEFAULT : tenant;
    Result<Boolean, String> verdict;
    try {
      verdict = signInGate.judge(effectiveTenant, subject);
    } catch (RuntimeException gateFailure) {
      verdict = Result.failure(gateFailure.toString());
    }
    if (verdict == null) {
      verdict = Result.failure("the sign-in gate answered null");
    }
    return verdict.fold(
        admitted -> Boolean.TRUE.equals(admitted)
            ? SignInPathDecision.Admitted.INSTANCE
            : new SignInPathDecision.AccountRefused(path),
        failure -> {
          logger().warn("sign-in-path/gate-failed: the sign-in gate could not judge subject "
                  + "'{}' on the path {}; the attempt is refused: {}",
              LogFieldScrubber.scrub(subject.value()), path.code(), failure);
          return new SignInPathDecision.AccountUndecidable(path);
        });
  }

  /**
   * Builds {@link SignInPathPolicies}. Not thread-safe; build once at start-up.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private final Map<SignInPath, LoginAttemptPolicy> policies = new EnumMap<>(SignInPath.class);
    private SubjectSignInGate signInGate = SubjectSignInGate.allowAll();
    private Clock clock = Clock.systemUTC();
    private JCustosAuditService auditService;

    private Builder(LoginAttemptPolicy passwordPolicy) {
      policies.put(SignInPath.PASSWORD, Objects.requireNonNull(passwordPolicy, "passwordPolicy"));
    }

    /**
     * Throttles {@code path} with {@code policy} - for example a
     * {@link StoreBackedLoginAttemptPolicy} over a store of its own in a cluster. A shipped
     * policy is bound to the path: its lockouts, unlock outcomes and unlock audit roles name
     * it from then on, and no later build may give it another path.
     *
     * <p>A policy of the application knows nothing of paths. The combined
     * {@link SignInPathPolicies#administration()} names the path in the lockouts and unlock
     * outcomes it hands out, but the unlock audit event is the one the policy writes itself -
     * usually with the password role
     * {@link LoginAttemptAdministration#AUDIT_ROLE_ACCOUNT_LOCKOUT} (or
     * {@link LoginAttemptAdministration#AUDIT_ROLE_ADDRESS_LOCKOUT}), not the role of the path.
     * The combined administration does not write a second event. An application policy whose
     * audit trail should tell the paths apart writes {@link SignInPath#accountLockoutAuditRole()}
     * and {@link SignInPath#addressLockoutAuditRole()} of its path itself.
     *
     * @param path   the path; non-null
     * @param policy its policy; non-null, and no other path's
     * @return this builder
     */
    public Builder path(SignInPath path, LoginAttemptPolicy policy) {
      policies.put(Objects.requireNonNull(path, "path"), Objects.requireNonNull(policy, "policy"));
      return this;
    }

    /**
     * @param gate the gate every path but the password asks; non-null. The default is
     *             {@link SubjectSignInGate#allowAll()}
     * @return this builder
     */
    public Builder signInGate(SubjectSignInGate gate) {
      this.signInGate = Objects.requireNonNull(gate, "gate");
      return this;
    }

    /**
     * @param clock time source of the policies the builder creates; non-null
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * @param auditService audit sink of the policies the builder creates; {@code null} resolves
     *                     it from {@link JCustosServiceResolver} on each event (the default)
     * @return this builder
     */
    public Builder auditService(JCustosAuditService auditService) {
      this.auditService = auditService;
      return this;
    }

    /**
     * Creates an {@link InMemoryLoginAttemptPolicy} with {@link #defaultLimits(SignInPath)} for
     * every path without a policy and binds the shipped policies to their paths.
     *
     * @return the policies
     * @throws IllegalArgumentException when two paths share one policy instance or one
     *                                  {@link LoginAttemptStore}
     * @throws IllegalStateException    when a shipped policy is already bound to another path -
     *                                  also a policy bound to {@link SignInPath#PASSWORD} by an
     *                                  earlier build; a refused build binds no policy
     */
    public SignInPathPolicies build() {
      Map<SignInPath, LoginAttemptPolicy> all = new EnumMap<>(policies);
      for (SignInPath path : SignInPath.values()) {
        all.computeIfAbsent(path, missing ->
            new InMemoryLoginAttemptPolicy(defaultLimits(missing), clock, auditService));
      }
      requireSeparateCounters(all);
      // check every binding before changing any, so that a refused build binds nothing
      all.forEach(Builder::requireBindable);
      all.forEach((path, policy) -> {
        switch (policy) {
          case InMemoryLoginAttemptPolicy inMemory -> inMemory.bindSignInPath(path);
          case StoreBackedLoginAttemptPolicy storeBacked -> storeBacked.bindSignInPath(path);
          default -> {
            // a policy of the application: the combined administration names its path
          }
        }
      });
      return new SignInPathPolicies(all, signInGate);
    }

    private static void requireBindable(SignInPath path, LoginAttemptPolicy policy) {
      boolean bindable = switch (policy) {
        case InMemoryLoginAttemptPolicy inMemory -> inMemory.canBindSignInPath(path);
        case StoreBackedLoginAttemptPolicy storeBacked -> storeBacked.canBindSignInPath(path);
        default -> true;
      };
      if (!bindable) {
        // a shipped policy that refuses the binding is bound, and reports its one bound path
        String bound = ((LoginAttemptAdministration) policy).signInPaths().iterator().next()
            .code();
        throw new IllegalStateException("the policy given for the sign-in path " + path.code()
            + " already counts the sign-in path " + bound
            + "; give every path its own policy instance");
      }
    }

    private static void requireSeparateCounters(Map<SignInPath, LoginAttemptPolicy> all) {
      Map<Object, SignInPath> owners = new IdentityHashMap<>();
      all.forEach((path, policy) -> {
        if (policy instanceof NoopLoginAttemptPolicy) {
          return; // counts nothing, so it shares nothing
        }
        claim(owners, policy, path, "policy instance");
        if (policy instanceof StoreBackedLoginAttemptPolicy storeBacked) {
          claim(owners, storeBacked.store(), path, "login-attempt store");
        }
      });
    }

    private static void claim(Map<Object, SignInPath> owners, Object counter, SignInPath path,
                              String what) {
      SignInPath owner = owners.putIfAbsent(counter, path);
      if (owner != null) {
        throw new IllegalArgumentException("the sign-in paths " + owner.code() + " and "
            + path.code() + " share one " + what + "; give every path counters of its own, or "
            + "failures on one path lock the other");
      }
    }
  }
}
