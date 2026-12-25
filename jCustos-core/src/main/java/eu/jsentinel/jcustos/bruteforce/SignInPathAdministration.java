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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/**
 * The administration of {@link SignInPathPolicies#administration()}: the
 * {@link LoginAttemptAdministration} of every path, combined (WebAuthn-6, Architecture 6.6 of
 * 00.86.00).
 *
 * <p>Every {@link LockoutInfo} and {@link UnlockOutcome} it hands out names its path - also when
 * the path's policy is one of the application that knows nothing of paths. A path whose policy
 * offers no administration, such as {@link NoopLoginAttemptPolicy}, is not part of
 * {@link #signInPaths()}: it has no lockouts and refuses an unlock.
 *
 * <p>The methods without a path act on every path: {@link #unlock(TenantId, String, String)}
 * lifts the account on each path in the order of {@link SignInPath} - each unlock audited by its
 * policy; a shipped policy uses the role of its path, a policy of the application its own audit,
 * usually the password role (see {@link LoginAttemptAdministration}) - and answers with the sum of the counters reset. When the
 * unlock fails on one path the other paths are still lifted, and the first failure is the
 * answer, so that the operator learns that not everything was lifted.
 */
final class SignInPathAdministration implements LoginAttemptAdministration {

  private final Map<SignInPath, LoginAttemptAdministration> byPath;
  private final Set<SignInPath> paths;

  SignInPathAdministration(Map<SignInPath, LoginAttemptPolicy> policies) {
    Map<SignInPath, LoginAttemptAdministration> administrations =
        new EnumMap<>(SignInPath.class);
    policies.forEach((path, policy) -> LoginAttemptAdministration.of(policy)
        .ifPresent(administration -> administrations.put(path, administration)));
    this.byPath = Collections.unmodifiableMap(administrations);
    this.paths = administrations.isEmpty()
        ? Set.of()
        : Collections.unmodifiableSet(EnumSet.copyOf(administrations.keySet()));
  }

  @Override
  public Set<SignInPath> signInPaths() {
    return paths;
  }

  /**
   * The account lockout of the first locked path in the order of {@link SignInPath} - the
   * password path when it is locked. {@link #lockoutsOf} lists every path.
   */
  @Override
  public Optional<LockoutInfo> lockoutOf(TenantId tenant, String userName) {
    return lockoutsOf(tenant, userName).stream().findFirst();
  }

  @Override
  public List<LockoutInfo> lockoutsOf(TenantId tenant, String userName) {
    List<LockoutInfo> found = new ArrayList<>();
    byPath.forEach((path, administration) -> administration.lockoutOf(tenant, userName)
        .map(info -> info.withPath(path))
        .ifPresent(found::add));
    return List.copyOf(found);
  }

  @Override
  public Optional<LockoutInfo> lockoutOf(SignInPath path, TenantId tenant, String userName) {
    Objects.requireNonNull(path, "path");
    LoginAttemptAdministration administration = byPath.get(path);
    return administration == null
        ? Optional.empty()
        : administration.lockoutOf(tenant, userName).map(info -> info.withPath(path));
  }

  /** Every path contributes at most {@code limit} entries; the soonest-ending come first. */
  @Override
  public List<LockoutInfo> lockouts(int limit) {
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    List<LockoutInfo> found = new ArrayList<>();
    byPath.forEach((path, administration) -> {
      for (LockoutInfo info : administration.lockouts(limit)) {
        found.add(info.withPath(path));
      }
    });
    found.sort(Comparator.comparing(LockoutInfo::lockedUntil)
        .thenComparing(LockoutInfo::path));
    return List.copyOf(found.size() > limit ? found.subList(0, limit) : found);
  }

  /** Asks the administration of {@code path} alone, so the limit is that path's. */
  @Override
  public List<LockoutInfo> lockouts(SignInPath path, int limit) {
    Objects.requireNonNull(path, "path");
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    LoginAttemptAdministration administration = byPath.get(path);
    if (administration == null) {
      return List.of();
    }
    return administration.lockouts(limit).stream().map(info -> info.withPath(path)).toList();
  }

  /** As {@link #lockouts(int)}, for one tenant; every path contributes at most {@code limit}. */
  @Override
  public List<LockoutInfo> lockouts(TenantId tenant, int limit) {
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    List<LockoutInfo> found = new ArrayList<>();
    byPath.forEach((path, administration) -> {
      for (LockoutInfo info : administration.lockouts(tenant, limit)) {
        found.add(info.withPath(path));
      }
    });
    found.sort(Comparator.comparing(LockoutInfo::lockedUntil)
        .thenComparing(LockoutInfo::path));
    return List.copyOf(found.size() > limit ? found.subList(0, limit) : found);
  }

  /** Asks the administration of {@code path} alone for the lockouts of {@code tenant}. */
  @Override
  public List<LockoutInfo> lockouts(SignInPath path, TenantId tenant, int limit) {
    Objects.requireNonNull(path, "path");
    LockoutAdministrationSupport.requirePositiveLimit(limit);
    LoginAttemptAdministration administration = byPath.get(path);
    if (administration == null) {
      return List.of();
    }
    return administration.lockouts(tenant, limit).stream()
        .map(info -> info.withPath(path))
        .toList();
  }

  /** {@code true} when the administration of every path separates the tenants. */
  @Override
  public boolean separatesTenants() {
    return !byPath.isEmpty()
        && byPath.values().stream().allMatch(LoginAttemptAdministration::separatesTenants);
  }

  @Override
  public Result<UnlockOutcome, UnlockError> unlock(TenantId tenant, String userName,
                                                   String actor) {
    Optional<UnlockError> invalid =
        LockoutAdministrationSupport.invalidArguments(userName, actor, "user name");
    if (invalid.isPresent()) {
      return Result.failure(invalid.get());
    }
    return onEveryPath(administration -> administration.unlock(tenant, userName, actor));
  }

  @Override
  public Result<UnlockOutcome, UnlockError> unlockAddress(TenantId tenant, String address,
                                                          String actor) {
    Optional<UnlockError> invalid =
        LockoutAdministrationSupport.invalidArguments(address, actor, "address");
    if (invalid.isPresent()) {
      return Result.failure(invalid.get());
    }
    return onEveryPath(administration -> administration.unlockAddress(tenant, address, actor));
  }

  @Override
  public Result<UnlockOutcome, UnlockError> unlock(SignInPath path, TenantId tenant,
                                                   String userName, String actor) {
    Objects.requireNonNull(path, "path");
    LoginAttemptAdministration administration = byPath.get(path);
    if (administration == null) {
      return Result.failure(LockoutAdministrationSupport.pathNotCounted(path));
    }
    return onPath(path, administration.unlock(tenant, userName, actor));
  }

  @Override
  public Result<UnlockOutcome, UnlockError> unlockAddress(SignInPath path, TenantId tenant,
                                                          String address, String actor) {
    Objects.requireNonNull(path, "path");
    LoginAttemptAdministration administration = byPath.get(path);
    if (administration == null) {
      return Result.failure(LockoutAdministrationSupport.pathNotCounted(path));
    }
    return onPath(path, administration.unlockAddress(tenant, address, actor));
  }

  private Result<UnlockOutcome, UnlockError> onEveryPath(
      Function<LoginAttemptAdministration, Result<UnlockOutcome, UnlockError>> unlock) {
    if (byPath.isEmpty()) {
      return Result.failure(new UnlockError.InvalidTarget(
          "no sign-in path offers an administration of its lockouts"));
    }
    UnlockError firstFailure = null;
    UnlockOutcome first = null;
    int keysReset = 0;
    for (LoginAttemptAdministration administration : byPath.values()) {
      Result<UnlockOutcome, UnlockError> result = unlock.apply(administration);
      if (result instanceof Result.Failure<UnlockOutcome, UnlockError> failure) {
        firstFailure = firstFailure == null ? failure.error() : firstFailure;
        continue;
      }
      UnlockOutcome outcome = result.getOrThrow();
      first = first == null ? outcome : first;
      keysReset += outcome.keysReset();
    }
    if (firstFailure != null) {
      return Result.failure(firstFailure);
    }
    return Result.success(new UnlockOutcome(first.tenant(), first.userName(), first.address(),
        keysReset, paths));
  }

  private static Result<UnlockOutcome, UnlockError> onPath(
      SignInPath path, Result<UnlockOutcome, UnlockError> result) {
    if (result instanceof Result.Failure<UnlockOutcome, UnlockError> failure) {
      return Result.failure(failure.error());
    }
    UnlockOutcome outcome = result.getOrThrow();
    return Result.success(UnlockOutcome.onPath(outcome.tenant(), outcome.userName(),
        outcome.address(), outcome.keysReset(), path));
  }
}
