/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.internal;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnConfigurationKeys;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.policy.PolicyConflict;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyRequirement;
import eu.jsentinel.jcustos.credential.webauthn.requirement.WithholdingAuthorizationService;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.net.EndpointSecurity;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.ATTESTED_HARDWARE_WITHOUT_TRUST_ANCHOR;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.CONFIG_KEYS_IGNORED;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.CONFIG_KEY_INVALID;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.INSECURE_ORIGIN;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.INVALID_ORIGIN;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.INVALID_RP_ID;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.IN_MEMORY_STORE;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.MDS_STALE;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.POLICY_CONFLICT;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.REQUIRED_ROLE_WITHOUT_ALLOWLIST;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.REQUIRING_ROLE_IMPLIED;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.REQUIRING_ROLE_WITHOUT_NOTIFICATION_SENDER;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.RP_ID_ORIGIN_MISMATCH;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.SIGN_IN_GATE_ALLOW_ALL;
import static eu.jsentinel.jcustos.dx.diagnostics.SecurityKeyDiagnosticCodes.WITHHOLDING_NOT_IN_EFFECT;

/**
 * The configuration checks of a {@link WebAuthnServices} bundle (Architecture-WebAuthn 2.4 of
 * 00.86.00, work package S9): RP ID and origins, transport security, persistence, the account
 * gate, the policy, the FIDO Metadata Service, the role hierarchy, the notification sender and
 * the configuration keys.
 * Used by the bootstrap ({@code .securityKeys(...)}) and by
 * {@code WebAuthnDiagnosticContributor}; the codes are in
 * {@code SecurityKeyDiagnosticCodes}.
 *
 * <p>The checks only read; no store is accessed. A check that throws is reported, never
 * rethrown.</p>
 *
 * <p><strong>Internal API.</strong></p>
 *
 * @since 00.86.00
 */
public final class SecurityKeyChecks {

  private static final Pattern DOMAIN = Pattern.compile(
      "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$");
  private static final Pattern NUMERIC_HOST = Pattern.compile("^[0-9.]+$");
  private static final int MAX_DOMAIN_LENGTH = 253;
  private static final int HTTPS_DEFAULT_PORT = 443;
  private static final int HTTP_DEFAULT_PORT = 80;
  private static final String HTTPS = "https";

  private SecurityKeyChecks() {
    throw new AssertionError("no instances");
  }

  /**
   * How grave a finding is; the bootstrap mode turns it into a {@link Severity}.
   */
  public enum Gravity {
    /** The ceremonies cannot work or the policy cannot be decided: ERROR in STRICT and PRODUCTION. */
    BROKEN,
    /** Acceptable for local development only: ERROR in STRICT and PRODUCTION, INFO otherwise. */
    DEVELOPMENT_ONLY,
    /** A protection is missing: ERROR in STRICT, WARNING otherwise. */
    UNSAFE,
    /** Data is lost with the process: ERROR in STRICT, WARNING in PRODUCTION, INFO otherwise. */
    NOT_DURABLE,
    /** Worth knowing, never a reason to refuse the start: WARNING in every mode. */
    ADVISORY,
    /** A hint: INFO in every mode. */
    NOTE;

    /**
     * @param mode the bootstrap mode; non-null
     * @return the severity of a finding of this gravity in {@code mode}
     */
    public Severity severityIn(JCustosBootstrapMode mode) {
      Objects.requireNonNull(mode, "mode");
      boolean strict = mode == JCustosBootstrapMode.STRICT;
      boolean production = mode == JCustosBootstrapMode.PRODUCTION;
      return switch (this) {
        case BROKEN -> strict || production ? Severity.ERROR : Severity.WARNING;
        case DEVELOPMENT_ONLY -> strict || production ? Severity.ERROR : Severity.INFO;
        case UNSAFE -> strict ? Severity.ERROR : Severity.WARNING;
        case NOT_DURABLE -> strict ? Severity.ERROR : production ? Severity.WARNING : Severity.INFO;
        case ADVISORY -> Severity.WARNING;
        case NOTE -> Severity.INFO;
      };
    }
  }

  /**
   * One finding.
   *
   * @param code    the stable code; non-null
   * @param gravity how grave it is; non-null
   * @param message what is wrong, without secrets; non-null
   * @param hint    how to fix it; non-null
   */
  public record Finding(String code, Gravity gravity, String message, String hint) {

    /** Validates the components. */
    public Finding {
      Objects.requireNonNull(code, "code");
      Objects.requireNonNull(gravity, "gravity");
      Objects.requireNonNull(message, "message");
      Objects.requireNonNull(hint, "hint");
    }
  }

  /**
   * Checks a bundle.
   *
   * @param services   the bundle; non-null
   * @param hierarchy  the role hierarchy the admission checks use; its
   *                   {@link RoleHierarchy#declaredRoles() declared roles} are the candidates of
   *                   the implied-role check; non-null
   * @param knownRoles roles beyond those of the policy and the declared roles of the hierarchy
   *                   that the implied-role check considers - for a hierarchy that cannot
   *                   enumerate its roles; non-null
   * @param keys       the configuration keys; non-null
   * @param now        the current instant, for the age of the metadata BLOB; non-null
   * @return the findings in a stable order; empty when the bundle passes every check
   */
  public static List<Finding> check(WebAuthnServices services, RoleHierarchy hierarchy,
                                    Set<RoleName> knownRoles, WebAuthnConfigurationKeys keys,
                                    Instant now) {
    Objects.requireNonNull(services, "services");
    Objects.requireNonNull(hierarchy, "hierarchy");
    Objects.requireNonNull(knownRoles, "knownRoles");
    Objects.requireNonNull(keys, "keys");
    Objects.requireNonNull(now, "now");
    List<Finding> findings = new ArrayList<>();
    checkRelyingParty(services, findings);
    checkStores(services, findings);
    checkSignInGate(services, findings);
    checkPolicy(services, now, findings);
    checkImpliedRequiringRoles(services.policy(), hierarchy, knownRoles, findings);
    checkNotificationSender(services, findings);
    checkConfigurationKeys(services, keys, findings);
    return List.copyOf(findings);
  }

  // ---------------------------------------------------------------------------------------
  // relying party

  private static void checkRelyingParty(WebAuthnServices services, List<Finding> findings) {
    String rpId = services.rpId();
    boolean rpIdValid = rpId.length() <= MAX_DOMAIN_LENGTH && DOMAIN.matcher(rpId).matches()
        && !NUMERIC_HOST.matcher(rpId).matches();
    if (!rpIdValid) {
      findings.add(new Finding(INVALID_RP_ID, Gravity.BROKEN,
          "The RP ID is not a lower-case domain name without scheme, port or path: '" + rpId + "'.",
          "Configure the host name the users see, for example publication.jsentinel.eu, as RP ID ("
              + WebAuthnConfigurationKeys.RP_ID_PROPERTY + ")."));
    }
    for (String origin : services.origins()) {
      checkOrigin(rpId, rpIdValid, origin, findings);
    }
  }

  private static void checkOrigin(String rpId, boolean rpIdValid, String origin,
                                  List<Finding> findings) {
    Optional<URI> parsed = originUri(origin);
    if (parsed.isEmpty()) {
      findings.add(new Finding(INVALID_ORIGIN, Gravity.BROKEN,
          "The origin '" + origin + "' is not scheme://host[:port].",
          "List each origin exactly as the browser reports it, for example "
              + "https://publication.jsentinel.eu (" + WebAuthnConfigurationKeys.ORIGINS_PROPERTY
              + ")."));
      return;
    }
    URI uri = parsed.get();
    String host = uri.getHost().toLowerCase(Locale.ROOT);
    if (!EndpointSecurity.isHttpsEndpoint(uri)) {
      boolean acceptedForDevelopment = acceptedForDevelopment(uri);
      findings.add(new Finding(INSECURE_ORIGIN,
          acceptedForDevelopment ? Gravity.DEVELOPMENT_ONLY : Gravity.BROKEN,
          acceptedForDevelopment
              ? "The origin '" + origin + "' is plain HTTP to a loopback host, accepted only with -D"
                  + EndpointSecurity.DEV_MODE_PROPERTY + "=true."
              : "The origin '" + origin + "' is not HTTPS; WebAuthn and jCustos accept plain HTTP "
                  + "only to a loopback host, and only for development.",
          "Serve the application over HTTPS and list the https:// origin."));
    }
    if (rpIdValid && !host.equals(rpId) && !host.endsWith("." + rpId)) {
      findings.add(new Finding(RP_ID_ORIGIN_MISMATCH, Gravity.BROKEN,
          "The host of the origin '" + origin + "' is neither the RP ID '" + rpId
              + "' nor a subdomain of it; browsers refuse every ceremony from it.",
          "Use the registrable domain of the origins as RP ID, or list only origins of the RP ID."));
    }
  }

  private static boolean acceptedForDevelopment(URI uri) {
    try {
      EndpointSecurity.requireHttps(uri, INSECURE_ORIGIN);
      return true;
    } catch (IllegalArgumentException refused) {
      return false;
    }
  }

  private static Optional<URI> originUri(String origin) {
    URI uri;
    try {
      uri = new URI(origin.trim());
    } catch (URISyntaxException unreadable) {
      return Optional.empty();
    }
    String path = uri.getRawPath() == null ? "" : uri.getRawPath();
    if (uri.getScheme() == null || uri.getHost() == null || uri.getHost().isEmpty()
        || uri.getRawUserInfo() != null || uri.getRawQuery() != null
        || uri.getRawFragment() != null || !(path.isEmpty() || "/".equals(path))) {
      return Optional.empty();
    }
    return Optional.of(uri);
  }

  /**
   * The canonical form of an origin - {@code scheme://host[:port]}, lower case, default port left
   * out - for comparing configured origins.
   *
   * @param origin the origin; non-null
   * @return the canonical form, or the trimmed input when it is not an origin
   */
  static String canonicalOrigin(String origin) {
    Optional<URI> parsed = originUri(origin);
    if (parsed.isEmpty()) {
      return origin.trim();
    }
    URI uri = parsed.get();
    String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
    int port = uri.getPort();
    boolean defaultPort = port == -1
        || port == (HTTPS.equals(scheme) ? HTTPS_DEFAULT_PORT : HTTP_DEFAULT_PORT);
    return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port);
  }

  // ---------------------------------------------------------------------------------------
  // stores and gate

  private static void checkStores(WebAuthnServices services, List<Finding> findings) {
    List<String> volatileStores = new ArrayList<>();
    if (services.credentials() instanceof InMemoryWebAuthnCredentialStore) {
      volatileStores.add("keys (InMemoryWebAuthnCredentialStore)");
    }
    if (services.accountStates() instanceof InMemorySecurityKeyAccountStateStore) {
      volatileStores.add("account states (InMemorySecurityKeyAccountStateStore)");
    }
    if (services.totpCredentials().orElse(null) instanceof InMemoryTotpCredentialStore) {
      volatileStores.add("TOTP credentials (InMemoryTotpCredentialStore)");
    }
    if (services.recoveryCodes().orElse(null) instanceof InMemorySingleUseTokenStore<?>) {
      // RF05: codes the holder wrote down would be unknown after a restart - exactly when a
      // holder who lost the key needs them
      volatileStores.add("recovery codes (InMemorySingleUseTokenStore)");
    }
    if (!volatileStores.isEmpty()) {
      findings.add(new Finding(IN_MEMORY_STORE, Gravity.NOT_DURABLE,
          "Security-key data is kept in memory only and lost with the process: "
              + String.join(", ", volatileStores) + ".",
          "Use the Eclipse Store adapters of jCustos-persistence-eclipsestore (for the "
              + "recovery codes EclipseStoreJCustosStorage.recoveryCodeStore(int)) or a store of "
              + "the application that passes the jCustos-persistence-testkit contracts."));
    }
  }

  private static void checkSignInGate(WebAuthnServices services, List<Finding> findings) {
    if (!services.signInPaths().hasAccountAwareSignInGate()) {
      findings.add(new Finding(SIGN_IN_GATE_ALLOW_ALL, Gravity.UNSAFE,
          "The sign-in path policies ask no account gate (SubjectSignInGate.allowAll()): a "
              + "locked, disabled or compromised account still signs in with its security key, "
              + "TOTP or a recovery code.",
          "Build the policies with SignInPathPolicies.builder(policy).signInGate(new "
              + "CredentialStatusSignInGate(credentialStore)) and pass the same instance to the "
              + "ceremony service and to the bundle."));
    }
  }

  // ---------------------------------------------------------------------------------------
  // policy

  private static void checkPolicy(WebAuthnServices services, Instant now, List<Finding> findings) {
    SecurityKeyPolicy policy = services.policy();
    List<RoleSecurityKeyRule> rules = new ArrayList<>(policy.rules());
    rules.add(policy.fallback());
    for (RoleSecurityKeyRule rule : rules) {
      if (rule.requirement() == SecurityKeyRequirement.DISABLED) {
        continue;
      }
      String label = labelOf(rule, policy);
      if (rule.requirement() == SecurityKeyRequirement.REQUIRED
          && rule.acceptedKeys() instanceof AcceptedKeyClass.DeviceBound) {
        findings.add(new Finding(REQUIRED_ROLE_WITHOUT_ALLOWLIST, Gravity.UNSAFE,
            "The hardware requirement of " + label + " accepts any device-bound key: no AAGUID "
                + "allow list and no attestation decide which models count.",
            "Use RoleSecurityKeyRule.required(role, aaguidAllowList) - attested hardware of the "
                + "listed models (decision WebAuthn-3)."));
      }
      if (rule.acceptedKeys() instanceof AcceptedKeyClass.AttestedHardware attested) {
        if (services.attestationTrustAnchorCount() == 0) {
          findings.add(new Finding(ATTESTED_HARDWARE_WITHOUT_TRUST_ANCHOR, Gravity.BROKEN,
              label + " accepts attested hardware only, but the ceremony service holds no "
                  + "attestation trust anchor; every registration is refused.",
              "Add the vendor root certificates with "
                  + "WebAuthnConfiguration.Builder.attestationTrustAnchor(...)."));
        }
        if (attested.consultMetadataService() && !metadataCurrent(services, now)) {
          findings.add(new Finding(MDS_STALE, Gravity.ADVISORY,
              label + " consults the FIDO Metadata Service, but "
                  + (services.metadataNextUpdate().isEmpty()
                  ? "no metadata BLOB is loaded."
                  : "the loaded metadata BLOB was due for renewal at "
                      + services.metadataNextUpdate().get() + "."),
              "Provide a current MDS3 BLOB from the operations side (open point 13) and restart, "
                  + "or set consultMetadataService to false."));
        }
      }
    }
    List<PolicyConflict> conflicts;
    try {
      conflicts = services.evaluator().conflicts();
    } catch (RuntimeException failure) {
      findings.add(new Finding(POLICY_CONFLICT, Gravity.BROKEN,
          "The security-key policy could not be checked for conflicts ("
              + failure.getClass().getName() + "); sign-ins fail closed where it cannot decide.",
          "Check the SecurityKeyPolicyEvaluator of the bundle."));
      return;
    }
    for (PolicyConflict conflict : conflicts) {
      findings.add(new Finding(conflict.code(), Gravity.BROKEN,
          "The rules of " + names(conflict.roles()) + " cannot be merged ("
              + conflict.reason() + "): " + conflict.detail()
              + " Every sign-in of an account with these roles fails closed.",
          "Align the rules of these roles (Architecture-WebAuthn 4.2)."));
    }
  }

  private static boolean metadataCurrent(WebAuthnServices services, Instant now) {
    return services.metadataNextUpdate().map(next -> next.isAfter(now)).orElse(false);
  }

  private static String labelOf(RoleSecurityKeyRule rule, SecurityKeyPolicy policy) {
    return rule == policy.fallback() && !policy.rules().contains(rule)
        ? "the fallback rule"
        : "role '" + rule.role().value() + "'";
  }

  private static String names(Set<RoleName> roles) {
    return roles.stream().map(RoleName::value).sorted().map(name -> "'" + name + "'")
        .reduce((a, b) -> a + ", " + b).orElse("(none)");
  }

  // ---------------------------------------------------------------------------------------
  // role hierarchy (decision S5c-D2, recommendation b)

  private static void checkImpliedRequiringRoles(SecurityKeyPolicy policy, RoleHierarchy hierarchy,
                                                 Set<RoleName> knownRoles,
                                                 List<Finding> findings) {
    if (policy.fallback().requirement() == SecurityKeyRequirement.REQUIRED) {
      return;
    }
    Set<RoleName> requiring = new LinkedHashSet<>();
    Set<RoleName> candidates = new LinkedHashSet<>();
    for (RoleSecurityKeyRule rule : policy.rules()) {
      candidates.add(rule.role());
      if (rule.requirement() == SecurityKeyRequirement.REQUIRED) {
        requiring.add(rule.role());
      }
    }
    if (requiring.isEmpty()) {
      return;
    }
    try {
      candidates.addAll(hierarchy.declaredRoles());
    } catch (RuntimeException unreadable) {
      // a hierarchy that cannot enumerate its roles leaves the policy roles and the known roles
    }
    candidates.addAll(knownRoles);
    List<String> pairs = new ArrayList<>();
    for (RoleName candidate : candidates) {
      if (requiring.contains(candidate)) {
        continue;
      }
      for (RoleName required : requiring) {
        boolean implied;
        try {
          implied = hierarchy.impliesRole(candidate, required);
        } catch (RuntimeException unreadable) {
          // the withholding treats an unreadable hierarchy as a reason to withhold every role
          continue;
        }
        if (implied) {
          pairs.add("'" + candidate.value() + "' implies '" + required.value() + "'");
        }
      }
    }
    if (!pairs.isEmpty()) {
      findings.add(new Finding(REQUIRING_ROLE_IMPLIED, Gravity.ADVISORY,
          "A role with a security-key requirement is implied by another role ("
              + String.join("; ", pairs) + "). Until the account meets the requirement, the "
              + "implying role is withheld as well, with all its rights.",
          "Give the implying role the same rule, or take the requiring role out of its "
              + "inheritance if that is not intended."));
    }
  }

  // ---------------------------------------------------------------------------------------
  // notifications (open point 16)

  private static void checkNotificationSender(WebAuthnServices services, List<Finding> findings) {
    if (hasRequiringRule(services) && services.notificationSender().isEmpty()) {
      findings.add(new Finding(REQUIRING_ROLE_WITHOUT_NOTIFICATION_SENDER, Gravity.NOTE,
          "A role has a security-key requirement, but the bundle has no JCustosNotificationSender: "
              + "the account is not told of a new key, a used recovery code or a suspended key; "
              + "only the audit trail records them.",
          "Pass WebAuthnServices.Builder.notificationSender(...) with the sender of the "
              + "application (open point 16: optional)."));
    }
  }

  // ---------------------------------------------------------------------------------------
  // role withholding

  /**
   * @param services the bundle; non-null
   * @return {@code true} when the fallback or a rule of the policy is {@code REQUIRED}
   */
  public static boolean hasRequiringRule(WebAuthnServices services) {
    SecurityKeyPolicy policy = services.policy();
    if (policy.fallback().requirement() == SecurityKeyRequirement.REQUIRED) {
      return true;
    }
    for (RoleSecurityKeyRule rule : policy.rules()) {
      if (rule.requirement() == SecurityKeyRequirement.REQUIRED) {
        return true;
      }
    }
    return false;
  }

  /**
   * Checks that the role withholding is in effect: when the policy has a role with a
   * requirement, the registered authorization service must be a
   * {@link WithholdingAuthorizationService}. Used by the diagnostics, which run after
   * {@code install()} - an application that registers another authorization service later
   * removes the withholding.
   *
   * @param services      the registered bundle; non-null
   * @param authorization the registered authorization service, or empty when none is
   *                      registered (nothing to withhold from)
   * @return the finding {@code webauthn/withholding-not-in-effect}, or empty
   */
  public static Optional<Finding> checkWithholdingInEffect(
      WebAuthnServices services, Optional<? extends AuthorizationService<?>> authorization) {
    Objects.requireNonNull(services, "services");
    Objects.requireNonNull(authorization, "authorization");
    if (!hasRequiringRule(services) || authorization.isEmpty()
        || authorization.get() instanceof WithholdingAuthorizationService) {
      return Optional.empty();
    }
    return Optional.of(new Finding(WITHHOLDING_NOT_IN_EFFECT, Gravity.UNSAFE,
        "A role has a security-key requirement, but the registered authorization service ("
            + authorization.get().getClass().getName() + ") does not withhold it: an account "
            + "that does not meet the rule receives the role with all its rights.",
        "Register the authorization service before .securityKeys(...) - through "
            + ".authorization(...) of the bootstrap - and do not replace it after install()."));
  }

  // ---------------------------------------------------------------------------------------
  // configuration keys

  private static void checkConfigurationKeys(WebAuthnServices services,
                                             WebAuthnConfigurationKeys keys,
                                             List<Finding> findings) {
    if (keys.keysSet().isEmpty()) {
      return;
    }
    List<String> ignored = new ArrayList<>();
    keys.rpId().filter(rpId -> !rpId.equalsIgnoreCase(services.rpId()))
        .ifPresent(rpId -> ignored.add(nameOfSet(keys, WebAuthnConfigurationKeys.RP_ID_PROPERTY,
            WebAuthnConfigurationKeys.RP_ID_ENV)));
    keys.origins().filter(origins -> !canonical(origins).equals(canonical(services.origins())))
        .ifPresent(origins -> ignored.add(nameOfSet(keys,
            WebAuthnConfigurationKeys.ORIGINS_PROPERTY, WebAuthnConfigurationKeys.ORIGINS_ENV)));
    if (!keys.policyKeysSet().isEmpty()) {
      Result<SecurityKeyPolicy, String> configured = keys.applyTo(services.policy());
      if (configured instanceof Result.Failure<SecurityKeyPolicy, String> invalid) {
        findings.add(new Finding(CONFIG_KEY_INVALID, Gravity.UNSAFE,
            "The configuration key " + invalid.error() + " cannot be read or is out of range.",
            "Use an ISO-8601 duration (for example PT5M or P7D) for the periods and a number "
                + "from 1 to " + SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT
                + " for the recovery codes, or remove the key."));
      } else if (!configured.getOrThrow().equals(services.policy())) {
        ignored.addAll(keys.policyKeysSet());
      }
    }
    if (!ignored.isEmpty()) {
      // UNSAFE: inert security configuration refuses STRICT, like dx/*-recorded-not-wired
      // (JS-SEC-055) - a step-up age or RP ID set by the operator must not silently not apply
      findings.add(new Finding(CONFIG_KEYS_IGNORED, Gravity.UNSAFE,
          "Security-key configuration keys are set (" + String.join(", ", ignored)
              + "), but the bundle passed to .securityKeys(...) runs with other values; the keys "
              + "have no effect.",
          "Build the WebAuthnConfiguration from WebAuthnConfigurationKeys.rpId()/origins() and the "
              + "policy through WebAuthnConfigurationKeys.applyTo(policy), or remove the keys."));
    }
  }

  private static String nameOfSet(WebAuthnConfigurationKeys keys, String property, String env) {
    return keys.keysSet().contains(property) ? property : env;
  }

  private static Set<String> canonical(Set<String> origins) {
    Set<String> canonical = new LinkedHashSet<>();
    for (String origin : origins) {
      canonical.add(canonicalOrigin(origin));
    }
    return canonical;
  }
}
