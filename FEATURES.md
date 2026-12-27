# jCustos — Feature Catalogue

Vollständige Auflistung aller Funktionen und Erweiterungspunkte
in jCustos 00.84.00 (Stand 2026-11-17). Grundlage ist der
V00.70.00-Kernstand (Tenant/Resource-Modell, 11 Persistence-Store-SPIs,
Contract-Testkit + Eclipse-Store-Referenz-Impl, `JCustosVersion`-Drift-
Detection inkl. automatischem Capture im `LoginView`, Policy-API +
`jCustos-processor`, RoleHierarchy + Any/All-Permission-Annotationen,
Account-Lifecycle / API-Keys / RefreshTokens / Rate-Limit, Phase-8
Secured-Komponenten + `SessionManagementView` + OpenAPI-Metadaten).
§ 18 ergänzt das V00.80.00-Delta, und jede Änderung aus 00.84.00 ist mit
**V00.84** markiert.

00.84.00 behebt die Befunde der Eingangsprüfung und der
Sicherheitsanalyse und bringt außerdem: Login-Throttling als Default mit
Kontoschlüssel im store-backed Pfad, optionalem Adresslimit und
Credential-Check-Gate; Korrelations-IDs in Audit-Datensätzen und
-Zeilen; eine https-Regel und einen begrenzten JSON-Leser für alle
ausgehenden Verbindungen; Pepper aus PKCS12-/PKCS#11-Keystore (seit V00.85 auch mit HMAC im Token) oder
Schlüsseldateien; Passwort-Blocklisten; ein Sliding-Window mit
korrektem `Retry-After` und optionaler Eskalation (`Blocked`); einen
Origin-Guard gegen CSRF für REST; das sofortige Ende einer Vaadin-Session
bei Versionswechsel; einen Fehlerbehandler, der nur eine Referenz zeigt;
einen Betriebsleitfaden für mehrere Knoten; Vaadin 25.3.11.

Geordnet nach Reaktor-Modul und Funktionsbereich. Jeder Eintrag nennt
das Modul, den vollqualifizierten Java-Namen und — wo sinnvoll — die
SPI-Datei unter `META-INF/services/`.

> Konventionen: ✅ = ausgeliefert, voll abgedeckt; ⚠️ = experimentell
> (`@ExperimentalJCustosApi`); ❌ = bewusst nicht im Scope (siehe
> § "Was nicht im Scope ist" am Ende).
>
> ⚠️ bedeutet zweierlei: entweder *noch in der Reifezeit* (wird stabil,
> sobald drei Minor-Releases und eine echte Integration hinter dem Typ
> liegen) oder *bewusste Design-Aussage* — bei der Permission-API etwa
> steht der Marker dafür, dass rollenbasierter Zugriff der empfohlene
> Weg ist. Der `value()`-Text am Marker unterscheidet die beiden Fälle.
> Was pro Release promotet und was bewusst behalten wurde, steht in den
> Release-Notes (zuletzt `RELEASE-NOTES-00.83.00.md`).

---

## 1. Module (13)

| Modul | Artefakt | Zweck |
|---|---|---|
| `jCustos-core` | `jCustos-core` | Framework-neutrale Kern-Typen, alle SPIs, alle 11 Persistence-Store-Interfaces (Phase 2), `JCustosVersion`-Stack (Phase 4), Audit-Pipeline (27 Variants, seit V00.71 31), Bootstrap, `JCustosEnforcer`, Account-Lifecycle- / Token- / RateLimit-Services (Phase 7) |
| `jCustos-vaadin` | `jCustos-vaadin` | Vaadin-Flow-Adapter: Navigation, Login, Session, Logout — plus Phase-8 `SecuredButton` / `SecuredRouterLink` / `SecuredMenuItem` / `SessionManagementView` und Phase-4c `JCustosVersionEnforcerListener` |
| `jCustos-rest` | `jCustos-rest` | Framework-light REST-Adapter (Filter, BearerToken, HTTP-Status-Mapping, Step-Up `WWW-Authenticate`) — plus Phase-4c `RestJCustosVersionFilter` und Phase-8d `OpenApiJCustosMetadataGenerator` |
| `jCustos-standalone` | `jCustos-standalone` | Plain-Java / Desktop / CLI Adapter (ThreadLocal-Subject, `SecuredProxy` Dynamic-Proxy) |
| `jCustos-test` | `jCustos-test` | Wiederverwendbare Test-Fixtures: `FakeAuthenticationService`, `FakeAuthorizationService`, `InMemorySubjectStore`, `RecordingAuditSink`, JUnit-5-`JCustosTestExtension`. Test-Scope-Dependency. |
| `jCustos-processor` | `jCustos-processor` | Compile-Time-Annotation-Processor: erzeugt `<Type>Secured`-Subklassen für `@Secured`-annotierte konkrete Klassen. Wird als `<annotationProcessorPath>` eingebunden. Basiert auf `com.svenruppert:proxybuilder:00.11.01` + `proxybuilder-annotations:00.11.01` (seit **V00.84**; 00.11.00 der Annotations wurde nie veröffentlicht, JS-SEC-141). |
| `jCustos-persistence-testkit` | `jCustos-persistence-testkit` | ⚠️ Contract-Test-Suites für die Persistence-Store-SPIs (Liste in `docs/security/deployment/cluster.md`, Abschnitt „Testing a store for several nodes“; seit 00.87.00 auch für die Replay-Speicher `JtiStore`, `NonceStore` und `StateStore`): `@Test default`-Methoden-Interfaces, die ein eigener Store-Adapter implementiert, um automatisch gegen den Library-Persistence-Kontrakt verifiziert zu werden. Persistence-Tech-agnostisch. |
| `jCustos-persistence-eclipsestore` | `jCustos-persistence-eclipsestore` | ⚠️ Eclipse-Store (`org.eclipse.store:storage-embedded:4.1.0`) Referenz-Impl jeder Persistence-Store-SPI; besteht dieselbe 95+ Contract-Suite wie die In-Memory-Defaults. Drop-in für durable Persistence. Seit 00.85.00 Online-Sicherung über `backupTo(Path)` (Framework-Speicher und `JCustosStoragePair`, owner-only, Ziel außerhalb des Speicherverzeichnisses); Wiederherstellen = `openAt` auf der Sicherung, siehe `docs/operations/backup-and-restore.md`; eine abgebrochene Paar-Sicherung meldet jeden Fehler nach Schreibbeginn als `persistence/storage-pair-backup-incomplete` und behält die Markierung `.jcustos-backup-in-progress`, an der `openAt` das Ziel abweist (RF04). Seit 00.86.00 (ER07-B.3) `singleUseTokenStore(Class)` (eine Tabelle je Token-Zweck, atomar) und `resetTokenStore()` (erster persistenter Store für `credential.reset`); offene Tokens der alten Kontoverwaltungs-Tabellen werden beim ersten Öffnen einmalig übernommen. Since 00.86.00 (T2) `totpCredentialStore()` (TOTP credentials, sealed secret only, compare-and-set on the last accepted step). Since 00.86.00 (S7) `webAuthnCredentialStore()`, `securityKeyAccountStateStore()`, `authenticationAssuranceStore()`, `webAuthnCeremonyStore(Clock)` and `enrolmentLinkStore(Clock)` (security keys, account state, session assurance, ceremonies and enrolment links; contracts incl. restart and a storage written by 00.85.00). Since 00.86.00 (RF05) `recoveryCodeStore(int)` (recovery codes, bounded by accounts rather than codes). |
| `demo-rest-shared` | `demo-rest-shared` | Transport-Konstanten + JSON-Helper für REST-Demos |
| `demo-vaadin` | `demo-vaadin` | Vollständige Vaadin-Demo mit lokaler User-Verwaltung |
| `demo-rest` | `demo-rest` | JDK-`HttpServer` + interaktive CLI |
| `demo-vaadin-rest-client` | `demo-vaadin-rest-client` | Vaadin-UI gegen demo-rest-Backend, plus Step-Up- / Resource-Policy-Demo-Views |
| `demo-standalone` | `demo-standalone` | CLI Library-Borrowing-Demo + Member-Directory-Demo — zeigt beide Method-Security-Pfade nebeneinander |

---

## 2. SPI-Contracts (ServiceLoader-basiert)

Alle SPIs werden über `META-INF/services/<FQN>` registriert und über
`eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver`
aufgelöst (cached AtomicReference + lazy ServiceLoader-Resolution).
Seit **V00.84** übernehmen auch die DX-Bootstraps
(`RestSecurity`/`StandaloneSecurity`/`VaadinSecurity.bootstrap().install()`)
einen per `META-INF/services` (etwa `@JCustosAutoService`) registrierten
`AuthenticationService`/`AuthorizationService` — der REST-Bootstrap auch den
`RestSubjectResolver` — und listen ihn mit der Quelle `spi-registered`, statt
`missing-authentication-service`/`missing-authorization-service` zu melden;
mehrere registrierte Implementierungen sind der ERROR
`ambiguous-authentication-service`/`ambiguous-authorization-service`
(`ambiguous-rest-subject-resolver`).
Seit **V00.87.00** (ER32, ER32-D1) gilt für die optionalen Dienste eine
strengere Regel: Ist ein `JCustosAuditService`, eine `LoginAttemptPolicy`,
`SessionPolicy`, ein `PasswordHasher`, `PasswordHashingService`,
`ClientAddressResolver`, `LogoutService`, eine `PolicyRegistry`,
`ResourceResolverRegistry`, `RoleHierarchy`, ein `SubjectIdResolver` oder
`JCustosVersionStore` mehrfach registriert und nicht ausdrücklich konfiguriert,
verweigert der Bootstrap den Start in jedem Modus mit
`JCustosBootstrapException` und dem ERROR `ambiguous-<concern>` (etwa
`ambiguous-audit-service`); der Befund nennt die registrierten
Implementierungen. Bei einem mehrdeutigen Audit-Dienst, einer mehrdeutigen
`LoginAttemptPolicy` oder einem mehrdeutigen `LogoutService` scheiterte der
Start schon vorher in jedem Modus, allerdings mit der rohen
`IllegalStateException` des Resolvers; die übrigen Registrierungen ließen die
Anwendung mit einem Dienst starten, der bei jeder Verwendung warf.
Ebenfalls seit **V00.87.00** (ER50, ER50-D1) meldet der Bootstrap mehrere
registrierte `TokenCredentialStore`-Implementierungen (jCustos-vaadin,
jCustos-rest und jCustos-standalone liefern je eine), wenn kein Store über
`.propagation(p -> p.credentialStore(...))` gesetzt ist, als
`propagation/credential-store-ambiguous` mit den Klassennamen — WARNING, in
STRICT ERROR; der Store bleibt ungesetzt. Bisher wurde die Mehrdeutigkeit ohne
Befund verschluckt, und auch STRICT startete mit stumm inaktiver Propagation.
Der `PropagationDiagnosticContributor` meldet denselben Code statt
`propagation/rule-failed`.

Seit **V00.85.00** (SA12-2-D1) gibt es mit `JCustosBootstrapExtension`
(`jCustos-dx`, Paket `eu.jsentinel.jcustos.dx.bootstrap`, ⚠️) einen
Erweiterungspunkt für Editionen: Jeder der drei DX-Bootstraps ruft bei
`install()` alle per `META-INF/services` registrierten Erweiterungen auf —
nach den eigenen Befunden, vor dem STRICT-Gate — und übergibt den Modus des
Bootstraps und die bisherigen Befunde als unveränderliche Kopie
(`JCustosBootstrapExtension.Context`). Die Erweiterung antwortet mit
`Result<List<JCustosBootstrapWarning>, List<JCustosBootstrapWarning>>`: Ein
Erfolg hängt Befunde an die Runtime an, ein Fehlschlag verweigert den Start in
jedem Modus (`JCustosBootstrapException` mit allen Befunden). Eine Erweiterung
kann Befunde nur hinzufügen, nie entfernen oder abschwächen. Aufgerufen wird
in der Reihenfolge von `id()`; gesucht wird über den Thread-Context- und den
eigenen ClassLoader, eine Klasse wird einmal aufgerufen. Erster Nutzer ist die
Lizenzprüfung der Enterprise-Edition. Ohne registrierte Erweiterung ändert
sich nichts.

### DX-Bootstrap-Befunde (neu oder geändert in V00.84)

`install()` meldet Fehlkonfigurationen als Befunde; ein ERROR lässt den
Start scheitern. Neu oder geändert in 00.84.00 (Auswahl; die übrigen
Befunde dieses Releases stehen bei ihrem Baustein):

| Befund | Schweregrad | Auslöser |
|---|---|---|
| `authorization/allow-by-omission` | ERROR in STRICT, WARNING in PRODUCTION | `.denyByDefault(true)` fehlt (JS-SEC-085); die Starter-Profile `productionDefaults()`/`strictDefaults()` setzen es selbst |
| `bruteforce/in-memory-with-shared-sessions` | WARNING in PRODUCTION und STRICT | Sessions store-backed, Login-Policy aber `InMemoryLoginAttemptPolicy` (auch der Resolver-Default) oder seit **V00.85.00** eine `StoreBackedLoginAttemptPolicy` über einem prozessgebundenen Store (`LoginAttemptStore.isProcessScoped()`, etwa `InMemoryLoginAttemptStore`; RF02) — jeder Knoten zählt für sich (JS-SEC-166, siehe `docs/security/deployment/cluster.md`) |
| `bruteforce/address-limit-without-resolver` | WARNING | Policy mit Adresslimit, aber kein `ClientAddressResolver` registriert; ohne Proxy bestätigt `.clientAddress(ClientAddressResolver.remoteAddress())` den Verbindungs-Peer (JS-SEC-062); seit **V00.85** auch für den Resolver-Default, wenn `security.login.attempts.address.threshold` gesetzt ist |
| `bruteforce/config-keys-ignored` (seit **V00.85.00**) | WARNING | mindestens ein Schlüssel `security.login.attempts.*` / `SECURITY_LOGIN_ATTEMPTS_*` ist gesetzt, aber die registrierte Policy (`.bruteForce(...)`, Resolver, `META-INF/services`) übernimmt ihre Grenzwerte nicht daraus — eine im Code gebaute Policy mit anderen Grenzwerten oder eine fremde Implementierung; die Meldung nennt nur Schlüsselnamen (SB68, CWE-684). Ein ungültiger Schlüssel beim Resolver-Default beendet `install()` mit der `IllegalArgumentException` des Loaders |
| `bruteforce/in-memory-standalone` (seit **V00.85.00**) | WARNING in PRODUCTION und STRICT, sonst INFO; STRICT startet trotzdem | Standalone-Adapter mit `InMemoryLoginAttemptPolicy` (auch der Resolver-Default) oder mit einer `StoreBackedLoginAttemptPolicy` über einem prozessgebundenen Store wie `InMemoryLoginAttemptStore` (RF02): Die Zähler enden mit dem Prozess, eine CLI, die je Anmeldung neu startet, sperrt nie, und ein Neustart vergisst jede Sperre (SB80, CWE-307). Abhilfe: `.bruteForce(new StoreBackedLoginAttemptPolicy(store))` über einen persistenten `LoginAttemptStore` (nicht `InMemoryLoginAttemptStore`); ein eigener Store, der seine Zähler nur im Heap hält, meldet das über `isProcessScoped()`; die Referenz `demo-jcustos-standalone-persistence`/`-hardening` trägt ihn über `BootstrapExtension.loginAttemptPolicy()` bei |
| `audit/in-memory-store-unbounded` (seit **V00.85.00**) | ERROR in STRICT, WARNING in PRODUCTION, sonst keiner | `.audit(a -> a.storeBacked(new InMemoryAuditEventStore()))`: Der unbegrenzte In-Memory-Store hält jedes Audit-Ereignis bis zu einem `purgeOlderThan` im Heap, und viele Ereignisse lassen sich ohne Anmeldung auslösen (SB66, CWE-770). Der Audit-Dienst wird trotzdem registriert; STRICT startet wegen des ERROR nicht. Abhilfe: persistenter `AuditEventStore` mit geplantem `purgeOlderThan` oder `new InMemoryAuditEventStore(maxEntries)` |
| `audit/volatile-only` (seit **V00.87.00**) | ERROR in STRICT, WARNING in PRODUCTION, sonst keiner | `.audit(a -> a.ringBuffer(n))` ohne `.logging()` und ohne `.storeBacked(...)`: Einziger Speicher ist der flüchtige Ringpuffer, den jeder Client ohne Anmeldung füllen kann und der einen Neustart nicht überdauert (SL008, CWE-778). Der Audit-Dienst wird trotzdem registriert; STRICT startet wegen des ERROR nicht. Abhilfe: `.audit(a -> a.ringBuffer(n).logging())` oder `.storeBacked(...)` ergänzen |
| `audit/logging-sink-disabled` (seit **V00.85.00**) | ohne `.storeBacked(...)` ERROR in STRICT, sonst WARNING; mit `.storeBacked(...)` WARNING | Ein `LoggingAuditSink` (`.audit(a -> a.logging())`, ein `DefaultCompositeAuditService` über `.securityAuditService(...)`, `META-INF/services` oder den Resolver) schreibt nichts, weil `INFO` für den Logger `eu.jsentinel.jcustos.audit` deaktiviert ist, etwa durch eine Schwelle WARN am Root-Logger oder an `eu.jsentinel` (SB67, CWE-778). Ohne Store zeichnet dann nur der flüchtige Ringpuffer auf. Gemeldet werden ein mit `.audit(...)` zusammengesetzter `.logging()`-Sink und ein `DefaultCompositeAuditService` — auch dann, wenn `.audit(...)` nur `.credentialEvents(...)` setzt und der registrierte Dienst in Kraft bleibt. Ein `CompositeAuditService` oder ein eigener Dienst, der einen `LoggingAuditSink` hält, wird beim Bootstrap nicht erkannt; für ihn bleibt die gedrosselte WARN-Meldung des Sinks selbst. Abhilfe: `INFO` für `eu.jsentinel.jcustos.audit` aktivieren, am besten mit eigenem Appender und `additivity="false"`, oder `.storeBacked(...)` ergänzen |
| `audit/no-subject-id-resolver` | ERROR in STRICT, sonst WARNING | Vaadin-Bootstrap ohne eindeutig auflösbaren `SubjectIdResolver` (JS-SEC-097) |
| `credentials/pepper-active-key-unresolvable` | ERROR | aktive Key-ID des Peppers löst nicht auf mindestens 32 Byte auf (JS-SEC-162) |
| `credentials/kdf-budget-exceeds-heap` (seit **V00.84.30**) | WARNING; ERROR in STRICT nur, wenn das Budget mehr als den halben Heap zulässt | das Speicherbudget des `SemaphoreKdfExecutionLimiter` der verdrahteten Pipeline lässt weniger gleichzeitige Läufe des bevorzugten Algorithmus zu als `maxConcurrent` (sicher, der Knoten weist Last früher ab), oder die zugelassenen Läufe benötigen mehr als den halben Heap; die Meldung nennt Läufe, MiB je Lauf und Abhilfen (SB21, CWE-400) |
| `rest/credentialed-cors-without-origin-guard` | WARNING in PRODUCTION und STRICT, sonst INFO | CORS mit `allowCredentials(true)` ohne installierten `RestOriginGuard` (JS-SEC-163) |
| `rest/session-revocation-inert` | WARNING | `.storeBacked(...)` am REST-Bootstrap, aber der `RestSubjectResolver` behält den Default von `resolveSessionId` (JS-SEC-131) |
| `rest/session-lifetime-inert` (seit **V00.84.30**) | ERROR in PRODUCTION und STRICT, sonst WARNING | am REST-Bootstrap wirkt eine `SessionPolicy` (`.policy(...)`, `.timeout(...)`/`.absoluteLifetime(...)` oder der sichere Standard bei `.storeBacked(...)`), aber der `RestSubjectResolver` behält den Default von `resolveSessionMetadata` — etwa jeder Lambda-Resolver; die Meldung nennt Resolver-Klasse und Methode. Die Meldung „the secure default applies“ (`sessions/no-timeout-policy`) entfällt dann (SB60, CWE-613). Seit **V00.87.00** (SC015, CWE-613, CWE-1188) auch ohne `.sessions(...)` oder mit leerem `.sessions(s -> {})`, denn dann wirkt der sichere Standard (30 min Leerlauf, 12 h absolut); ausgenommen sind `NoopSessionPolicy` (über `.policy(...)` oder den Resolver) und die ausdrückliche Erklärung `.sessions(s -> s.lifetimeBoundByToken())`, die stattdessen die INFO `rest/session-lifetime-delegated` meldet und die globale Richtlinie unverändert lässt (Vaadin: INFO `vaadin/session-lifetime-delegation-not-applicable`) |
| `rest/security-version-inert` (seit **V00.84.30**) | ERROR in PRODUCTION und STRICT, sonst WARNING | `.securityVersion(...)` am REST-Bootstrap, aber der `RestSubjectResolver` behält den Default von `resolveJCustosVersionContext`; der `RestJCustosVersionFilter` muss zudem von der Anwendung in die Kette gesetzt werden (SB60) |
| `jwks/uri-not-https` (seit V00.84 verschärft) | ERROR | JWKS-URI ohne https; `http` zu einem Loopback-Host nur mit `-Djcustos.dev=true` (dann INFO), auch im DEVELOPMENT-Modus (JS-SEC-098) |
| `jwt/conflicting-validator-config` (seit **V00.84.30** erweitert), `jwt/expectations-ignored-with-validator` (seit **V00.84.30**) | `IllegalStateException` beim Konfigurieren bzw. ERROR | `.jwt(j -> j.validator(...))` zusammen mit `.jwksUri`, `.algorithmProfile`, `.algorithmAllowList`, `.issuer`, `.audience`, `.clockSkew` oder `.tokenType` — in beiden Reihenfolgen, auch über mehrere `.jwt(...)`-Aufrufe. Bisher wurde nur `.jwksUri` abgewiesen; die übrigen Erwartungen wurden still verworfen, und `aud`/`typ` blieben ungeprüft. Ein Zustand, der den Builder umgeht, ist der ERROR `jwt/expectations-ignored-with-validator`; der Validator wird dann nicht installiert. Ein vorgefertigter Validator trägt seine `ClaimExpectations` selbst (SB42, CWE-684, CWE-345) |
| `dx/oauth2-recorded-not-wired`, `dx/oidc-recorded-not-wired` (seit **V00.84.30**) | ERROR in STRICT, sonst WARNING | ein nicht leeres `.oauth2(...)` bzw. `.oidc(...)`: Die Konfiguration wird nur aufgezeichnet und geprüft, kein Modul baut daraus einen Ablauf — Nonce, `max_age`, `acr_values`, die Mapper von `.vendor(...)`, PKCE- und Rotationsschalter sowie die Post-Logout-URI wirken nicht. STRICT startet mit einem der beiden Unterbuilder nicht mehr; `JCustosRuntime.services()` listet `bootstrap-oauth2`/`bootstrap-oidc` nicht mehr. Auch ein Block, der nur einen Schalter setzt (`requireNonce(false)`, `pkceRequired(false)`), wird jetzt geprüft (SB41, CWE-684) |
| `oauth2/endpoint-not-https`, `oidc/issuer-not-https` (seit **V00.84.30**) | ERROR; `http` zu einem Loopback-Host mit `-Djcustos.dev=true` INFO außer in PRODUCTION und STRICT | Token-, Autorisierungs-, Revocation-, Introspection- oder Device-Endpunkt von `.oauth2(...)` bzw. der Issuer von `.oidc(...)` ohne https; dieselbe Regel wie `EndpointSecurity.requireHttps` (SB41) |
| `bootstrap/extension-load-failure`, `bootstrap/extension-failed`, `bootstrap/extension-refused` (seit **V00.85.00**) | ERROR in PRODUCTION und STRICT, sonst WARNING; `extension-refused` immer ERROR | eine registrierte `JCustosBootstrapExtension` lässt sich nicht laden, wirft, antwortet mit `null` oder verweigert den Start ohne eigenen Befund. Die Meldung nennt nur die Id der Erweiterung und die Klasse eines Fehlers, nie dessen Text. Eine defekte Erweiterung verweigert selbst nichts; STRICT startet wegen des ERROR nicht |

### Authentifizierung & Autorisierung

| SPI | Modul | Default | Zweck |
|---|---|---|---|
| `AuthenticationService<T, U>` | core | — (anwendungsdefiniert) | Credential-Validation + Subject-Loading |
| `AuthorizationService<U>` | core | — (anwendungsdefiniert) | Subject → Rollen + (optional) Permissions |
| `PermissionAuthorizationService<U>` ⚠️ | core | — | Optionale Permission-API mit `HasPermissions` |
| `AccessEvaluator<A>` | core | siehe § Evaluatoren | Annotation-basierte Vaadin-Access-Entscheidung |
| `AuthorizationEvaluator<A>` | core | siehe § Evaluatoren | Adapter-neutrale Authorization-Entscheidung |
| `ActionAuthorizationService<U>` | core | `StaticActionAuthorizationService` (seit **V00.84**, JS-SEC-083: optionaler dritter Konstruktorparameter `SubjectIdResolver<U>`; `ActionDenied.subjectId` kommt aus dem expliziten oder registrierten Resolver, nie aus Identity-Hash oder `toString()`) | Methoden-/Action-Level-Berechtigungen |
| `SubjectStore` | core | siehe § Subject-Stores | Storage für das aktuelle Subject. Seit **V00.84.30** (SB59) meldet `threadConfined()` (Default `false`), ob jeder Thread einen eigenen, für andere Threads unsichtbaren Eintrag hat; ein eigener threadgebundener Store überschreibt die Methode mit `true`. Seit **V00.85.00** (SB82) liefert `currentFederatedLogin()` (Default leer) die `FederatedLoginFacts` der OIDC-Anmeldung des gebundenen Subjects; `JCustosEnforcer` übernimmt sie in den `AccessContext` von Methodenaufrufen |
| `LoginListener<U>` | vaadin | — | Vaadin-Login-Lifecycle-Hooks |

### Audit

| SPI | Modul | Default | Zweck |
|---|---|---|---|
| `JCustosAuditService` | core | `DefaultCompositeAuditService` | Audit-Service mit `publish(AuditEvent)` + `query(AuditQuery)` |
| `AuditSink` | core | `RingBufferAuditSink` + `LoggingAuditSink` | Write-only-Sink für Audit-Pipeline |
| `CorrelationIdResolver` ⚠️ | core/audit | `TrustedPeerCorrelationIdResolver` | **V00.84** (JS-SEC-066, CWE-778): entscheidet die Korrelations-ID eines Requests. Der Default übernimmt `X-Request-ID` nur, wenn der Verbindungs-Peer ein Proxy ist, dem der registrierte `ClientAddressResolver` vertraut (`trustsPeer`), nur aus genau einer Headerzeile und nur mit 1–128 Zeichen aus `[A-Za-z0-9._:-]` (`AuditEnvelope.MAX_CORRELATION_ID_LENGTH`, `isValidCorrelationId`); sonst erzeugt der Server eine UUID. Auflösung über `JCustosServiceResolver.correlationIdResolver()` / `findCorrelationIdResolver()` / `setCorrelationIdResolver(...)`, DX `.correlationIds(resolver)` |

### Brute-Force & Sessions

| SPI | Modul | Default | Zweck |
|---|---|---|---|
| `LoginAttemptPolicy` | core | `InMemoryLoginAttemptPolicy` (seit **V00.84 auch Resolver-Default** statt `NoopLoginAttemptPolicy`: fünf Fehlversuche in 15 min sperren 15 min, verdoppelnd bis 4 h; ein ausdrücklich registrierter Noop meldet `bruteforce/noop-policy` — JS-SEC-124) | Login-Throttling + Lockout-Entscheidungen. Seit **V00.84** (JS-SEC-123) reserviert ein erlaubtes `beforeAttempt` den Versuch; danach folgt genau eines von `confirmSuccess`/`recordSuccess`, `recordFailure` oder `abandonAttempt`, `peek` liest ohne Reservierung. `recordFailure(context[, reason])` ist der einzige Audit-Punkt für `LoginFailed`; die Schlüssel laufen über `SubjectKeyCanonicalizer` (`alice` = `ALICE`). Ebenfalls seit **V00.84**: die Default-Methode `credentialCheckGate()` liefert ein `CredentialCheckGate` (Default unbegrenzt, JS-SEC-063), und beide mitgelieferten Policies nehmen ihre Grenzwerte als `LoginAttemptLimits` inklusive optionalem Adresslimit (JS-SEC-062) — siehe den folgenden Abschnitt |
| `ClientAddressResolver` | core | `DefaultClientAddressResolver` (Verbindungs-Peer, kein Header) | **V00.84** (JS-SEC-061, CWE-348): entscheidet, welche Adresse Throttling, Abuse-Erkennung und Audit-Zeilen schlüsselt. `TrustedProxyClientAddressResolver` wertet `X-Forwarded-For` nur von konfigurierten Proxys (Adressen/CIDR) aus, liest von rechts, ignoriert `Forwarded`/`X-Real-IP`. Voraussetzung (SB27, V00.84.30): Jeder vertraute Proxy hängt die gesehene Adresse an `X-Forwarded-For` an oder ersetzt den Header; ein Proxy, der den Header des Clients unverändert durchreicht (nginx ohne `proxy_set_header X-Forwarded-For`), lässt den Client seine Adresse wählen, und der Resolver kann das nicht erkennen. Default-Methode `trustsPeer(request)` (für `TrustedPeerCorrelationIdResolver`, JS-SEC-066); `ClientAddressResolver.remoteAddress()` bestätigt ohne Proxy ausdrücklich den Verbindungs-Peer. Adapter: `VaadinClientAddress`, `RestClientAddress`, `RestRequest.remoteAddress()`, DX `.clientAddress(...)`. Doku: `docs/security/deployment/reverse-proxy.md`, für eingebettetes Jetty `docs/security/deployment/reverse-proxy-embedded-jetty.md`; seit **V00.87.00** (SL060, CWE-348) nimmt `trustedProxies(...)` nur die kanonische Schreibweise an (IPv4 mit vier Dezimalteilen ohne führende Nullen, kein Port, Präfix ab 1, keine Host-Bits jenseits des Präfixes) und wirft sonst `IllegalArgumentException`; `toString()` nennt die tatsächlich vertrauten Bereiche |
| `SessionPolicy<U>` | core | `TimeoutSessionPolicy` (seit **V00.84 auch Resolver-Default**: 30 min Leerlauf, 12 h Gesamtlebensdauer, Rotation nach Login, Login-Route aus dem Resolver — JS-SEC-065; `NoopSessionPolicy` ist der ausdrückliche Opt-out) | Lifecycle-Hooks + Idle/Absolute-Timeout. Die Adapter (Vaadin, REST, `SweepingSessionStore`) prüfen die Lebensdauer ausschließlich über `evaluate(SessionMetadata)`; `beforeNavigation` ruft derzeit kein Adapter auf. Seit **V00.84.30** (SB28, CWE-613) meldet der Bootstrap eine eigene Richtlinie, die `evaluate` nicht überschreibt, als `sessions/policy-without-evaluate` (ERROR in PRODUCTION/STRICT, sonst WARNING), und Vaadin-Listener, REST-Filter und `SweepingSessionStore` warnen einmal je Richtlinienklasse; Erkennung über `SessionPolicies.inheritsDefaultEvaluate`. Seit **V00.85.00** (SB71, CWE-684) beendet `SweepingSessionStore` einen `ACTIVE`-Datensatz nur noch nach Überschreiten der absoluten Lebensdauer: Er befragt die Richtlinie mit dem Lesezeitpunkt als letzter Aktivität, weil kein Adapter `lastActivityAt` während der Nutzung fortschreibt; zuvor wurde jede durchgehend genutzte Sitzung eine Leerlaufzeit nach der Anmeldung als `EXPIRED` gespeichert und als `SessionExpired(IdleTimeout)` auditiert. Den Leerlauf setzen die Adapter gegen die lebende Sitzung durch. Wer `lastActivityAt` selbst fortschreibt, erhält den Leerlauf-Sweep mit `SweepingSessionStore.withRecordIdleExpiry(...)` zurück (⚠️) |

### Login-Throttling: Grenzwerte, Schlüssel und Gate (seit V00.84 — ⚠️)

| Klasse | Modul | Zweck |
|---|---|---|
| `LoginAttemptLimits` + `LoginAttemptLimits.AddressLimit` | core/bruteforce | Nachfolger der unveränderten `LoginAttemptConfiguration` (JS-SEC-062, CWE-307): Grenzwerte pro Konto (`perAccount`), optionales Adresslimit (`perAddress`) und das Credential-Check-Gate (`maxConcurrentCredentialChecks`, `gateWait`, `gateRetryAfter`). `defaults()`, `withAddressLimit(...)`, `withMaxConcurrentCredentialChecks(...)`, `withGateWait(...)`, `withGateRetryAfter(...)`; neue Konstruktoren beider Policies. Mit Adresslimit führen beide Policies einen dritten Zähler nur auf der Client-Adresse (eigener Schwellwert, eigenes Fenster, eigene Sperre); eine Adresssperre wird als `BruteForceLimitReached` mit leerem Benutzernamen auditiert. Der Adresszähler zählt nur Fehlschläge, keine laufenden Anmeldungen (RF03, F30); IPv6-Adressen zählen je Präfix (Standard /64, zulässig 32–128, `AddressLimit.withIpv6PrefixLength(...)`, `AddressBucket`), IPv4-Adressen exakt (F22). Konfiguration auch über `security.login.attempts.address.threshold` (plus `.window`, `.initial-lockout`, `.max-lockout`, `.ipv6-prefix`) und `LoginAttemptConfigurationLoader.loadLimits()`. Seit **V00.85.00** (SB68) lesen der Resolver-Default, `new InMemoryLoginAttemptPolicy()` und `new StoreBackedLoginAttemptPolicy(store)` die Schlüssel selbst; eine im Code gebaute Policy liest sie nur, wenn ihre Grenzwerte aus `loadLimits()` entstehen. Ein ungültiger Wert (etwa `.ipv6-prefix` außerhalb 32–128) lässt die erste Auflösung und damit den Start mit `IllegalArgumentException` scheitern; die Meldung nennt den Schlüssel. Der Resolver-Default protokolliert einmal `bruteforce/default-policy` (INFO) mit den wirksamen Grenzwerten und den gesetzten Schlüsselnamen. Die Schlüssel `security.bootstrap.attempts.*` liest nur `LoginAttemptConfigurationLoader.forBootstrap()`; kein mitgelieferter Endpunkt drosselt einen Bootstrap-Admin-Login. Ohne Konfiguration ändert sich nichts; `StandaloneLoginFlow` übergibt die Adresse mit `login(credentials, username, clientAddress)` (F23) |
| `CredentialCheckGate` | core/bruteforce | Begrenzt gleichzeitige Credential-Prüfungen (JS-SEC-063, CWE-770). `enter()` liefert `Admission.Entered` (nach der Prüfung schließen) oder `Admission.Deferred(retryAfter)`: findet ein Login innerhalb von `gateWait` (Default 250 ms, höchstens 10 s) keinen freien Platz, wird er zurückgestellt — keine Prüfung, Reservierung zurückgegeben, kein Fehlversuch gezählt, `RateLimitExceeded` mit dem Scope `login:credential-check` (`AUDIT_SCOPE`), höchstens einmal pro Sekunde mit der Zahl der Zurückstellungen in `eventsInWindow` (RF11). `LoginView` und `StandaloneLoginFlow` betreten das Gate nach `beforeAttempt`; Konfiguration über `security.login.attempts.max-concurrent-checks`, `.gate-wait`, `.gate-retry-after` — seit **V00.85.00** (SB68) für den Resolver-Default und die parameterlosen Konstruktoren; eine im Code gebaute Policy liest sie nur, wenn sie aus `LoginAttemptConfigurationLoader.loadLimits()` entsteht, sonst `withMaxConcurrentCredentialChecks(...)` |
| `LoginAttemptKey.forAccount(tenant, name)` / `.forAddress(tenant, ip)` | core/bruteforce | Reservierte Schlüssel des store-backed Pfads: Kontoschlüssel mit User-ID `#account:` + kanonischer Name und Adresse `#any` (`accountScoped()`, JS-SEC-166), Adressschlüssel mit User-ID `#address` (JS-SEC-062). Benutzernamen, die mit `#` beginnen, maskiert `accountUserId(...)`. Ein eigener `LoginAttemptStore` muss diese Schlüssel unverändert speichern |
| Schlüsselgröße der Anmeldedrosselung | core/bruteforce, core/util, core/net | ⚠️ **V00.84.30** (SB06, CWE-770, CWE-400): Die Drosseltabellen begrenzen neben der Zahl der Schlüssel (100 000 je Tabelle) nun auch deren Größe. `SubjectKeyCanonicalizer.MAX_KEY_LENGTH` (256 UTF-16-Einheiten): `defaults()` begrenzt das **Ergebnis** der NFKC-Normalisierung (256 × U+FDFA ergaben bisher 4 608 Einheiten), `exact()` gibt Namen bis zur Grenze unverändert zurück; längere Schlüssel werden zu `overlong-sha256:` + SHA-256 (`OVERLONG_KEY_LENGTH` = 80, Fixpunkt). `SubjectKeyCanonicalizer.boundedKey(key[, max])` wenden beide Policies auf die Ausgabe jedes Kanonisierers an, auch eines anwendungseigenen. Adresstexte begrenzt `AddressBucket.boundedText(...)` auf `AddressBucket.MAX_TEXT_LENGTH` (80); `AddressBucket.of` liefert für Text ohne IP-Literal höchstens diese Länge. `LoginAttemptKey` weist `userId` über `MAX_USER_ID_LENGTH` (265) und `ip` über `MAX_IP_LENGTH` (80) mit `IllegalArgumentException` ab. Das Benutzerfeld der `LoginView` trägt `setMaxLength(MAX_RAW_LENGTH)` als clientseitigen Hinweis. **Verhaltensänderung**: Mit `exact()` erhält ein Name über 256 Einheiten einen Digest-Schlüssel; ein Verzeichnis, das einen so langen Namen unter einer früheren Version roh gespeichert hat, findet ihn mit derselben Instanz nicht mehr |
| `LoginAttemptAdministration` + `LockoutInfo`, `UnlockOutcome`, `UnlockError` | core/bruteforce | ⚠️ **V00.84.30** (SB07, CWE-645, experimentell): Sperren einsehen und aufheben. Bisher ließ sich eine gezielte Kontosperre – wer einen Benutzernamen kennt, sperrt das Konto von beliebigen Adressen – weder einsehen noch aufheben; im Standardfall blieb nur Warten oder ein Neustart der JVM. `InMemoryLoginAttemptPolicy` und `StoreBackedLoginAttemptPolicy` implementieren die Schnittstelle (`LoginAttemptAdministration.of(policy)`, leer für `NoopLoginAttemptPolicy`): `lockoutOf(tenant, name)`, `lockouts(limit)` (Konto-, Tupel- und Adresssperren), `unlock(tenant, name, actor)` setzt Kontozähler und alle (Konto, Adresse)-Zähler des kanonischen Namens samt Sperrstufe zurück, `unlockAddress(tenant, address, actor)` den Adresszähler; laufende Reservierungen bleiben erhalten (JS-SEC-122/123). Ergebnis als `Result<UnlockOutcome, UnlockError>` (`lockout/missing-actor`, `lockout/invalid-target`, `lockout/foreign-tenant`, `lockout/store-failed`); jedes Entsperren erzeugt ein `RoleRevoked`-Ereignis und die INFO-Zeile `bruteforce/lockout-lifted`. Berechtigung für Adapter: `LoginAttemptAdministration.PERMISSION` (`admin:lockouts`). Adapter: `LockoutManagementView` (Vaadin) und `RestLockoutAdministrationHandler` (REST). Notfallverfahren: `docs/security/deployment/cluster.md` Seit **V00.86.00** (S3) Anmeldewege: `signInPaths()`, `lockoutsOf(tenant, name)` sowie `lockouts`/`lockoutOf`/`unlock`/`unlockAddress` mit `SignInPath` als `default`-Methoden (`lockouts(weg, limit)` wendet das Limit auf diesen Weg allein an); `LockoutInfo.path()` und `UnlockOutcome.paths()` (die Konstruktoren von 00.84.30 bleiben und bedeuten `PASSWORD`). Eine Einzel-Policy zählt `PASSWORD`; ein anderer Weg hat bei ihr keine Sperren, sein Entsperren lehnt sie mit `lockout/invalid-target` ab. Entsperren auf einem anderen Weg als dem Passwort auditieren die mitgelieferten Policies mit angehängtem Weg, etwa `jcustos:login-lockout:totp`. Eine Policy der Anwendung kennt ihren Weg nicht: Die zusammengefasste Verwaltung trägt den Weg in `LockoutInfo` und `UnlockOutcome` ein, das Audit-Ereignis schreibt aber die Policy selbst – in der Regel mit der Passwort-Rolle, sofern sie nicht selbst `SignInPath.accountLockoutAuditRole()` bzw. `addressLockoutAuditRole()` verwendet. Seit **V00.87.00** (SC013, CWE-639, experimentell) mandantenbezogen: `lockouts(tenant, limit)` und `lockouts(weg, tenant, limit)` listen die Sperren eines Mandanten, das Limit zählt nur dessen Sperren (`LoginAttemptStore.lockedKeys(…, tenant)`, überschrieben von In-Memory- und Eclipse-Store-Adapter; die Vorgabe lädt nach); `separatesTenants()` meldet, ob jede `LockoutInfo` den tatsächlichen Mandanten trägt (mitgelieferte Policies `true`, Vorgabe `false`). Ein Adresszähler gehört dem Mandanten, unter dem er gelistet wird (In-Memory: `default`, Store-Backed: Mandant des Konstruktors); `unlockAddress` lehnt jeden anderen Mandanten mit `lockout/foreign-tenant` ab. **Migration:** Ein Record-Muster über `LockoutInfo` (sieben Komponenten) oder `UnlockOutcome` (vier Komponenten) braucht die neue Komponente |
| `SignInPath`, `SignInPathPolicies`, `SignInPathDecision` | core/bruteforce | ⚠️ **V00.86.00** (S3, WebAuthn-6, CWE-307, experimentell): getrennte Sperren je Anmeldeweg. `SignInPath` = `PASSWORD`, `SECURITY_KEY`, `TOTP`, `RECOVERY_CODE`, `ENROLMENT_LINK` mit stabilem `code()` (`password`, `security-key`, …) und `parse(text)` (`Result`). `SignInPathPolicies.builder(passwordPolicy)` hält je Weg eine eigene `LoginAttemptPolicy`-Instanz (`path(weg, policy)`; ohne Angabe eine `InMemoryLoginAttemptPolicy` mit `defaultLimits(weg)`: fünf Fehlversuche je Konto in 15 min, Adresszähler 20); `LoginAttemptKey` bleibt unverändert (offener Punkt 8). `build()` lehnt eine Policy-Instanz oder einen `LoginAttemptStore` für zwei Wege ab und bindet die mitgelieferten Policies an ihren Weg – einmalig: Eine bereits gebundene Policy, auch eine an `PASSWORD` gebundene, lässt sich in keinem weiteren `build()` an einen anderen Weg binden (`IllegalStateException`); alle Bindungen werden vorab geprüft, ein abgelehnter `build()` bindet nichts. Ablauf je Versuch: `admit(weg, context, tenant, subject)` → Prüfung des Nachweises → genau eines von `confirmSuccess`, `recordFailure` (`LoginFailed` mit Grund `<weg>: credentials rejected`), `abandonAttempt`; Ergebnis `SignInPathDecision` (`Admitted`, `LockedOut`, `AccountRefused`, `AccountUndecidable`). Passwort-Fehlversuche sperren Schlüssel, TOTP und Wiederherstellungscode nicht und umgekehrt. Die administrative Sperre (`LOCKED`, `DISABLED`, `COMPROMISED`) wirkt über `signInGate(SubjectSignInGate)` – etwa `CredentialStatusSignInGate` – auf allen Wegen außer dem Passwort, das seinen Status in der eigenen Prüfung bewertet; das Gate wird in `admit` und erneut in `confirmSuccess` gefragt, eine Ablehnung zählt keinen Fehlversuch, ein nicht entscheidbares Gate lehnt ab (fail-closed). Standard ist `SubjectSignInGate.allowAll()`; `hasAccountAwareSignInGate()` meldet das. `administration()` fasst die Verwaltung aller Wege zusammen (Sperren mit Weg; Entsperren je Weg oder ohne Weg auf allen Wegen) für `LockoutManagementView` und `RestLockoutAdministrationHandler`. Seit **V00.87.00** (SC008, CWE-307, CWE-639) setzt jeder Aufruf den Mandanten des Kontos in den `LoginAttemptContext` (neue Komponente `tenant`, `withTenant`, `now(TenantId, …)`, `SignInPathPolicies.keyedContext`): Konto- und Tupelzähler gelten je Mandant, Benutzername und Adresse; ein Erfolg in einem Mandanten leert die Fehlversuche des gleichnamigen Kontos eines anderen Mandanten nicht, dessen Fehlversuche sperren es nicht. Der Adresszähler bleibt mandantenübergreifend. Zwei verschiedene Mandanten in Argument und Kontext (beide ungleich `default`) werden mit `IllegalArgumentException` abgelehnt (Dienste antworten `Unavailable`); neu sind `peek(path, context, tenant)` und Überladungen von `recordFailure`/`abandonAttempt` mit Mandant, `TotpVerificationService.lockout(tenant, attempt)` ersetzt das nun veraltete `lockout(attempt)` |
| `ConstantCostCredentialCheck.verify(storedHash, password, pipeline)` | core/credential/password | Zeitvertrag für `checkCredentials` (JS-SEC-064, CWE-208): prüft gegen den gespeicherten Hash und führt ohne Konto (oder bei leerem Hash) die Dummy-Verifikation der Pipeline unter derselben Policy und demselben KDF-Limiter aus; ein unbekanntes Konto kostet etwa so viel wie ein bekanntes mit falschem Passwort. Ein abgewiesener Dummy-Lauf ergibt `TEMPORARILY_UNAVAILABLE`. Seit **V00.84.30** (SB19, CWE-778) veröffentlicht die Überladung `verify(storedHash, password, pipeline, publisher, username, clientAddress)` das Ergebnis über einen `CredentialAuditPublisher` als `CredentialVerificationSucceeded` (mit `rehashRequired` aus `needsRehash`) bzw. `CredentialVerificationFailed` mit der internen Klassifikation; nach dem erfolgreichen Compare-and-Swap eines veralteten Hashes ruft der Aufrufer `publisher.publishRehash(username, verified, required, fresh)` auf (`CredentialRehashed`) |
| `CredentialVerificationObserver` (seit **V00.84.30** — ⚠️) | core/credential/password | Beobachter jeder Verifikation von `DefaultPasswordHashingService` (SB19, CWE-778/CWE-223): `verify`, `verifyAgainstNothing` und jede vom KDF-Limiter abgewiesene Prüfung melden ihr Ergebnis genau einmal an `onOutcome(result)` (neuer Konstruktor mit Kostenboden und Beobachter oder `withObserver(observer)`; Standard `NONE`); ein werfender Beobachter bricht die Anmeldung nicht, sondern wird als `credential/observer-failure` protokolliert. Unabhängig davon protokolliert die Pipeline jeden systemseitigen Fehler auf WARN als `credential/verification-system-failure` (beschädigter gespeicherter Hash, nicht unterstützte Formatversion oder Algorithmus, unbekannter Provider oder Pepper-Schlüssel, Parameter außerhalb der Policy, Provider-Fehler) mit Typ, Provider-Id, Algorithmus, Pepper-Key-Id und Provider-Meldung über `LogFieldScrubber.scrub`, nie mit Passwort oder Hash; abgewiesene Prüfungen höchstens einmal je Sekunde mit der Zahl der unterdrückten Fälle; Mismatch und Dummy-Pfad werden nicht protokolliert. `CredentialVerificationResult.Failed` trägt die Provider-Meldung in `diagnostic()` (zusätzliche Record-Komponente; der Zwei-Argument-Konstruktor bleibt, Record-Patterns mit zwei Komponenten kompilieren nicht mehr); `toString()` nennt nur, ob eine Meldung vorliegt |
| `CredentialCheckDeferredException` | standalone | Unterklasse von `CredentialVerificationUnavailableException` mit `retryAfter()`; wirft `StandaloneLoginFlow`, wenn das Gate den Login zurückstellt |
| `AbuseDetectionService.admit` / `.complete` / `.abandon` | core/credential/abuse | ⚠️ **V00.84.30** (SB02, CWE-367, CWE-362): atomare Zulassung der Abuse-Erkennung. `admit` entscheidet und zählt in einem Schritt; jede Entscheidung außer `Block` lässt den Versuch zu und verlangt genau eine Rückmeldung – `complete(context, outcome)` mit dem Ergebnis oder `abandon(context)` ohne Ergebnis (Step-up nicht durchführbar, andere Drossel gesperrt, Prüfung zurückgestellt). `InMemoryAbuseDetectionService` setzt das je Versuch unter einer Sperre der Zählertabelle um (seit SB03; zuvor je Zähler in einem `ConcurrentHashMap.compute`): Volumenzähler zählen den Versuch bei der Zulassung, Fehlerzähler halten ihn bis zur Rückmeldung als Reservierung (Verfall nach `ATTEMPT_RESERVATION_TTL`, 30 s); sperrt eine Dimension, belegt der Versuch in keiner Dimension einen Platz; ein später Erfolg hebt eine während des Versuchs eingetretene Sperre nicht auf. `evaluate` ist nur noch ein lesender Blick (sieht die laufenden Reservierungen mit), `recordOutcome` bleibt für den alten Ablauf; die Defaults der neuen Methoden bilden auf beide ab, Fremdimplementierungen bleiben lauffähig, sind unter Parallelität aber nicht limitgenau. `PasswordResetService.issue` (mit `withAbuseDetection`) und der Login-Handler von `demo-rest` nutzen den neuen Ablauf; bis V00.84.20 ließ ein paralleler Schub von 50 Reset-Anfragen für ein Konto 24 bis 33 statt 6 durch |
| `InMemoryAbuseDetectionService` – Kapazität | core/credential/abuse | ⚠️ **V00.84.30** (SB03, CWE-770, CWE-307, CWE-400): Die Zähler liegen in einer hart begrenzten `BoundedAttemptTable` (höchstens `maxEntries`, Default 100 000; alle Zugriffe unter einer Sperre, je Zugriff O(log n)). Gezählt werden nur Dimensionen, für die die Policy einen Grenzwert kennt. Ein Zähler verfällt, sobald sein jüngstes Ereignis das Fenster verlassen hat und seine letzte Reservierung abgelaufen ist – über einen Ablaufindex, auch wenn der Schlüssel nie wieder bewertet wird. Vor Verdrängung geschützt ist ein Zähler, solange er sperrt (bis das Ereignis an Position `size - blockAt` das Fenster verlässt) oder ein Versuch läuft; der Schutz endet zeitgesteuert. Sind alle Einträge geschützt, erhält ein nicht verfolgter Schlüssel `AbuseDecision.Block` (Sperrdauer seiner Dimension), bis der erste Schutz endet – höchstens ein Fenster lang; der Beginn jeder solchen Phase erscheint einmal als `RateLimitExceeded` mit dem Scope `abuse/counters-capacity-exceeded` (`InMemoryAbuseDetectionService.CAPACITY_EXCEEDED_CODE`, `limit` = `maxEntries`) und als Warnung im Log. Bis V00.84.20 galt ein Zähler mit `blockAt` gespeicherten Zeitstempeln dauerhaft als geschützt, auch wenn sie längst abgelaufen waren; war die Map mit solchen veralteten Sperren gefüllt, ließ der Dienst bis zum Neustart jede Anfrage mit neuem Schlüssel durch, und jeder neue Schlüssel kostete einen Durchlauf über die ganze Map. **Verhaltensänderung** nur unter Kapazitätsdruck: Statt stiller Freigabe sperrt der Dienst neue Schlüssel. `BoundedAttemptTable` liegt seitdem in `eu.jsentinel.jcustos.util` (intern, nicht Teil der unterstützten API; Entscheidung 201ce585) |
| `InMemoryAbuseDetectionService` – Zähler je Mandant | core/credential/abuse | **V00.84.30** (SB04, CWE-653, CWE-307, CWE-645): Der Zähler der Dimension `USERNAME` ist je Konto *und Mandant* geführt – Schlüssel ist der Mandant aus `AbuseAttemptContext.tenant()` (mit Längenpräfix, da `TenantId` freier Text ist und `/` enthalten darf) zusammen mit dem kanonischen Benutzernamen, wie bei `LoginAttemptKey.forAccount(tenant, userId)` der Login-Drossel. `alice` im Mandanten `acme` und `alice` im Mandanten `evil` haben getrennte Budgets. Bis V00.84.20 blieb der Mandant dort unberücksichtigt: Fehlversuche gegen `admin` in einem Mandanten sperrten `admin` in allen anderen, und ein Erfolg von `alice` in einem Mandanten des Angreifers leerte die Fehlversuche gegen `alice` in jedem anderen. Der Zähler je Client-Adresse bleibt bewusst mandantenübergreifend. `subjectId` des `RateLimitExceeded`-Ereignisses bleibt der kanonische Benutzername ohne Mandant (Entscheidung d05ff649 offen). Keine API-Änderung; mit `TenantId.DEFAULT` unverändertes Verhalten. **Verhaltensänderung** nur für Installationen mit globalem Benutzernamensraum, die für ein Konto wechselnde Mandanten übergeben: Sie erhalten je Mandant ein eigenes Budget und übergeben der Abuse-Erkennung einen festen Mandanten oder begrenzen zusätzlich die Dimension `TENANT` bzw. `CLIENT_ADDRESS`. Vertragsregel für eigene `AbuseDetectionService`-Implementierungen in deren Javadoc |
| `InMemoryAbuseDetectionService` – Schlüsselgröße | core/credential/abuse | **V00.85.00** (RF06, Nachzug zu SB06, CWE-770, CWE-400): Neben der Zahl der Zähler ist nun auch die Größe jedes Schlüssels begrenzt, unabhängig vom übergebenen Kanonisierer und von der Herkunft von Client-Adresse und Mandant. Der Benutzername ist die Ausgabe des Kanonisierers nach `SubjectKeyCanonicalizer.boundedKey` (höchstens 256 UTF-16-Einheiten), die Client-Adresse `AddressBucket.boundedText` (getrimmt, kleingeschrieben, höchstens 80), der Mandant wird im Schlüssel der Dimension `TENANT` und im Kontoschlüssel auf 256 Einheiten begrenzt; längere Texte werden zum Digest-Schlüssel `overlong-sha256:` + SHA-256, zwei verschiedene überlange Texte behalten getrennte Zähler, Texte normaler Länge ihren Schlüssel. Ein Zählerschlüssel umfasst damit höchstens 547 Einheiten, die Schlüssel einer vollen Tabelle (100 000 Zähler) im ungünstigsten Fall rund 104 MiB UTF-16-Text; das Speicherbudget steht im Klassen-Javadoc. Bis V00.84.30 übernahm der Dienst die Texte unverändert: Mit einem eigenen, nicht begrenzenden Kanonisierer oder einer aus Request-Headern abgeleiteten Client-Adresse bzw. einem solchen Mandanten belegte jede Anfrage mit 64-KiB-Namen einen Schlüssel dieser Größe, die Tabelle konnte mehrere GiB erreichen. Die Standardverdrahtung war nicht betroffen (`defaults()`/`exact()` begrenzen seit SB06, die mitgelieferten Resolver liefern IP-Literale). Keine API-Änderung. **Verhaltensänderung**: Adressen, die sich nur in Groß-/Kleinschreibung oder umgebenden Leerzeichen unterscheiden, teilen sich einen Zähler, und `subjectId` eines `CLIENT_ADDRESS`-Ereignisses ist die Adresse in dieser gezählten Form |
| `AbuseDetectionService.limitWindow` | core/credential/abuse | **V00.86.00** (RF11, `@ExperimentalJCustosApi`): nennt das gleitende Fenster des Grenzwerts, den der Dienst für einen Versuchstyp in einer Dimension anwendet. Ein Aufrufer, der die von `RequireAdditionalCheck` verlangte Zusatzprüfung nicht leisten kann, lehnt ab und gibt die Zulassung zurück; der Zähler bleibt dann an der Step-up-Schwelle, bis seine Ereignisse das Fenster verlassen. Das Fenster ist damit die obere Grenze der Ablehnungsdauer; `DefaultWebAuthnCeremonyService` nennt es als `Retry-After` statt einer Sekunde. Default-Methode: leer; `InMemoryAbuseDetectionService` liefert das Fenster seiner `AbuseLimitsPolicy`. **Migration:** keine; eigene Implementierungen mit konfigurierten Grenzwerten sollten die Methode überschreiben, sonst gilt beim WebAuthn-Dienst eine Stunde |
| `AbuseAttemptType.VERIFICATION_REQUEST` | core/credential/abuse | ⚠️ **V00.84.30** (SB17, CWE-799): neuer Versuchstyp für Anforderungen eines E-Mail-Verifikationslinks (`accountlifecycle.EmailVerificationService.withAbuseDetection`), getrennt von `RESET_REQUEST` gezählt, damit eine Welle von Verifikationsanforderungen nicht das Reset-Budget desselben Kontos aufbraucht. Der Zähler je Benutzername ist wie bei `RESET_REQUEST` ein Volumenzähler; `AbuseLimitsPolicy.defaults()` enthält dieselben Grenzwerte (3 / 6 je Konto, 10 / 30 je Client-Adresse und Stunde). **Migration:** Ein erschöpfender `switch` über `AbuseAttemptType` in eigenem Code braucht einen Zweig für den neuen Wert |
| `AbuseAttemptType.WEBAUTHN_CEREMONY_START`, `WEBAUTHN_ASSERTION`, `WEBAUTHN_REGISTRATION`, `RECOVERY_CODE`, `TOTP_VERIFICATION` | core/credential/abuse | ⚠️ **V00.86.00** (S3, Architektur 6.6, TOTP-Konzept A.5): neue Versuchstypen der Schlüssel- und Zweitfaktor-Wege, jeweils getrennt gezählt. Zeremonie-Starts und Registrierungen sind auf allen Dimensionen Volumenzähler (`countsEveryAttempt`); Assertion, Wiederherstellungscode und TOTP zählen je Benutzername Fehlversuche. `AbuseLimitsPolicy.defaults()`: Zeremonie-Starts 30 / 120 je Client-Adresse und Stunde sowie 3 000 / 12 000 global je Minute; Assertion, Wiederherstellungscode und TOTP je Benutzername wie `LOGIN` (5 / 10 / 15 in 15 min), je Adresse 30 / 120 je Stunde; Registrierungen 10 / 20 je Benutzername und 30 / 120 je Adresse und Stunde. `DefaultWebAuthnCeremonyService` lässt seit RF11 jeden Registrierungsabschluss als `WEBAUTHN_REGISTRATION` je Konto und Adresse vor der Attestierungsprüfung zu und jede Assertion eines bekannten Kontos als `WEBAUTHN_ASSERTION` je Konto (ohne Adresse); eine Ablehnung ist `Throttled` (REST `429` mit `Retry-After`): eine Sperre mit ihrer Sperrdauer, eine Ablehnung an der Step-up-Schwelle mit dem Fenster des Grenzwerts (`AbuseDetectionService.limitWindow`, sonst eine Stunde). Eine abgelehnte Assertion zählt nicht; mit den Vorgaben wird ein Konto deshalb ab dem zehnten Fehlversuch binnen 15 Minuten abgelehnt, bis die Fehlversuche das Fenster verlassen (höchstens 15 Minuten), und die Sperrschwelle 15 wird auf diesem Weg nicht erreicht. Die Grenzwerte der älteren Typen bleiben unverändert. **Migration:** Ein erschöpfender `switch` über `AbuseAttemptType` braucht Zweige für die neuen Werte |
| `AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START`, getrennte Kapazitätsbudgets der WebAuthn-Zeremonien | core/credential/abuse, core/credential/webauthn/store, webauthn | ⚠️ **V00.87.00** (WA-CAP, Entscheidungen S4b-D3, WA-CAP-D1, WA-CAP-D2, CWE-770): Der nicht angemeldete passwortlose Start hat ein eigenes Kapazitätsbudget im Zeremonie-Speicher (`TokenPurpose.WEBAUTHN_PASSWORDLESS_CEREMONY`, `WebAuthnConfiguration.maxPendingPasswordlessCeremonies`, Standard 4 000 von 10 000; `Builder.passwordlessCapacity(int)`; `WebAuthnCeremonyStore(accountStore, passwordlessStore, ...)`) und einen eigenen Drosselzähler `WEBAUTHN_PASSWORDLESS_START` (30 / 120 je Client-Adresse und Stunde, 500 / 2 000 global je Minute). Anonyme Starts können damit weder den Speicher noch den globalen Grenzwert der Starts mit Konto (zweiter Faktor, Step-up, Registrierung) erschöpfen. `WEBAUTHN_CEREMONY_START` global sinkt auf 750 / 3 000 je Minute, passend zum Budget von 6 000. **Migration:** erschöpfender `switch` über `AbuseAttemptType` braucht einen Zweig; der kanonische Konstruktor von `WebAuthnConfiguration` hat eine Komponente mehr; `capacity(1, 1)` wird abgewiesen; eine eigene `AbuseLimitsPolicy` ohne Grenzen für den neuen Typ zählt den passwortlosen Start weiter als `WEBAUTHN_CEREMONY_START` |

### Logout

| SPI | Modul | Default | Zweck |
|---|---|---|---|
| `LogoutService` | core | `NoopLogoutService` / `SubjectClearingLogoutService` (der Noop-Rückfall wird seit **V00.84** einmalig als `logout/noop-fallback` gemeldet; der DX-Bootstrap meldet `logout/missing-service` — WARNING, ERROR in PRODUCTION/STRICT, JS-SEC-124) | Zentraler Logout-Treiber mit Fan-out |
| `LogoutListener` | core | — (Anwender-Erweiterung) | Post-logout Side-Effects (Token-Revoke etc.); kein Adapter registriert einen Listener (SB26) |
| `SubjectSessionRegistry` | core | `InMemorySubjectSessionRegistry` | Multi-Session-Tracking pro Subject (für `AllSessionsOfSubject`-Scope); seit **V00.84.30** (SB26, CWE-613) markiert `StoreBackedSubjectSessionRegistry.clearAll` die aktiven Datensätze als `REVOKED`, statt sie zu löschen; seit SB29 widerrufen `clearAll` und `unregister` jeden Datensatz per Status, auch einen `EXPIRED`-Datensatz, lassen einen bereits `REVOKED`-Datensatz unverändert und löschen nie (zurückgegeben werden die Ids, die vor dem Aufruf nicht `REVOKED` waren), und `SubjectClearingLogoutService` auditiert bei leerer Aufzählung kein `LogoutPerformed` mit `sessionId = null` mehr, sondern protokolliert einmal je Dienst die Warnung `logout/all-sessions-without-registry`; seit **V00.87.00** (SL057, CWE-778) wird eine Sitzung, für die ein `LogoutListener` scheitert, als `LogoutIncomplete` statt als `LogoutPerformed` auditiert, vom Dienst vorgemerkt (höchstens `MAX_INCOMPLETE_SUBJECTS` Subjekte je Instanz, Warnung `logout/incomplete-forgotten` beim Verdrängen) und beim nächsten Abmelden aller Sitzungen des Subjekts erneut an die Listener gemeldet; `logoutWithOutcome(...)` liefert beendete und unvollständige Sitzungen als `LogoutOutcome` |

### Passwort & Bootstrap

| SPI | Modul | Default | Zweck |
|---|---|---|---|
| `PasswordHasher` | core | `Pbkdf2PasswordHasher` (seit **V00.84** 600 000 Iterationen aus `Pbkdf2Defaults`, JS-SEC-072; `verify` prüft Iterationszahl und Salt-Länge gegen die Grenzwerte, bevor abgeleitet wird) | Hashing + Drift-Detection (`needsRehash`); Legacy-Drahtformat `pbkdf2$…`, neue Anwendungen nutzen `PasswordHashingServices.defaults()` |
| `PasswordHashProvider` | core | `Pbkdf2PasswordHashProvider`; Argon2id/bcrypt/scrypt über `jCustos-crypto-bc` | Algorithmus-Provider der Credential-Pipeline (`PasswordHashingService`). Seit **V00.84** Default-Methode `rehashHint(PasswordHashEnvelope)`: ein Provider meldet Schwächen, die nur er kennt, `needsRehash` wertet den Hinweis nach der Parameterprüfung der Policy aus; `BcryptPasswordHashProvider` meldet jede Hülle ohne `term=1` als `PARAMETERS_OUTDATED` (JS-SEC-133) |
| `PasswordPolicy` | core | `MinimumLengthPasswordPolicy(8)` | Passwort-Mindestlängen-Validierung; seit **V00.87.00** (PWLEN, CWE-521) zählt die Mindestlänge Unicode-Codepoints statt UTF-16-Einheiten (NIST SP 800-63B-4 §3.1.1.2), ebenso `PasswordInputValidator` bei Passwortänderung und -zurücksetzung (PWLEN-D1); die Höchstlänge `PasswordInputPolicy.maxLengthChars` zählt weiter UTF-16-Einheiten. **Verhaltensänderung**: Ein Passwort mit Zeichen außerhalb der BMP (z. B. Emoji) gilt als kürzer; bestehende Hashes und Anmeldungen sind nicht betroffen |
| `AdministratorAccountStore` | core | anwendungsdefiniert | Persistierung des Bootstrap-Admins |
| `BootstrapTokenStore` | core | `InMemoryBootstrapTokenStore` / `FileBootstrapTokenStore` | Token-Persistenz für First-Run-Bootstrap; `FileBootstrapTokenStore` übernimmt seit **V00.84** nur eine Datei, die er selbst geschrieben haben kann (POSIX: reguläre Datei des Prozessnutzers ohne Rechte für Gruppe/andere; Token im Generatorformat), sonst entsteht ein neuer Token (JS-SEC-130) |
| `BootstrapTokenOutput` | core | `ConsoleBootstrapTokenOutput` / `FileBootstrapTokenOutput` | Token-Ausgabe an Operator |

### Credential-Pipeline: Pepper und kompromittierte Passwörter (seit V00.84 — ⚠️)

| Klasse | Modul | Zweck |
|---|---|---|
| `KeyStorePepperService` | core/credential/password/pepper | Pepper-Schlüssel aus einer PKCS12-Datei (`fromPkcs12(path, password)`) oder einem von der Anwendung geladenen Keystore, etwa einem PKCS#11-Token (`fromKeyStore(keyStore, entryPassword)`); `activeAlias(...)`, beliebig viele `retiredAlias(...)`, dann `load()`. Key-ID ist der Alias, zeichengenau verglichen (JS-SEC-162, CWE-916/CWE-522) |
| `PepperService.mac(keyId, input)` / `PepperService.containsKey(keyId)` / `KeyStorePepperService.Builder` `computeInStore()`, `copyKeys()`, `confirmKeyLength(bits)`, `requireStoreComputation()`, `trustTokenProvider(name)` (seit **V00.85.00** — ⚠️, API-Bruch) | core/credential/password/pepper | HMAC im Token (F26-Folge, CWE-320/CWE-522; Entscheidungen F26-1 c, F26-2 c, F26-3 c, RF05-1 b, RF05-2 c vom 11.12.2026). **Kein Schlüsselbyte verlässt mehr eine Pepper-Quelle:** `PepperService` hat nur noch `activeKeyId()`, `containsKey(keyId)` und `mac(keyId, input)` (alle abstrakt); `resolve(keyId)` ist entfernt, `PepperReference` ist `(keyId, PepperMac mac)` ohne `key()`/`copyKey()` und ohne den Byte-Konstruktor. Eigene Quellen mit Schlüsselbytes laden diese in ein `InMemoryPepperService` und delegieren `containsKey`/`mac` dorthin; Hashes aus V00.84 bleiben gültig (dasselbe HMAC). **Speichermodus ist Standard von `fromKeyStore`:** Der Dienst liest kein Schlüsselbyte eines Schlüssels, der den Token nie verlässt, behält die Schlüssel-Handles, und der Provider des Keystores berechnet jedes Tag, bei `SunPKCS11` der Token selbst (`CKM_SHA256_HMAC`); ein mit `CKA_EXTRACTABLE=false` und `CKA_SENSITIVE=true` angelegter Schlüssel lädt damit. `copyKeys()` stellt den Kopiermodus von V00.84 wieder her, `fromPkcs12` bleibt im Kopiermodus. **Längenbestätigung:** Im Speichermodus ist die Länge eines Schlüssels, der den Token nie verlässt, nicht prüfbar; der Betreiber bestätigt sie mit `confirmKeyLength(256)` (mindestens 256 Bit), sonst scheitert `load()` geschlossen, bevor der Keystore gelesen wird. Einen Schlüssel, den der Keystore herausgibt (jeder Schlüssel eines Software-Keystores wie PKCS12, JCEKS, BCFKS, BKS, ein extrahierbarer PKCS#11-Schlüssel), liest `load()` auch im Speichermodus einmal, lehnt ihn unter 32 Byte trotz Bestätigung ab und nullt die Kopie sofort (RF08, wie im Kopiermodus und in V00.84). Gemessen wird ein eigens dafür abgerufenes und danach verworfenes Schlüsselobjekt, nie das behaltene Handle: `SunPKCS11` legt den Wert eines extrahierbaren Schlüssels in dem Schlüsselobjekt ab, das danach gefragt wurde, und löscht ihn dort nie (CWE-316); diese Ablage im verworfenen Objekt bleibt ungenullt bis zur Garbage Collection, wie bei jedem Laden im Kopiermodus. `load()` rechnet mit jedem genannten Schlüssel ein Probe-HMAC und scheitert geschlossen, wenn der Token das nicht kann. Kann die Quelle zur Laufzeit kein Tag berechnen (Token entfernt, nicht erreichbar, abgemeldet), antwortet die Verifikation `TEMPORARILY_UNAVAILABLE` mit `InternalAuditEventType.VERIFICATION_FAILED_PEPPER_UNAVAILABLE` (WARN höchstens einmal je Sekunde), `hash(...)` wirft `PepperUnavailableException`, `PasswordChangeService` antwortet `VerificationUnavailable`, die Passworthistorie meldet einen vorübergehenden Zustand — nie „falsches Passwort“ und nie ein Hash ohne Pepper; das gilt auch für eine Quelle, die statt `UNAVAILABLE` eine Laufzeit-Exception wirft. **Länge des Tags (RF09):** Ein Tag einer Quelle wird nur mit genau 32 Byte übernommen (`PepperApplicator.TAG_BYTES`, Ausgabelänge von HMAC-SHA-256); ein Tag mit weniger oder mehr Byte wird genullt und wie ein abgewiesener Schlüssel behandelt (`PepperMacFailure.KEY_REJECTED`): `hash(...)` wirft `IllegalStateException`, die Verifikation antwortet `INVALID_CREDENTIALS` mit `VERIFICATION_FAILED_PROVIDER_ERROR`, nie mit einem Treffer. Zuvor ließ eine eigene Quelle mit verkürztem Tag (etwa einem Byte) jedes 256. falsche Passwort passieren; die mitgelieferten Quellen liefern stets 32 Byte. Die Schlüssel-Handles werden einmal in `load()` übernommen: Nach dem Entfernen und erneuten Einstecken des Tokens oder einer Neuinitialisierung des Providers bleibt das Tag dauerhaft `UNAVAILABLE`, bis die Anwendung neu startet. Bietet der Provider des Keystores kein `HmacSHA256` (PKCS#11-Modul ohne `CKM_SHA256_HMAC`, PKCS12-Speicher), berechnet ein Provider der JVM (z. B. `SunJCE`) das Tag und liest dabei bei jedem Tag den Schlüsselwert; dasselbe gilt für einen Software-Keystore (PKCS12, JCEKS, BCFKS, BKS, UBER). `load()` meldet das mit WARN `pepper/keystore-hmac-in-jvm`, und `computesInStore()` liefert `false` – `true` nur bei einem Keystore vom Typ `PKCS11`, dessen eigener Provider der `SunPKCS11` des JDK ist (Klasse aus dem Modul `jdk.crypto.cryptoki`) und jedes Probe-HMAC berechnet hat, oder bei einem Keystore, dessen eigenen Provider der Betreiber mit `trustTokenProvider(name)` ausdrücklich als Token-Provider zugelassen hat (Herstellerprovider eines HSM). `requireStoreComputation()` (Standard aus) verweigert den Rückfall: `load()` scheitert dann geschlossen, wenn nicht im Speicher gerechnet wird. Der Provider des Probe-HMAC wird je Schlüssel festgehalten und rechnet alle späteren Tags. Der Abnahmelauf gegen SoftHSM 2.7.0 (`SoftHsmPkcs11PepperTest`) ist am 11.12.2026 grün gelaufen; seit **V00.86.00** (PIT85.1) legt der Test bei installiertem SoftHSM 2 selbst einen Token in einem temporären Verzeichnis an (eigene `softhsm2.conf`, zufällige PIN) und läuft damit ohne Konfiguration in jedem Build und im PIT-Lauf; `-Djcustos.test.pkcs11.provision=false` schaltet das ab. Ein Keystore ohne eigenen Provider zählt nie als Token; die WARN-Zeile nennt dann „the key store has no provider of its own“ |
| `FilePepperService` | core/credential/password/pepper | Ein Base64-Schlüssel pro Datei und Key-ID aus einem Verzeichnis wie `/run/secrets` (`fromDirectory(dir)`, `activeKeyId(...)`, `retiredKeyId(...)`, `load()`). Wie der Keystore-Pfad scheitert `load()` geschlossen: fehlende, fremde, für Gruppe oder andere lesbare, verlinkte, zu große oder nicht Base64-kodierte Datei, oder ein Schlüssel unter 32 Byte stoppt den Start; kein Schlüsselmaterial in Meldungen, Logs oder `toString()` |
| `KdfResourceBudget(maxConcurrent, maxWait, maxMemoryBytes)` / `KdfExecutionLimiter.acquire(ResourceEstimate)` (seit **V00.84.30** — ⚠️) | core/credential/password/limiter | Speicherbewusster KDF-Limiter (SB21, CWE-400/CWE-770): `SemaphoreKdfExecutionLimiter` gewichtet jede Erlaubnis mit der `ResourceEstimate` des Providers plus 25 % in Einheiten von 1 MiB; der Standard (`defaults()`, Kompatibilitätskonstruktor) begrenzt den KDF-Arbeitsspeicher auf den halben Heap. Das Modern-Profil führt auf 512 MiB Heap drei Argon2id-Läufe gleichzeitig aus statt sechzehn und weist den Rest nach `maxWait` ab, statt einen `OutOfMemoryError` auszulösen. `DefaultPasswordHashingService` dekodiert und validiert die gespeicherte Hülle vor der Erlaubnis und gewichtet mit dem Maximum aus eigener und Dummy-Schätzung; `kdfBudgetReport()` liefert dem DX-Bootstrap den `KdfBudgetReport`. Faustformel: Heap ≥ Grundlast + gleichzeitige KDF-Läufe × 1,25 × Speicher je Lauf |
| `VerificationCostFloor` / `DefaultPasswordHashingService.verificationCostFloor()` (seit **V00.84.30** — ⚠️) | core/credential/password | Zeitboden der Passwortprüfung (SB18, CWE-208/CWE-203): Jede ausgewertete Verifikation (richtig, falsch, fehlerhafte Hülle, unbekannter Provider oder Pepper-Schlüssel, unbekannter Benutzer) endet frühestens nach dem Boden, gemessen ab der KDF-Erlaubnis; gewartet wird erst nach Rückgabe der Erlaubnis. Der Boden wird beim Aufbau kalibriert (je akzeptiertem Algorithmus eines registrierten Providers drei Verifikationen zu den Default-Parametern der Policy, langsamster Median plus 10 %); `VerificationCostFloor.of(Duration)` über den neuen Konstruktor, `PasswordHashingServices.defaults(policy, limiter, pepper, floor)` oder `BouncyCastleHashingServices.modern(policy, limiter, pepper, floor)` ersetzt die Kalibrierung. Ersetzt den zusätzlichen Dummy-Lauf aus V00.82 (BL05), der nicht migrierte Konten langsamer statt gleich teuer machte und ältere Parameter nicht erfasste; `DummyVerificationContext.NON_PREFERRED_ALGORITHM_COST_FLOOR` ist veraltet. Stärkere gespeicherte Parameter als die Defaults überschreiten den Boden und melden `credential/verification-floor-exceeded` (höchstens einmal je Minute). Abgewiesene Prüfungen (`TEMPORARILY_UNAVAILABLE`) werden nicht verzögert. Seit **V00.87.00** (SC006) misst die Kalibrierung mit dem aktiven Pepper-Schlüssel (`VerificationCostFloor.calibrate(registry, policy, codec, Optional<PepperReference>)` und die Variante mit Uhr und Pacer), sodass der Boden den Round Trip eines HSM oder KMS enthält; ist die Quelle beim Start nicht erreichbar, wird ohne Pepper gemessen und `credential/verification-floor-pepper-uncalibrated` gemeldet. Der Dummy-Pfad fragt die Pepper-Quelle ebenfalls (`DummyVerificationService.runDummyKdf(password, context, Optional<PepperReference>)`, neue Default-Methode): Bei einem Ausfall antworten bekannte, unbekannte und beschädigte Konten gleich mit `TEMPORARILY_UNAVAILABLE` |
| `PasswordHashParameterValidator.validateStored(...)` / `PasswordHashPolicy.rejectBelowMinimumOnVerify()` / `PasswordHashPolicyConsistency` (seit **V00.84.30** — ⚠️) | core/credential/password/policy, crypto-bc | Migration gespeicherter Hashes unter einer angehobenen Parameter-Untergrenze (SB24, CWE-703/CWE-440): `minimumParameters` begrenzt nur neu geschriebene Hashes. Ein gespeicherter Hash darunter wird verifiziert, solange er die absolute Untergrenze des Verfahrens erreicht (scrypt `N >= 2^10`, Argon2id `m >= 8 * p` KiB, bcrypt `cost >= 4`, PBKDF2 `>= 1000` Iterationen, Salt `>= 8` Byte, Hash `>= 16` Byte; liegt das Policy-Minimum tiefer, gilt dieses), meldet `VERIFICATION_SUCCEEDED_BELOW_MINIMUM` (`CredentialVerificationObserver.onAuditEvent`, Log-Schlüssel `credential/verified-below-policy-minimum`) und wird über `needsRehash` (`PARAMETERS_OUTDATED`) beim nächsten Login neu berechnet. Obergrenzen und Strukturregeln bleiben harte Abweisungen. `rejectBelowMinimumOnVerify(true)` stellt die strenge Prüfung wieder her. Eine Policy, deren Defaults des bevorzugten Algorithmus außerhalb der eigenen Grenzen liegen, wird beim Aufbau abgewiesen. Von V00.75.20 bis V00.84.20 scheiterten solche Hashes (etwa scrypt mit dem früheren Default `N = 2^15`) als falsches Passwort; die mit R044 zugesagte Migration fand nicht statt |
| `PasswordHashPolicy.rejectNewerPolicyVersions()` / `NewerPolicyVersionException` / `InternalAuditEventType.VERIFICATION_FAILED_NEWER_POLICY_VERSION` (seit **V00.84.30** — ⚠️) | core/credential/password/policy | Gespeicherte Hashes einer neueren Policy-Version (SB25, CWE-693/CWE-703): Standardmäßig wird ein Hash mit höherer Version als die aktive Policy weiterhin abgewiesen (`rejectNewerPolicyVersions` ist `true`, wie bis V00.84.20), nicht neu berechnet und erscheint jetzt intern als `VERIFICATION_FAILED_NEWER_POLICY_VERSION` mit WARN-Zeile `credential/verification-system-failure` (beide Versionsnummern), öffentlich weiterhin als `INVALID_CREDENTIALS`. Bis V00.84.20 wurde ein solcher Hash ohne Log-Eintrag als `VERIFICATION_FAILED_INVALID_PARAMETERS` abgewiesen, ununterscheidbar von einem falschen Passwort. Wer eine Versionserhöhung zurücknehmen oder rollierend ausrollen muss, setzt auf den Knoten mit der älteren Policy ausdrücklich `rejectNewerPolicyVersions(false)`: Dann wird ein neuerer Hash verifiziert, wenn Algorithmus und Parameter die aktiven Grenzen einhalten, und die zwischenzeitlich neu gehashten Konten bleiben nach einem Zurücksetzen erreichbar (zweistufiges Ausrollen, siehe `docs/security/credentials/playbooks/algorithm-compromise.md`). Mit `false` weist `rejectPolicyVersion(n)` eine einzelne Version ab |
| `BouncyCastleHashingServices.modern(PepperService)` / `modern(policy, limiter, pepper)` | crypto-bc | Argon2id mit Pepper. Der DX-Bootstrap setzt `.pepper(p)` in die Pipeline von `.modern()` oder `.pbkdf2Defaults()` ein und listet ihn in `JCustosRuntime.services()`; bestehende Hashes ohne Pepper melden `PEPPER_KEY_ROTATED` und werden beim nächsten Login neu kodiert. Neben `.hashing(instance)` bleibt `dx/credential-pepper-recorded-not-wired` |
| `LocalBlocklistCompromisedPasswordChecker.fromFile(path)` / `.fromLines(stream)` | core/credential/compromised | Lokale Blocklist aus einer Datei: strikt UTF-8, ein Passwort pro Zeile, Leerzeilen und `#`-Kommentare übersprungen, Grenzen `MAX_FILE_BYTES` (64 MiB), `MAX_ENTRIES` (2 000 000), `MAX_LINE_LENGTH` (256); eine Liste jenseits einer Grenze wird als Ganzes abgelehnt, die Meldung nennt nie eine Zeile. Verglichen wird in `PasswordNormalizer.comparisonForm` (NFKC, dann Kleinschreibung unter `Locale.ROOT`), danach wird umgebender Leerraum entfernt – seit **V00.87** auch beim geprüften Passwort, sodass `"password "` bei gelistetem `password` als gelistet gilt (SL041). Seit **V00.87** (SL042, CWE-636/CWE-778) wird eine Liste ohne Einträge mit `blocklist/empty` abgelehnt, jedes Laden meldet `blocklist/loaded` auf INFO (nur Zähler), `size()` ist öffentlich; `\#` am Zeilenanfang steht für ein Passwort, das mit `#` beginnt, und `fromFile(path, BlocklistLoadOptions)` / `fromLines(stream, BlocklistLoadOptions)` laden mit `rawLines()` ohne Kommentarbehandlung bzw. mit `allowEmpty()` eine bewusst leere Liste. jCustos liefert keine Liste mit (JS-SEC-164, CWE-521) |
| `CompositeCompromisedPasswordChecker.of(CheckFailurePolicy, ...)` | core/credential/compromised | Fragt seine Prüfer der Reihe nach (etwa lokale Liste, dann `HaveIBeenPwnedCompromisedPasswordChecker`) und liefert den ersten Treffer; ein ausgefallener Prüfer zählt unter `ALLOW`/`WARN` als unauffällig und wird unter `BLOCK` als `CheckFailed` zurückgegeben; seit **V00.87** (SL034) meldet auch `ALLOW` den Ausfall auf WARN (`credential/compromised-check-failed`, höchstens einmal je Minute mit Zähler) |
| `HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(endpoint, timeout)` / `usingJdkHttpClient(endpoint, timeout, minEntries)` (seit **V00.85** — ⚠️) | credentials-hibp | Range-API-Prüfer (k-Anonymität, `Add-Padding: true`). Seit **V00.85** (SB70, CWE-636/CWE-754) ergibt nur eine wohlgeformte Range-Antwort ein Urteil: Status `200`, `Content-Type` `text/plain` oder fehlend, jede nicht leere Zeile exakt `SUFFIX:COUNT` (35 Hex-Zeichen, 1 bis 19 Ziffern, `\n` oder `\r\n`), der ganze Rumpf geprüft, auch nach dem Treffer, und mindestens `DEFAULT_MIN_RANGE_ENTRIES` (100) Einträge. Ein anderer 2xx-Status, eine HTML-Sperrseite, ein JSON-Fehlerdokument, eine fremde Zeile, ein nicht numerischer oder übergroßer Zähler oder zu wenige Einträge ergeben `CheckFailed(MALFORMED_RESPONSE)` mit WARN `hibp/malformed-range-response` (ohne Rumpf und Präfix), unter `CheckFailurePolicy.BLOCK` also `UNAVAILABLE` statt `ACCEPTED`. Bis V00.84.30 ergab jeder nicht leere 2xx-Rumpf ohne den Suffix `Clean`. Ein Spiegel ohne Padding wird mit `usingJdkHttpClient(endpoint, timeout, 1)` verdrahtet. Seit **V00.87** (SL038) muss der Endpunkt absolut sein, einen Host nennen und darf weder Benutzerangabe noch Query noch Fragment tragen (sonst `IllegalArgumentException` `hibp/endpoint-shape`); ein fehlender abschließender `/` wird ergänzt, die Anfrage-URI entsteht durch Anhängen des Präfixes statt per `URI.resolve`. Seit **V00.87** (SL034) protokolliert der Prüfer auch Nicht-2xx-Status (`hibp/range-status`), `429` (`hibp/range-rate-limited`), Transportfehler (`hibp/range-unreachable`) und unerwartete Ausnahmen (`hibp/range-check-failed`) auf WARN, je Art höchstens einmal je Minute |
| `CompromisedPasswordScreen` | core/credential/compromised | Der Prüfschritt, den `PasswordChangeService` und `credential.reset.PasswordResetService` nach `withCompromisedPasswordCheck(checker, policy)` ausführen — nach der Strukturprüfung, vor dem ersten KDF-Lauf; öffentlich für Adapter, die Passwörter an anderer Stelle setzen. Ein gelistetes Passwort ergibt beim Ändern `NewPasswordRejected(PasswordInputViolation.COMPROMISED)`, beim Reset `Failed`, ohne den Token zu verbrauchen; eine nicht durchführbare Prüfung folgt `CompromisedPasswordPolicy.onFailure()`. Seit **V00.87** (SL034) ergibt eine Prüfung ohne Urteil, die die Richtlinie passieren lässt, `Outcome.ACCEPTED_UNCHECKED` statt `ACCEPTED`; `assess(password)` liefert zusätzlich den Grund, und beide Passwortdienste veröffentlichen das Audit-Ereignis `CompromisedPasswordCheckFailed`. Beim Aufbau warnt der Schritt bei `checkOnLogin = true` (`credential/compromised-check-on-login-not-supported`; der Schalter ist wirkungslos und seit **V00.87** zur Entfernung vorgesehen, SL035) und bei einer leeren lokalen Blocklist (`credential/compromised-blocklist-empty`, SL042) |
| `PasswordInputViolation.COMPROMISED` | core/credential/input | Neue Konstante; ein erschöpfendes `switch` braucht einen weiteren Zweig |
| `PasswordInputViolation.SAME_AS_CURRENT` (seit **V00.84.30** — ⚠️) | core/credential/input | Neues Passwort gleich dem gespeicherten (SB22, CWE-620). `PasswordChangeService` vergleicht nach der erfolgreichen Prüfung des aktuellen Passworts beide Klartexte in konstanter Zeit, ohne weiteren KDF-Lauf, und antwortet `NewPasswordRejected(SAME_AS_CURRENT)`; nichts wird geschrieben, `MUST_CHANGE` bleibt. `credential.reset.PasswordResetService.consume` prüft das neue Passwort vor dem Claim gegen den gespeicherten Hash (ein KDF-Lauf, nur für einen gültigen Link) und antwortet `Failed`, der Link bleibt nutzbar; nach `MAX_SAME_SECRET_REFUSALS` (5) Ablehnungen wird er wie abgelaufen entwertet (Zähler je Dienstinstanz, nicht über Neustart und Knoten hinweg). Bis V00.84.20 hob ein Reset mit dem geleakten Passwort `COMPROMISED` samt Rotationsnachweis auf, ein Wechsel auf das Initialpasswort `MUST_CHANGE`. Ein erschöpfendes `switch` braucht einen weiteren Zweig |
| `ResetTokenStore.replaceOpenTokens(record)` + `ResetTokenCapacityExceeded` (seit **V00.85** — ⚠️) | core/credential/reset | Atomares Ausstellen eines Reset-Links (NB04, CWE-362, CWE-640): `credential.reset.PasswordResetService.issue` entwertet die offenen Links des Kontos und speichert den neuen in **einem** Store-Aufruf. Bisher waren das zwei Schritte ohne gemeinsame Sperre; nebenläufig zugelassene Anforderungen für dasselbe Konto ließen dann mehrere Links offen, und ein abgefangener älterer Link blieb trotz eines neueren einlösbar (JS-SEC-074). `InMemoryResetTokenStore` führt Kapazitätsprüfung, Entwertung und Speichern unter seiner Sperre aus: Ein voller Speicher lehnt ein Konto ohne offenen Link ab, ohne etwas zu entwerten, und lässt ein Konto mit offenem Link diesen ersetzen. `issue` antwortet dann `Blocked` und auditiert `PasswordResetRejected` mit dem Grund `CAPACITY_EXCEEDED` (Entscheidung NB04-1, CWE-203): Der Aufrufer erhält dieselbe Antwort wie bei jeder anderen Ablehnung. Bis V00.85.00 warf `issue` eine `IllegalStateException` mit dem Code `credential/reset-token-store-capacity-exceeded`, die Adapter meist als Serverfehler beantworteten. Die Default-Implementierung für eigene Stores ist nicht atomar: Sie speichert zuerst und entwertet danach, sodass höchstens ein Link offen bleibt (im ungünstigen Fall keiner). Eigene Stores sollten die Methode überschreiben; Vertrag: `ResetTokenStoreContract` im persistence-testkit |

### Rollenmodell (optional)

| SPI | Modul | Default | Zweck |
|---|---|---|---|
| `RolePermissionMapping` | core | `StaticRolePermissionMapping` | Role → Permissions-Mapping |
| `PermissionCatalog` ⚠️ | core | — | Permission-Inventory für Discovery-UIs |
| `RoleHierarchy` | core | `NoopRoleHierarchy` / `StaticRoleHierarchy` | Role-Inheritance; honoured von `RequiresRoleEvaluator` + `RolePermissionResolver` |
| `SubjectIdResolver<U>` ⚠️ | core | — (anwendungsdefiniert) | Phase 4c-Followup: Typed-User → `SubjectId` (+ optional `TenantId`) — Vaadin-Auto-Capture aktiviert sich erst mit registrierter Impl. `tenantFor` liefert ohne Überschreiben (etwa als Lambda) `TenantId.DEFAULT`; Mehrmandanten-Anwendungen überschreiben es, denn `JCustosPolicies.sameTenant(..)` verweigert `DEFAULT` seit **V00.85.00** (SB69) |

### REST-Adapter

| SPI | Modul | Zweck |
|---|---|---|
| `RestSubjectResolver` | rest | Request → `Optional<JCustosSubject>` + `SessionMetadata` + (Phase 4c) optionaler `RestJCustosVersionContext`; seit **V00.84** Default-Methode `resolveSessionId(request)` — liefert sie eine Session-ID, prüfen die REST-Filter den `SessionStore`-Datensatz auf Widerruf (JS-SEC-131). Die drei Sitzungsmethoden liefern standardmäßig keine Daten, und ein Lambda kann sie nicht überschreiben; seit **V00.84.30** (SB60) meldet `RestSecurity.bootstrap()` eine fehlende Methode bei passender `.sessions(...)`-Konfiguration (`rest/session-lifetime-inert`, `rest/security-version-inert`, `rest/session-revocation-inert`), seit **V00.87.00** (SC015) `rest/session-lifetime-inert` auch ohne `.sessions(...)`. Seit **V00.87.00** (SC014) beschränkt `RestAuthorizationFilter` die gelieferten Rollen und Berechtigungen um die bei `.securityKeys(...)` zurückgehaltenen; `resolveSubject` läuft im Anfragebereich von `RestAuthenticationAssurance.withRequest` |

### Persistence-Stores (Phase 2 — alle 11 ⚠️ `@ExperimentalJCustosApi`)

Jeder Store hat ein `InMemory*Store`-Default in `jCustos-core` und
eine Eclipse-Store-Referenz-Impl in `jCustos-persistence-eclipsestore`,
beide verifiziert über `jCustos-persistence-testkit`-Contract-Tests.

| Store | Modul / Package | Record / Key | Zweck |
|---|---|---|---|
| `AuditEventStore` | core/audit | `AuditEnvelope` | Persistente Audit-Events; Query-API. Seit **V00.84** (JS-SEC-066) trägt `AuditEnvelope` die vierte Komponente `correlationId` (der Drei-Argument-Konstruktor bleibt, Record-Patterns mit drei Komponenten kompilieren nicht mehr); neue Methode `append(TenantId, AuditEvent, String correlationId)` — ihr Default verwirft die ID, ein eigener Store muss sie überschreiben (`AuditEventStoreContract` prüft das). In-Memory- und Eclipse-Store-Store speichern die ID; ältere Envelopes laden ohne |
| `SessionStore` | core/session | `SessionRecord` keyed on `SessionId` | Persistente Sessions + `findAll()` für Admin-Views; seit **V00.84** (JS-SEC-131) liest die Widerrufsprüfung (`VaadinSessionRevocation`, `RestSessionRevocation`) den Datensatz pro Request — `REVOKED` oder ein gesehener und danach entfernter Datensatz beendet die Session, `EXPIRED` allein nicht; Datensätze unter `SessionRef.of(id)` statt der Live-ID ablegen (JS-SEC-117). Seit **V00.85.00** (SB89, CWE-613) legt die SPI fest, was ein begrenzter Store an seiner Grenze tun muss: zuerst weicht ein `EXPIRED`-Datensatz, dann der älteste `ACTIVE`-Datensatz; ein `REVOKED`-Datensatz innerhalb seiner Aufbewahrungsfrist bleibt, und ein Store voller Widerrufe lehnt die neue Sitzung mit einer Exception ab. `SessionStoreContract` prüft das über den neuen Hook `newBoundedStore(int)`; `InMemorySessionStore` ist unbegrenzt, der Eclipse-Store-Adapter besteht die Prüfung. Seit **V00.87.00** (SC019, CWE-639) liefert `findByTenant(TenantId)` die Datensätze eines Mandanten (Standard: Filter über `findAll()`; `InMemorySessionStore`, `SweepingSessionStore` und der Eclipse-Store-Adapter überschreiben sie, der Vertragsfall `findByTenantReturnsOnlyThatTenant` prüft sie); `findAll()` beachtet keine Mandantengrenze; seit **V00.87.00** vergleicht `SweepingSessionStore` die Aufbewahrung ohne Überlauf (SL058, eine Aufbewahrung wie `ChronoUnit.FOREVER` behält terminale Datensätze dauerhaft), verankert in `save` einen soeben terminal gewordenen Datensatz am aktuellen Zeitpunkt und warnt bei einer Aufbewahrung unterhalb der absoluten Lebensdauer (`sessions/terminal-retention-below-lifetime`); Widerrufe per Status laufen über `SessionRecord.revokedAt(Instant)` (SL059) |
| `LoginAttemptStore` | core/bruteforce | `LoginAttemptKey(tenant, userId, ip)` | Brute-Force-Versuche, store-backed flacher Lockout; seit **V00.84** vier atomare Versuchs-Operationen als `default`-Methoden, der In-Memory-Store ist hart begrenzt und verdrängt keinen gesperrten Schlüssel (JS-SEC-122, JS-SEC-123). Neben dem Tupel-Schlüssel (Benutzername, Adresse) speichert der Store seit **V00.84** die reservierten Schlüssel `LoginAttemptKey.forAccount(...)` (Konto über alle Adressen, JS-SEC-166) und `forAddress(...)` (Adresslimit, JS-SEC-062); der In-Memory-Store und der Eclipse-Store-Adapter führen die Grenzwerte von Konto- und Adressschlüsseln getrennt. `LoginAttemptStoreContract` prüft zwei Knoten auf einem Store (`secondNodeStore(store)`). Seit **V00.84.30** (SB07) zwei weitere `default`-Methoden für das Entsperren durch Betreiber: `resetAccount(tenant, name, now)` (Default: nur der Kontoschlüssel; In-Memory-Store und Eclipse-Store-Adapter entfernen auch alle Tupelschlüssel des Kontos und behalten laufende Reservierungen) und `lockedKeys(now, limit, accountLimits, addressLimits)` (Default: leer; die Grenzwerte der aufrufenden Policy übernimmt der Store wie beim ersten atomaren Vorgang, sodass der Eclipse-Store-Adapter die nach einem Neustart erhaltenen Sperren sofort auflistet); `reset(key)` ist ausdrücklich auch für das Entsperren freigegeben. `AtomicLoginAttemptStoreContract` prüft beide; ein eigener atomarer Store, der den Vertrag ausführt, muss sie überschreiben. Seit **V00.85.00** (SB89, CWE-307, CWE-770) erklärt jede Bindung von `LoginAttemptStoreContract` über `newBoundedStore(int)` die Grenze ihres Stores (`Optional.empty()` für einen unbegrenzten Store); `AtomicLoginAttemptStoreContract` prüft damit, dass eine aktive Sperre (Tupel-, Konto- und Adressschlüssel) ein Besprühen mit neuen Schlüsseln an der Grenze übersteht, dass dabei jeder neue Schlüssel zugelassen wird, weil ungesperrte Zähler Platz machen, dass ein Store voller Sperren einen neuen Schlüssel ablehnt und nichts für ihn speichert und dass jede Sperre pünktlich endet. Ein Store mit FIFO- oder LRU-Verdrängung besteht diese Prüfung nicht mehr, ebenso wenig ein Store, der im vollen Zustand jeden neuen Schlüssel ablehnt, obwohl er einen ungesperrten Zähler verdrängen könnte |
| `RoleAssignmentStore` | core/authorization/api/roles | `RoleAssignmentKey(tenant, subjectId)` → `Set<RoleName>` | Persistente Rollen-Zuordnungen |
| `BootstrapStateStore` | core/bootstrap | `BootstrapState` per Tenant | "Ist das System bootstrapped?" — idempotent |
| `RememberMeTokenStore` | core/authentication | `RememberMeTokenRecord` (hash-only) | Persistent-Login-Tokens; seit **V00.84** `markRotated`/`findRotated` als Spur getauschter Tokens für die Replay-Erkennung — beide mitgelieferten Stores führen sie (JS-SEC-128) |
| ~~`PasswordResetTokenStore`~~ | core/accountlifecycle | entfernt in **V00.86** (RF08-D3, mit `InMemoryPasswordResetTokenStore`); `PasswordResetTokenRecord` bleibt als Antworttyp des Dienstes | Passwort-Reset-Flow läuft über `SingleUseTokenStore<BasicSingleUseToken>` (Zweck `password-reset-subject`) |
| ~~`EmailVerificationTokenStore`~~ | core/accountlifecycle | entfernt in **V00.86** (RF08-D3, mit `InMemoryEmailVerificationTokenStore`); `EmailVerificationTokenRecord` bleibt als Antworttyp des Dienstes | Email-Verifikations-Flow läuft über `SingleUseTokenStore<EmailVerificationToken>` (Zweck `email-verification`) |
| `ApiKeyStore` | core/authentication | `ApiKeyRecord` (hash-only, mit Scopes) | Long-Lived API-Keys; seit **V00.85** (SB87, CWE-362/CWE-613) verlangt die SPI ausdrücklich, dass `markUsed` nur `lastUsedAt` ändert und gegenüber `revoke` atomar ist – ein Read-Modify-Write des ganzen Datensatzes ohne Sperre oder Versionsprüfung überschreibt sonst einen gleichzeitigen Widerruf, und der widerrufene Schlüssel meldet sich wieder an. `ApiKeyStoreContract` prüft das sequenziell und nebenläufig (200 Runden, acht Threads mit `markUsed`, ein `revoke`); beide mitgelieferten Stores bestehen. Ein eigener Store, der den ganzen Datensatz zurückschreibt, schlägt mit dem neuen Testkit fehl; Abhilfe: Spalten-Update (`UPDATE … SET last_used_at = ? WHERE key_hash = ?`), gemeinsame Sperre mit `revoke` oder optimistisches Locking |
| `CredentialStore` ⚠️ (Ergänzung) | core/credential/store | `CredentialRecord` je Benutzername | Kennungen mit Compare-and-Swap-Schreibvorgängen; einzige mitgelieferte Implementierung `InMemoryCredentialStore`, dauerhafte Stores bringt die Anwendung mit. Seit **V00.85** (SB88, CWE-362) hält die SPI fest, dass jede Operation nur ihre eigenen Spalten schreibt (Hash-Operationen: Hash, Version, `updatedAt`, bei `replaceSecretIfCurrent` zusätzlich `secretChangedAt`/`compromisedSince`; Status-Operationen: Status, Version, `updatedAt`, `compromisedSince`) und alle übrigen auf dem Stand zum Schreibzeitpunkt lässt. `CredentialStoreContract` lässt dazu einen Statuswechsel auf `COMPROMISED` gegen einen Rehash bzw. ein neues Geheimnis laufen (je 200 Runden) und prüft jede CAS-Operation mit 16 Threads auf genau einen Gewinner. Ein Store, der atomar vergleicht, aber ein vorher gelesenes Zeilenabbild zurückschreibt (`UPDATE … SET <alle Spalten> WHERE username = ? AND encoded_hash = ?`, ORM-`merge` ohne `@Version`), bestand den Contract bisher und nahm einen gleichzeitigen Status `COMPROMISED` samt Kompromittierungsmarke still zurück; mit dem neuen Testkit schlägt er fehl. Abhilfe: Versionsprüfung (`WHERE version = ?`, `@Version`) oder Spalten-Updates. Seit **V00.87** (SL044, CWE-367) schreiben Passwortwechsel und Rücksetzung das neue Geheimnis über `replaceSecretIfUnchanged` mit dem ganzen beurteilten Datensatz als Zeugen (Version eingeschlossen); ein zwischenzeitlicher Statuswechsel (`ACTIVE -> COMPROMISED -> DISABLED`) führt zu `Stale`, statt die Kompromittierungsmarke zu löschen. Eigene Stores mit `recordsSecretRotation() == true` überschreiben die Methode; der Contract prüft es |
| `RefreshTokenStore` | core/authentication | `RefreshTokenRecord` (hash-only, rotating mit `markReplaced`) | Rotating Refresh-Tokens mit Replay-Defense; seit **V00.84** atomares `rotate(oldHash, successor, now)` und eine „invalid before“-Marke nach `revokeAll` (JS-SEC-129); seit **V00.84.30** (SB05, CWE-770) ist `InMemoryRefreshTokenStore` begrenzt: Standard `CapacityBound.DEFAULT_MAX_ENTRIES` (100 000 Datensätze), eigene Grenze über `new InMemoryRefreshTokenStore(maxEntries)`; an der Grenze werden zuerst abgelaufene Datensätze verdrängt, danach der zuerst gespeicherte; jedes neue Speichern entfernt zudem bis zu acht abgelaufene Datensätze. Warnungen `authentication/refresh-token-store-capacity` und `authentication/refresh-token-replay-anchor-evicted` (ein rotierter, nicht abgelaufener Datensatz wurde verdrängt; ein Replay dieses Tokens wird dann als unbekannt abgelehnt) |
| `RefreshTokenFamilyStore` ⚠️ (Ergänzung) | core/oauth2/api | `InMemoryRefreshTokenFamilyStore` (jCustos-oauth2) | Seit **V00.84.10** (Exit-Review R9, CWE-841) seiteneffektfreies `classify(familyId, presentedHash)` → `PresentedHash` `CURRENT`/`PREVIOUSLY_ISSUED`/`UNKNOWN`/`UNDETERMINED`; ein Store merkt sich mindestens `ISSUED_HASH_HISTORY` (16) ausgegebene Hashes je Familie, auch über einen Neustart. Default `UNDETERMINED`, `detectReuse`/`consumeAndRotate` unverändert. Seit **V00.84.20** (SB50): Hat eine Familie mehr Hashes wegrotiert, als die Historie fasst, ist ein Hash außerhalb der Historie `UNDETERMINED`, nie `UNKNOWN` — sonst könnte ein Dieb die Kopie des Opfers durch wiederholtes Rotieren aus der Reuse-Erkennung drängen. Vertragstest `RefreshTokenFamilyStoreContract` (persistence-testkit) mit `reopen`-Hook für dauerhafte Stores, seit V00.84.20 mit den Grenzfällen 15/16/17 und 40 Rotationen. Seit **V00.85.00** (SB90, CWE-613, CWE-636): Ein Widerruf (Wiederverwendung oder `revokeFamily`) gehört so dauerhaft in den Store wie der aktuelle Hash und übersteht einen Neustart; eine nie erfasste Familie beantworten `detectReuse`/`consumeAndRotate` mit `REUSE_DETECTED` und legen sie nicht an; `recordIssued` auf eine widerrufene Id startet die Familie neu, ohne einen alten Hash wiederzubeleben (Entscheidung `648a5427` offen, Option a umgesetzt). Der Contract prüft das mit `revocationSurvivesARestart`, `unknownFamilyIsRefused` und `recordIssuedAfterRevocationStartsAfresh`; jede Bindung muss `reopen` (dauerhafter Store) oder `processScoped()` (Store im Prozess) überschreiben, sonst schlagen die Neustart-Tests mit einer Meldung fehl, die beide Hooks nennt. Eine dateibasierte Referenzbindung lässt den Neustart-Pfad im Repository tatsächlich laufen |
| `RateLimitStore` | core/ratelimiting | Events unter `RateLimitKey(tenant, scope)` | Event-basierter Sliding-Window-Counter; seit **V00.84** prüft und zählt `tryAdmit(key, at, since, limit)` in einem Schritt (CWE-367) — atomar im In-Memory- und im Eclipse-Store-Store, Events mit gleichem Zeitpunkt zählen einzeln, es werden genau `limit` Anfragen zugelassen (JS-SEC-078, JS-SEC-118). Beide Stores sind begrenzt, verdrängen den am längsten nicht benutzten Schlüssel und halten höchstens 10 000 Events pro Schlüssel (`InMemoryRateLimitStore.DEFAULT_MAX_EVENTS_PER_KEY`; an der Grenze lehnt `tryAdmit` ab); `maxEventsPerKey()` nennt die Grenze, und `InMemoryRateLimitPolicy` lehnt ein höheres Limit beim Bau ab. Ebenfalls seit **V00.84** (JS-SEC-165): `Admission` trägt `oldestInWindow` (`Optional<Instant>`) für ein korrektes `retryAfter`, und die Default-Methoden `blockedUntil(key)` / `block(key, until)` halten die Sperren einer `RateLimitEscalation` — beide mitgelieferten Stores atomar, der Eclipse-Store-Store über einen Neustart hinweg; die Defaults werfen `UnsupportedOperationException`. `RateLimitStoreContract` prüft ältestes Event, Sperren und zwei Knoten auf einem Store (`reportsOldestInWindow()`, `keepsBlocks()` als Opt-out). Seit **V00.84.30** (SB10, CWE-799): Ein Bucket gehört genau einem Fenster, weil `tryAdmit` die Events vor `since` entfernt; die Default-Methode `purgeOlderThan(scopePrefix, cutoff)` bereinigt nur die Schlüssel eines Scope-Präfixes (beide mitgelieferten Stores; der Default bereinigt wie bisher alle Schlüssel), und beide Stores protokollieren einmal je Bucket die Warnung `ratelimit/bucket-shared-by-windows` (Mandant und SHA-256-Fingerabdruck des Scopes, `RateLimitWindowSharing`, ⚠️), wenn ein schmaleres Fenster auf einen Bucket trifft, den ein breiteres genutzt hat. Alle Adapter aus `EclipseStoreJCustosStorage.rateLimitStore()` arbeiten auf derselben Tabelle. Der Contract prüft zwei Policies mit unterschiedlichen Fenstern auf einem Store (`purgesByScopePrefix()` als Opt-out; ein Fremd-Store, der den Contract ausführt und den SPI-Default von `purgeOlderThan(String, Instant)` erbt, überschreibt diese Methode oder `purgesByScopePrefix()`) und die Warnung samt Fingerabdruck (`reportsWindowSharing()` als Opt-in, gesetzt für beide mitgelieferten Stores). Seit **V00.85.00** (SB85, CWE-770, CWE-407): Der Eclipse-Store-Store legt die Events eines Schlüssels in Chunks zu 64 ab; eine Zulassung schreibt einen Chunk und die wenigen Felder des Buckets statt aller Events des Schlüssels – das Füllen eines Fensters von 10 000 Events schreibt rund 4 MB statt rund 400 MB, jede weitere Zulassung im vollen Fenster rund 0,5 kB statt rund 80 kB. Buckets aus Speicherständen bis 00.84.x werden beim Öffnen einmalig umgewandelt (Logzeile `persistence/rate-limit-layout-migrated`); danach kann kein Release vor 00.85.00 sie lesen, vorher daher eine Sicherung anlegen. Ebenfalls seit **V00.85.00** (SB89): Der Default von `RateLimitStoreContract.newBoundedStore(int)` überspringt den Kapazitätstest nicht mehr stillschweigend, sondern lässt ihn mit einer Meldung fehlschlagen, die die Bindung auffordert, ihre Grenze zu erklären; ein unbegrenzter Store liefert `Optional.empty()` (Test übersprungen mit „store declared unbounded via newBoundedStore(int)“) |

### JCustosVersion / Drift Detection (Phase 4 — ⚠️)

| SPI / Klasse | Modul | Default | Zweck |
|---|---|---|---|
| `JCustosVersionStore` | core/session | `InMemoryJCustosVersionStore` + Eclipse-Store-Impl | Monotonic counter pro `(TenantId, SubjectId)`; `current` / `increment` / `reset` |
| `JCustosVersionCheck` | core/session | — (pure helper) | Vergleicht Session-Snapshot vs. Store-Current → `JCustosVersionStatus(Current \| Drifted)` |
| `JCustosVersionEnforcer` | core/session | — (pure helper) | Adapter-neutral; emittiert `SessionStale`-Audit; `EnforcementOutcome(Continue \| SessionStale)` |
| `JCustosVersionChangeListener` | core/session | — | **V00.84** (R8, JS-SEC-167, CWE-613): `onChange(JCustosVersionKey, JCustosVersion)` — Benachrichtigung über eine Versionsänderung |
| `ObservableJCustosVersionStore` | core/session | — (Opt-in-Dekorator) | **V00.84** (R8, JS-SEC-167): speichert über den umhüllten Store und benachrichtigt danach seine Listener (`addListener`/`removeListener`) auf dem aufrufenden Thread — nach `increment` mit der neuen Version, nach `reset` mit `INITIAL`. Eine vom Store abgelehnte Änderung wird nicht gemeldet; ein werfender Listener wird geloggt, die Änderung bleibt bestehen. Knotenlokal: andere Knoten am selben Store bemerken die Änderung erst bei ihrem nächsten Request. Registrierung: `.sessions(s -> s.securityVersion(new ObservableJCustosVersionStore(store)))`, Versionen nur noch über diese Instanz ändern; Vaadin-Gegenstück `VaadinJCustosVersionChangeBridge` (§ 8) |

### Account Lifecycle / Notifications (Phase 7 — ⚠️)

| SPI / Klasse | Modul | Default | Zweck |
|---|---|---|---|
| `JCustosNotificationSender` | core/accountlifecycle | `LoggingNotificationSender` | Dispatcher für Reset/Verify-Benachrichtigungen; Apps verdrahten Mail/SMS-Transports. `LoggingNotificationSender` und `JCustosNotification.toString()` geben seit **V00.87** (SL040, CWE-532) nur die Werte von `email` und `expiresAt` aus und maskieren alle übrigen Attribute (`isDisplayableAttribute`) |
| `JCustosNotification` (record) + `Kind` (enum, 4 Werte) | core/accountlifecycle | — | `PASSWORD_RESET_REQUESTED` / `PASSWORD_RESET_COMPLETED` / `EMAIL_VERIFICATION_REQUESTED` / `EMAIL_VERIFIED` |
| `PasswordResetService` | core/accountlifecycle | — | `request(SubjectId, ttl)` / `validate(plain)` / `consume(plain)` (single-use, hash-only); seit **V00.84** entwertet `request` alle Vorgänger und `consume` alle Geschwister des Subjekts — nur der neueste Link gilt (JS-SEC-074, CWE-640); seit **V00.84.30** Drosselungsnaht `withAbuseDetection(...)` (`RESET_REQUEST`, vor jedem Speicherzugriff) und Überladung `request(SubjectId, ttl, clientAddress)` mit `Result<IssuedToken, TokenRequestRefusal>` (`Throttled`, `CapacityExceeded`): eine abgewiesene Anforderung lässt den offenen Link gültig (SB17, CWE-799). Der Adapter löst die `SubjectId` aus einem existierenden Konto auf und antwortet in allen Fällen gleich; bevorzugt für „Passwort vergessen“ bleibt `credential.reset.PasswordResetService` |
| `EmailVerificationService` | core/accountlifecycle | — | Wie PasswordReset, plus Email-Adresse am Record; Geschwister-Entwertung seit **V00.84** (JS-SEC-074); Drosselungsnaht und `request(SubjectId, email, ttl, clientAddress)` seit **V00.84.30** mit eigenem Budget `AbuseAttemptType.VERIFICATION_REQUEST` (SB17) |

### API-Keys / Tokens (Phase 7b — ⚠️)

| Klasse | Modul | Zweck |
|---|---|---|
| `ApiKeyAuthenticationService` | core/authentication | Hash-only Lookup, Lifecycle-Verdict (`Unknown` / `ForeignTenant` / `Revoked` / `Expired`); markiert `lastUsedAt`; emittiert `ApiKeyUsed`/`ApiKeyDenied`. Seit **V00.87.00** (SC007, CWE-613, CWE-285) prüft `withSignInGate(new CredentialStatusSignInGate(store))` bei jeder Verwendung das Konto: ein deaktiviertes, gesperrtes oder kompromittiertes Konto (auch `MUST_CHANGE`/`RESET_PENDING`, bis es wieder aktiv ist) erhält `ApiKeyDenied` mit Grund `AccountInactive`, ohne dass der Schlüssel widerrufen wird; ist der Credential-Store nicht lesbar, wird der Schlüssel ohne diesen Audit-Eintrag abgewiesen (RF04). `checksAccountState()` meldet die Verdrahtung; der DX-Bootstrap warnt ohne Gate (`dx/api-keys-without-account-check`). `RevokingCredentialChangeListener.Builder.apiKeys(apiKeyStore)` widerruft die Schlüssel des Kontos bei `DISABLED`, `LOCKED`, `COMPROMISED` (`apiKeys(store, causes)` für weitere Ursachen) |
| `TokenService` | core/authentication | `issue(subject)` / `rotate(refresh)` / `revoke(refresh)` über `RefreshTokenStore`; chain-link via `markReplaced` mit Replay-Defense; emittiert `TokenRotated` auf erfolgreicher Rotation; seit **V00.84** (JS-SEC-071, CWE-367/CWE-294) atomarer Claim **vor** dem Ausstellen (zwei nebenläufige Rotationen → genau ein Paar), Replay eines verbrauchten Tokens sperrt die Token-Familie und auditiert `CredentialVerificationFailed(REFRESH_TOKEN_REPLAY)`; Claim und Nachfolger laufen seit JS-SEC-129 in einem Schritt über `RefreshTokenStore.rotate`, ein Logout oder `revokeAll` während der Rotation geht nicht mehr verloren; seit **V00.84.30** (SB08, CWE-613/CWE-285) prüft der Dienst mit `withSignInGate(gate)` vor `issue` und `rotate` das Konto: Ein abgelehntes Subjekt erhält kein Paar (`issue` wirft `authentication/account-inactive`), seine Refresh-Tokens werden widerrufen und `CredentialVerificationFailed(REFRESH_TOKEN_ACCOUNT_INACTIVE)` auditiert; kann das Gate nicht entscheiden (RF04), bleibt `rotate` leer, ohne zu widerrufen oder zu auditieren. **Ohne Gate prüft der Dienst das Konto nicht** — der Aufrufer prüft den Kontostatus selbst; die DX-Diagnose meldet das als `dx/refresh-tokens-without-account-check`; seit **V00.84.30** (SB09, CWE-613/CWE-754) bricht der Familien-Widerruf nach einem Replay oder einer Abmeldung mit einem rotierten Token nicht mehr nach 10 000 Gliedern still ab: Lässt sich die Kette nicht bis zum Ende ablaufen (länger als diese Grenze, zyklisch oder mit fehlendem Nachfolger), widerruft der Dienst **alle Refresh-Tokens des Subjekts** mit „invalid before“-Marke, protokolliert `authentication/refresh-token-family-walk-incomplete` und auditiert `CredentialVerificationFailed(REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE)`; seit **V00.87** (SC016, CWE-613/CWE-367) stellt `issue(subject, authenticatedAt)` das Paar für den Zeitpunkt der Authentisierung aus: Der Datensatz trägt `authenticatedAt` als `createdAt` (ein Zeitpunkt in der Zukunft wird auf die Uhr begrenzt), die Laufzeiten zählen ab Ausgabe; liegt die Authentisierung vor einem `revokeAll`, gibt es kein Paar (`authentication/refresh-token-superseded`). Die REST-Handler mit zweitem Faktor rufen es mit dem Zeitpunkt des Passwortschritts; `issue(subject)` gilt nur für einstufige Anmeldungen |
| `SubjectSignInGate`, `CredentialStatusSignInGate` | core/authentication, core/credential/lifecycle | Seit **V00.84.30** (SB08). Haken, den `TokenService` und `StoreBackedRememberMeService` vor dem Ausstellen, Annehmen und Rotieren fragen; Standard `SubjectSignInGate.allowAll()` (bisheriges Verhalten). `CredentialStatusSignInGate` liest das Konto aus dem `CredentialStore` und lässt nur zu, was `CredentialLifecycleService.decide` als `Proceed` einstuft; `MUST_CHANGE`, `RESET_PENDING`, `LOCKED`, `DISABLED`, `COMPROMISED`, ein unbekanntes Konto und ein Store-Fehler werden abgelehnt (fail-closed). Seit RF04 unterscheidet `SubjectSignInGate.judge(...)` (`Result<Boolean, String>`) eine Ablehnung von einer nicht entscheidbaren Antwort: Wirft der Store oder die Abbildung, verweigern die Dienste nur die laufende Erneuerung, widerrufen aber keine Tokens und auditieren kein inaktives Konto; `issue` wirft dann `authentication/sign-in-gate-unavailable`. Ein kurzer Ausfall der Kontodatenbank meldet so nicht alle aktiven Benutzer ab. `maySignIn` bleibt fail-closed und wertet den unentscheidbaren Fall als `false`. Abbildung Subjekt → Benutzername über `withSubjectResolver(...)`. Seit **V00.86.00** (S3) fragt auch `SignInPathPolicies` das Gate auf jedem Anmeldeweg außer dem Passwort (Schlüssel, TOTP, Wiederherstellungscode, Einrichtungslink) |

### Rate-Limiting (Phase 7c — ⚠️)

| SPI / Klasse | Modul | Default | Zweck |
|---|---|---|---|
| `RateLimitPolicy` | core/ratelimiting | `InMemoryRateLimitPolicy` (Sliding-Window) | Per-Scope Rate-Limit (getrennt von `LoginAttemptPolicy`); `tryAcquire(RateLimitKey)` → `RateLimitDecision(Allowed \| Throttled \| Blocked)`; `tryAcquire` nutzt seit **V00.84** `RateLimitStore.tryAdmit` und lässt je Fenster genau `limit` Anfragen zu, auch bei parallelen Aufrufen (JS-SEC-078, JS-SEC-118). Seit **V00.84** (JS-SEC-165) ist `Throttled.retryAfter` die Zeit, bis das älteste Event das Fenster verlässt (`oldest + window - now` plus `MIN_RETRY_AFTER`, eine Nanosekunde), statt des ganzen Fensters; ein Store ohne `oldestInWindow` liefert weiter das ganze Fenster. `Blocked` tritt nur mit einer `RateLimitEscalation` auf. Wer nur auf `instanceof Throttled` prüft, lässt ein `Blocked` durch — alles ablehnen, was nicht `Allowed` ist, oder `RestRateLimit.respond` nutzen (§ 9). `.rateLimit(...)` an den DX-Bootstraps bleibt aufgezeichnet, aber nicht verdrahtet (JS-SEC-055). Seit **V00.84.30** (SB10, CWE-799) führt `InMemoryRateLimitPolicy` ihre Buckets im Store unter einem eigenen Namensraum (`storeKey(key)`, `bucketNamespace()`: `#p:` + Limit, Fenster und gegebenenfalls Eskalation, etwa `#p:20/PT1M|ip:…`; mit `withPolicyId(id)` stattdessen `#p:id:<id>|`). Zwei Policies mit unterschiedlichen Fenstern über einem Store und demselben Schlüssel (Burst- und Dauer-Limit) heben sich damit nicht mehr auf – bis dahin entfernte das kürzere Fenster die Events des längeren (im Nachweis 515 statt 100 Zulassungen pro Stunde), halbierte das kürzere Limit und teilte `reset`, Sperren und Drosselungszähler. Policies mit gleicher Konfiguration teilen ihre Buckets weiterhin. Scopes mit dem Präfix `#p:` (`POLICY_SCOPE_PREFIX`) oder `#throttled:` (`THROTTLE_SCOPE_PREFIX`) lehnt `tryAcquire` ab, mit und ohne Eskalation (bis dahin lehnte nur eine eskalierende Policy `#throttled:` ab); Audit-Ereignisse tragen weiter den Scope des Aufrufers; `purgeOldEvents()` bereinigt nur die eigenen Buckets. Migrationshinweis: Code, der den Store direkt mit dem Schlüssel des Aufrufers liest oder zurücksetzt, verwendet `policy.storeKey(key)` bzw. `policy.reset(key)`; bestehende Buckets (Eclipse-Store) werden nach dem Update nicht mehr gefunden, alle Limits und Sperren beginnen einmalig neu |
| `RateLimitEscalation` | core/ratelimiting | — (Opt-in) | **V00.84** (JS-SEC-165, CWE-799): `new RateLimitEscalation(throttleThreshold, escalationWindow, blockDuration)` im Konstruktor von `InMemoryRateLimitPolicy` sperrt einen Schlüssel, der innerhalb von `escalationWindow` `throttleThreshold`-mal gedrosselt wurde, für `blockDuration`. Während der Sperre antwortet die Policy mit `Blocked`, zählt nichts und publiziert `RateLimitExceeded` höchstens einmal pro Sekunde und Schlüssel mit der Zahl der Ablehnungen (RF11); `reset` hebt die Sperre auf. Die Drosselungen zählt derselbe Store unter dem reservierten Scope-Präfix `#throttled:` (`THROTTLE_SCOPE_PREFIX`) über `tryAdmit` – seit **V00.84.30** hinter dem Namensraum der Policy (SB10), die Eskalation ist Teil dieses Namensraums; ein Store ohne `blockedUntil`/`block` wird beim Bau abgelehnt |

### Store-backed Services (Phase 4b — ⚠️)

Alle nutzen die Phase-2 Stores als Backing-Store, sind tenant-scoped
und schlucken Persistence-Fehler im Audit/Notification-Pfad, damit
sie die Security-Flow-Auswertung nie blockieren.

| Service | Modul | Backing-Store |
|---|---|---|
| `StoreBackedJCustosAuditService` | core/audit | `AuditEventStore`; speichert seit **V00.84** die Korrelations-ID des Requests mit dem Envelope (`AuditCorrelation`, JS-SEC-066). `InMemoryAuditEventStore` ist für Tests und Demos gedacht: ohne Argument unbegrenzt (Retention nur über `purgeOlderThan`), seit **V00.85.00** mit `InMemoryAuditEventStore(int maxEntries)` begrenzt — das älteste Envelope wird verdrängt, gezählt (`evictedCount()`) und gedrosselt als `WARN audit/in-memory-store-evicting` gemeldet (SB66) |
| `StoreBackedLoginAttemptPolicy` | core/bruteforce | `LoginAttemptStore` (flacher Lockout); seit **V00.84** Konstruktor mit Audit-Service, `recordFailure` publiziert `LoginFailed`, ein Zähler verfällt nach einem vollen `window()` ohne Fehlversuch (JS-SEC-122, JS-SEC-123), und eine Sperre, die ein Fehlversuch auslöst, wird als `BruteForceLimitReached` auditiert. Seit **V00.84** (JS-SEC-166, CWE-307) zählt die Policy jeden Versuch zusätzlich auf dem Kontoschlüssel `LoginAttemptKey.forAccount(tenant, name)` — ein Konto wird nach `failureThreshold` Fehlversuchen von beliebigen Adressen für `initialLockout` gesperrt – so sperrt auch die In-Memory-Policy seit jeher; einen Schalter dagegen gibt es nicht. Gefragt werden Tupel, Konto und — mit Adresslimit — Adresse in dieser Reihenfolge; eine Ablehnung gibt die bereits gemachten Reservierungen zurück. Jeder Versuch belegt zwei Store-Schlüssel (drei mit Adresslimit). Knoten, die einen Store teilen, wirken als eine Drossel: `docs/security/deployment/cluster.md`. Seit **V00.87.00** (SC008) tragen Tupel- und Kontoschlüssel den Mandanten des Versuchs; eine für `TenantId.DEFAULT` gebaute Policy bedient alle Mandanten (Verwaltung je angefragtem Mandanten), eine für einen anderen Mandanten gebaute lehnt Versuche eines dritten Mandanten ab (fail-closed); der Adressschlüssel bleibt mandantenübergreifend |
| `StoreBackedSubjectSessionRegistry` | core/logout | `SessionStore` + optionaler `JCustosVersionStore` (Phase-4c-Snapshot beim Register); seit **V00.84** bindet `register` eine wiederverwendete Session-ID bei fremdem Subjekt oder nicht-aktivem Status neu statt aufzufrischen (JS-SEC-075); seit **V00.84.30** (SB29, CWE-613) beenden `clearAll` und `unregister` Sitzungen per Status: Der Datensatz bleibt als `REVOKED` erhalten (`lastActivityAt` auf den Aufrufzeitpunkt), ein vorhandener `REVOKED`-Datensatz bleibt unverändert, entfernt wird erst durch den Aufbewahrungslauf von `SweepingSessionStore` (Standard 30 Tage). Damit lehnt jeder Knoten die Sitzung ab, auch einer ohne Gesehen-Speicher (`RestSessionRevocation` mit `requireRecord(false)`), und `register` belebt die Id nicht wieder. Ohne `SweepingSessionStore` wachsen die terminalen Datensätze an |
| `StoreBackedRoleAuthorizationService<U>` | core/authorization/api/roles | `RoleAssignmentStore` (generic über Subject-Type); seit **V00.85.00** (SB69, CWE-1188) ⚠️ **Verhaltensänderung**: Liefert der Mandanten-Resolver des Dreiargument-Konstruktors `null`, erhält das Subjekt keine Rollen (WARN `roles/tenant-unresolved` ohne Subjekt-Id; seit RF03 gedrosselt: erstes Auftreten sofort, danach höchstens eine Zeile je `TENANT_UNRESOLVED_WARNING_INTERVAL` = eine Minute mit der Anzahl der nicht protokollierten Fälle, CWE-779) statt der unter `TenantId.DEFAULT` abgelegten; der Einmandanten-Konstruktor und ein Resolver, der `DEFAULT` ausdrücklich liefert, lesen weiterhin unter `DEFAULT` |
| `StoreBackedRememberMeService` | core/authentication | `RememberMeTokenStore` + `PasswordHasher`; seit **V00.84** tauscht `rotate` das Token bei jeder Nutzung, ein bereits getauschtes Token widerruft alle Remember-me-Tokens des Subjekts und auditiert `SessionInvalidated` mit Grund `RememberMeTokenReplay` (JS-SEC-128); seit **V00.84.30** (SB08) lehnen `validate` und `rotate` mit `withSignInGate(gate)` das Token eines nicht mehr aktiven Kontos ab, widerrufen alle Remember-me-Tokens des Subjekts und auditieren `SessionInvalidated` mit Grund `RememberMeAccountInactive` (kann das Gate nicht entscheiden, nur Ablehnung ohne Widerruf und Audit, RF04); ohne Gate prüft der Dienst das Konto nicht |
| `StoreBackedBootstrapStateService` | core/bootstrap | `BootstrapStateStore` (idempotentes `markCompleted`); seit **V00.87.00** (ER38) ein `BootstrapStateTracker`, den `BootstrapStartup` und `InitialAdminBootstrapService` annehmen – der Abschluss wird nach der Anlage des ersten Administrators vermerkt; `reset()` wird als `BootstrapStateReset` auditiert. `hasAdministrator()` meldet den Vermerk, nicht die Konten: Eine vor V00.87.00 eingerichtete Installation wird daher über `BootstrapStateService` mit Store gestartet, das den fehlenden Vermerk beim Start nachträgt |

### Ausgehende Verbindungen: eine https-Regel, ein JSON-Leser, ein Form-POST (seit V00.84 — ⚠️)

Seit **V00.84** (ER31, JS-SEC-098, CWE-1041/CWE-770) gibt es jede dieser
Regeln genau einmal in `jCustos-core`; die Release-Gate-Stufe
`definitions` (`scripts/single-definitions.py`) schlägt fehl, sobald eine
davon in den Library-Quellen eine zweite Definition bekommt.

| Klasse | Modul / Package | Zweck |
|---|---|---|
| `EndpointSecurity` | core/net | `requireHttps(uri, errorCode)` ist die eine Regel für alle ausgehenden Endpunkte — Token, PAR, Revocation, Introspection, Device, Discovery, UserInfo, JWKS, HIBP-Range-API und die Token-Endpunkte der Propagation: `https` mit Host, oder `http` zu einem Loopback-Host nur mit `-Djcustos.dev=true` (`DEV_MODE_PROPERTY`, `devModeEnabled()`). `isLoopbackHost(host)` erkennt Loopback allein aus der URI, ohne Namensauflösung (`localhost`, `127.0.0.0/8`, `[::1]`); `localhost.example`, `127.0.0.1.example` oder `http://localhost@host` werden abgelehnt. Seit 00.84.00 gilt das auch für `HttpJwksClient` und den HIBP-Prüfer, die Loopback-`http` vorher ohne Schalter annahmen; der Schalter gehört nie in die Produktion. Die Redirect-URI-Prüfung der OAuth2/OIDC-Bootstraps nutzt `isLoopbackHost` ohne Schalter (RFC 8252) |
| `BoundedJson` | core/util/json | Der eine JSON-Leser für jede Antwort (intern, öffentlich nur für die Identity-, OAuth2- und Propagation-Module): höchstens 1 MiB (`MAX_INPUT_CHARS`), Verschachtelung höchstens 64 Ebenen (`MAX_DEPTH`), ein wiederholter Schlüssel verwirft das Dokument, RFC-8259-Grammatik, alle Escapes dekodiert; `parseObject(json)` liefert ein `Result`. `OAuth2Json` bleibt als Fassade, `OidcJson` entfällt |
| `OAuth2FormPost` | core/oauth2/http | Der eine Form-POST an Token-Endpunkte — Client-Authentifizierung, 10 s Zeitlimit (`TIMEOUT`), Antwort höchstens 1 MiB (`MAX_RESPONSE_BYTES`); trägt `HttpTokenEndpointClient`, PAR, Revocation, Introspection, Device-Grant und beide Propagation-Strategien. Liegt seit 00.84.00 in `jCustos-core` (vorher `oauth2.internal.OAuth2FormPost`) |
| `JoseLimits` | core/jwt/api | Gemeinsame Größengrenzen der JOSE-Parser und der eine Segmentzähler `countSegments` |

---

## 3. Annotations

| Annotation | Modul | Evaluator | Zweck |
|---|---|---|---|
| `@RequiresRole({"ROLE_…"})` | core | `RequiresRoleEvaluator` | Subject muss mindestens eine der genannten Rollen haben (Role-Hierarchy-aware) |
| `@RequiresPermission({"foo:bar"})` | core | `RequiresPermissionEvaluator` | Subject muss alle genannten Permissions haben (AND) |
| `@RequiresAllPermissions({"a", "b"})` | core | `RequiresAllPermissionsEvaluator` | Explizite AND-Semantik (Klarheit über `@RequiresPermission`) |
| `@RequiresAnyPermission({"a", "b"})` | core | `RequiresAnyPermissionEvaluator` | OR-Semantik — mindestens eine Permission reicht |
| `@RequiresPolicy("doc.owner-or-admin")` ⚠️ | core | `RequiresPolicyEvaluator` | Benannte Policy aus `PolicyRegistry`, mit Step-Up-Support; seit **V00.84** (JS-SEC-157) ohne Subjekt `Unauthenticated("no-subject")`, bevor die Policy gefragt wird — außer die Policy erlaubt anonyme Anfragen ausdrücklich (`PolicyBuilder.allowAnonymous()`, `JCustosPolicies.anonymous(policy)`). Seit **V00.84.30** (SB16, CWE-639) löst der Evaluator eine `ResourceRef` aus den Access-Attributen über die `ResourceResolverRegistry` auf und übergibt die Attribute samt gespeichertem Mandanten (`resourceTenantId`) als `PolicyContext.resourceAttributes()`; `JCustosPolicies.sameTenant(..)` vergleicht mit dem gespeicherten Mandanten, sobald der `ResourceResolver` `tenantOf(..)` implementiert, verweigert Referenzen mit widersprüchlichem Mandanten und unbekannte Ressourcen und nimmt den Mandanten der Referenz nur ohne solche Angabe als Behauptung hin (`TenantEvidence.STORED_REQUIRED` verweigert dann). Scheitert der `ResourceResolver` oder die Audit-Senke, schreibt der Evaluator seit **V00.84.30** (RF02, CWE-532, CWE-117) eine WARN-Zeile mit der Klasse der Ausnahme, ohne deren Meldung und Stacktrace, und mit Ressourcentyp, Ressourcen-ID und Policy-Name durch `LogFieldScrubber.scrubAndBound(..)` bereinigt; `ResourceResolverRegistry.resolveTenant(..)` protokolliert einen scheiternden Resolver ebenso. Handgeschriebene Prüfungen über `JCustosEnforcer.requirePolicy(.., ResourceRef)`. Seit **V00.85.00** (SB69, CWE-1188, CWE-863) ⚠️ **Verhaltensänderung**: `JCustosPolicies.sameTenant(..)` wertet `TenantId.DEFAULT` – den Rückfallwert eines `SubjectIdResolver` ohne `tenantFor` und einer `ResourceRef` ohne Mandant – als nicht ermittelten Mandanten und verweigert mit dem Grund `tenant could not be established (DEFAULT)`, ebenso ein String-Attribut mit dem reservierten Wert `default` (Groß-/Kleinschreibung und Leerraum unerheblich). Einmandanten-Anwendungen registrieren stattdessen `JCustosPolicies.sameTenantAllowingDefault(..)` (gleiche Überladungen, bisheriges Verhalten). Mandantenkennungen aus Anfrage, Claim oder Registrierung baut `TenantId.ofExternal(..)`, das `default` ablehnt; `TenantId.isReserved(..)` prüft dieselbe Regel ohne Ausnahme. Seit **V00.87.00** (SC010, CWE-863, CWE-639, CWE-636) ⚠️ **Verhaltensänderung**: Eine `ResourceRef`, deren Mandant dem gespeicherten widerspricht, endet mit `Forbidden("resource-tenant-mismatch")`, eine, die der registrierte Resolver nicht kennt, bei der er scheitert oder deren Attribute er nicht liefern kann, mit `Forbidden("resource-not-found")` – jeweils bevor die Policy läuft und mit einem `PolicyEvaluated(Denied)`; bisher lief die Policy mit leeren Attributen, sodass eine `denyIf(..)`-Regel über Ressourcenattribute nicht griff und eine rollenbasierte Freigabe gewährte. Ein Ressourcentyp ohne Resolver erreicht die Policy wie bisher. Der Evaluator löst die Referenz je Entscheidung einmal auf (`ResourceResolution`, gelesen über `PolicyContext.resourceResolution()`); `ResourcePredicates` und `sameTenant(..)` lesen dasselbe Ergebnis. Für Policies, die auch außerhalb von `@RequiresPolicy` ausgewertet werden, verweigert `PolicyBuilder.denyIfUnresolved()` eine nicht aufgelöste Referenz (`resource-unresolved`). Seit **V00.87.00** (SL024, CWE-694) ⚠️ **Verhaltensänderung**: `InMemoryPolicyRegistry` und `InMemoryResourceResolverRegistry` lehnen einen bereits vergebenen Policy-Namen bzw. Ressourcentyp mit `IllegalStateException` ab, der erste Eintrag bleibt; der bewusste Austausch läuft über `replace(..)`, der DX-Bootstrap meldet die Kollision als `policies/duplicate-policy` bzw. `policies/duplicate-resource-resolver` und verweigert in STRICT und PRODUCTION den Start, bevor etwas registriert ist (SL024-D2); dieselbe Instanz bei einer erneuten Installation gilt nicht als Kollision. `JCustosPolicies.namedOwnerOrAdmin(..)` vergibt einen eigenen Namen. Der Evaluator liest die Policy einmal über `find(..)`, sodass Anonym-Kennzeichen und Regeln aus derselben Instanz stammen; eine anonyme Anfrage erreicht sie nur, wenn zusätzlich `PolicyRegistry.allowsAnonymous(name)` zustimmt, und `PolicyRegistry.evaluate(name, ..)` läuft nur noch für Registries, deren `find(..)` nichts liefert. Seit **V00.87.00** (SL025, CWE-863) werten `SubjectPredicates.hasRole/hasAnyRole/hasPermission` die registrierte Rollenhierarchie und Terminal-Wildcards aus, auch in `denyIf(..)`; `hasRoleExactly`/`hasPermissionExactly` vergleichen wörtlich |
| `@OidcAuthenticated(acrValues = {…}, issuers = {…})` ⚠️ | identity-oidc | `OidcAuthenticatedEvaluator` | Subject muss sich über einen OIDC-Identity-Provider angemeldet haben; optional eine der genannten `acr`-Stufen (sonst `StepUpRequired` mit Methode `HARDWARE`/`MFA`/`STRONG`) und einer der genannten Issuer. Seit **V00.85.00** (SB82, CWE-863) ⚠️ **Verhaltensänderung**: Der Evaluator verlangt das Attribut `oidc.issuer` im `AccessContext`; ein Subject aus Formular-Login, API-Key, Remember-me oder einem anderen `AuthenticationService` erhält `Unauthenticated` (bis 00.84.x genügte jedes angemeldete Subject, und `acrValues` war mit den mitgelieferten Adaptern nie erfüllbar). Die Anmeldefakten (`FederatedLoginFacts`: Issuer, `acr`, `amr`, `auth_time`) stammen ausschließlich aus der Sitzung: in Vaadin aus `AbstractOAuth2CallbackView.recordFederatedLogin(ValidatedIdToken)` (abgelegt nach der Rotation der Session-ID über `VaadinFederatedLogin`, entfernt bei jedem weiteren Login, Logout und jedem Beenden der Sitzungsidentität), in REST aus `RestSubjectResolver.resolveFederatedLoginFacts(..)`, in der Methodensicherheit (`SecuredProxy`, generierte `@Secured`-Wrapper über `JCustosEnforcer`) aus `SubjectStore.currentFederatedLogin()` – der `VaadinSessionSubjectStore` liefert die aufgezeichneten Fakten, jeder andere Store standardmäßig keine, sodass `@OidcAuthenticated` an einer Methode dort jeden Aufruf abweist, bis die Anwendung die Methode überschreibt. Ohne registrierten `SubjectIdResolver` sind die Fakten an die Identität des Subject-Objekts gebunden und passen nicht mehr, sobald der Store eine neue Instanz liefert (fail closed). Gleichnamige `oidc.*`-Schlüssel aus Registrierungsattributen oder der Anfrage entfernen die Context-Factories. Wer jede Anmeldeart zulassen will, verwendet eine allgemeine Einschränkung wie `@RequiresRole` |
| `@ProtectedBy(class.class)` | core | `ProtectedByEvaluator` | Eigene Logik via `AccessEvaluator`-Klasse |
| `@JCustosAnnotation(MyEvaluator.class)` | core | — (Meta-Annotation) | Bindet eine projekt-eigene Annotation an einen Evaluator. Seit **V00.87** (SL021, CWE-1188) muss die gebundene Klasse ein `AccessEvaluator` oder `AuthorizationEvaluator` sein; eine andere Bindung bricht die `@Secured`-Übersetzung mit `processing/restriction-without-evaluator` ab, und der Scanner wirft `IllegalStateException`, statt das Element offen zu lassen. Eine Annotation, die nichts einschränkt, erklärt `kind = JCustosAnnotation.Kind.ADVICE` (so `@PropagateToken`) |
| `@Secured` | core | — (Compile-Time-Trigger) | Markiert eine konkrete Klasse, damit `jCustos-processor` einen `<Type>Secured`-Wrapper generiert (RetentionPolicy.SOURCE) |
| `@ExperimentalJCustosApi(reason)` | core | — | Markiert API als experimentell |

Projekt-eigene Annotationen (Beispiele aus den Demos): `@VisibleFor`
(demo-vaadin), `@CustomCheck` (jCustos-vaadin Tests).

Seit **V00.84** (JS-SEC-154) wirkt eine Einschränkung auch, wenn sie auf
einem Annotationstyp sitzt (`@RequiresRole("ADMIN") @interface AdminOnly`,
eine Ebene tief) — in Vaadin, REST, Standalone und im `@Secured`-Processor;
die Regel „eine Einschränkung pro Element“ bleibt.

Eine projekt-eigene Einschränkungsannotation muss zur Laufzeit sichtbar
sein, weil alle Adapter sie per Reflection lesen. Java setzt ohne Angabe
die Retention `CLASS`; die Annotation daher immer vollständig deklarieren:

```java
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
@RequiresRole("ADMIN")
public @interface AdminOnly { }
```

Seit **V00.84.30** (SB43, CWE-862) bricht der `@Secured`-Processor die
Kompilierung mit `processing/restriction-not-runtime-retained` ab, wenn eine
Einschränkung — die Annotation selbst, die von einer zusammengesetzten
Annotation getragene Einschränkung oder der Container einer wiederholten —
nicht `@Retention(RUNTIME)` trägt, und erzeugt keinen Wrapper. Bis dahin
entstand ein Guard, der zur Laufzeit nichts sah, und der Wrapper-Index
führte die Methode als geschützt.

Seit **V00.87.00** (SC021, CWE-862, CWE-696) prüft der `@Secured`-Processor
jeden geschriebenen Wrapper in jeder späteren Runde und vor dem Schreiben des
Wrapper-Index erneut gegen die aktuellen Methoden der Quellklasse. Lombok fügt
Methoden während der Annotationsverarbeitung ein (`@Getter`, `@Setter`,
`@Data` in derselben Runde, `@lombok.experimental.Delegate` in einer späteren);
eine öffentliche, überschreibbare Methode, die der Wrapper nicht überschreibt,
bricht die Kompilierung mit `processing/method-added-after-wrapper` ab (bzw.
mit `processing/method-not-wrapped`, wenn sie vorhanden war und vom
Basisprozessor ausgelassen wurde), und die Klasse erhält keine Indexzeile.
Bis dahin lief eine solche Methode für jeden Aufrufer ohne Prüfung, der Build
blieb grün und der Index wies die Klasse als abgedeckt aus. Abhilfe: `lombok`
in `<annotationProcessorPaths>` vor `jCustos-processor` stellen und
`@Delegate` an `@Secured`-Klassen durch ausgeschriebene Delegationsmethoden
ersetzen. Der `PropagateTokenProcessor` meldet dieselbe Lage als Warnung mit
demselben Schlüssel (Entscheidung SC021-D2), weil eine fehlende
Token-Weitergabe fail-closed endet.

---

## 4. Built-in Evaluatoren

| Evaluator | Modul | Annotation | Output |
|---|---|---|---|
| `RequiresRoleEvaluator` | core | `@RequiresRole` | `AuthorizationDecision.Granted/Unauthenticated/Forbidden` |
| `RequiresPermissionEvaluator` | core | `@RequiresPermission` | dito |
| `ProtectedByEvaluator` | core | `@ProtectedBy` | `AccessDecision` (legacy) |
| `OidcAuthenticatedEvaluator` | identity-oidc | `@OidcAuthenticated` | `AuthorizationDecision.Granted/Unauthenticated/StepUpRequired`; seit **V00.85.00** nur mit `oidc.issuer` aus der Sitzung (SB82) |
| `RoleBasedAccessEvaluator<A, U>` | core | abstrakt (Basis) | Anwendungs-Basis für rollen-basierte Evaluatoren |
| `PermissionBasedAccessEvaluator<A, U>` ⚠️ | core | abstrakt | Anwendungs-Basis für permission-basierte Evaluatoren |

---

## 5. Decision-Hierarchien (sealed)

### `AuthorizationDecision` (adapter-neutral)

| Variant | Felder | Bedeutung |
|---|---|---|
| `Granted` | — | Zugriff erlaubt |
| `Unauthenticated` | `reason` | Kein Subject gesetzt |
| `Forbidden` | `reason` | Subject hat keine ausreichenden Rechte |
| `StepUpRequired` | `reason`, `method` | Step-Up-Auth erforderlich; Vaadin reroutet zur Step-Up-Route, REST antwortet `401 + WWW-Authenticate: StepUp method="…"` |

### `AccessDecision` (Vaadin-orientiert, legacy)

| Variant | Felder | Bedeutung |
|---|---|---|
| `Granted` | — | Navigation erlaubt |
| `Reroute` | `target`, `asForward` | Umleitung auf andere Route |
| `RerouteToError` | `type`, `message` | Umleitung auf Error-View |
| `RerouteWithParameter<T>` | `target`, `parameter` | Reroute mit einem Route-Parameter |
| `RerouteWithParameters<T>` | `target`, `parameters` | Reroute mit mehreren Parametern |

### `LoginAttemptDecision`

| Variant | Felder | Bedeutung |
|---|---|---|
| `Allowed` | — | Login-Versuch darf laufen |
| `LockedOut` | `remaining (Duration)`, `failedAttempts (int)` | Account momentan gesperrt |

### `SessionDecision`

Ergebnis von `SessionPolicy.onLogin` und `beforeNavigation`. Ausgewertet wird derzeit nur die Entscheidung aus `onLogin`; `beforeNavigation` ruft kein Adapter auf (SB28). Die Lebensdauerprüfung liefert `SessionPolicyDecision` aus `evaluate`.

| Variant | Felder | Bedeutung |
|---|---|---|
| `Continue` | — (singleton) | Session bleibt aktiv |
| `RequireLogin` | — | Anmeldung erforderlich |
| `Invalidate` | `reason`, `loginRoute` | Session abbrechen + Session-ID-Rotation |

### `SessionPolicyDecision` (Pure-Query-Pfad)

Ergebnis von `SessionPolicy.evaluate(SessionMetadata)` — der einzigen Lebensdauerprüfung, die Vaadin-Listener, REST-Filter und `SweepingSessionStore` durchführen. Eine eigene Richtlinie muss `evaluate` überschreiben; die geerbte Standardimplementierung liefert für jede Sitzung `Active`.

| Variant | Bedeutung |
|---|---|
| `Active` | Session ist gültig |
| `IdleTimeout` | Idle-Limit überschritten |
| `AbsoluteLifetimeExceeded` | Absolutes Lifetime-Limit überschritten |

### `NavigationAccessDecision` (LoginListener-Pfad)

| Variant | Bedeutung |
|---|---|
| `Allowed` | Navigation OK |
| `RerouteToLogin` | Subject fehlt, auf Login leiten |
| `RerouteToDefault` | Subject vorhanden, von Login wegleiten |

### `LoginResult<U>` (Standalone)

| Variant | Felder | Bedeutung |
|---|---|---|
| `Success<U>` | `subject` | Login erfolgreich |
| `Rejected<U>` | — | Credentials abgelehnt |
| `LockedOut<U>` | `decision (LoginAttemptDecision.LockedOut)` | Account gesperrt |

### `InitialAdminCreationResult` (Bootstrap)

| Variant | Felder |
|---|---|
| `Created` | `username` |
| `AlreadyInitialized` | — |
| `InvalidBootstrapToken` | — |
| `PasswordPolicyViolation` | `reason` |
| `InvalidUsername` | `reason` |
| `InternalError` | `reason` |

### `JCustosVersionStatus` (Phase 4c)

| Variant | Felder | Bedeutung |
|---|---|---|
| `Current` | `at` | Session-Snapshot == Store-Current |
| `Drifted` | `snapshot`, `current` | Snapshot != Current; Session muss re-validiert werden |

### `JCustosVersionEnforcer.EnforcementOutcome` (Phase 4c)

| Variant | Felder | Bedeutung |
|---|---|---|
| `Continue` | — | Request darf weiterlaufen |
| `SessionStale` | `status (Drifted)` | Request muss abgelehnt werden — Audit ist bereits emittiert |

### `RateLimitDecision` (Phase 7c, ⚠️)

| Variant | Felder | Bedeutung |
|---|---|---|
| `Allowed` | `eventsInWindow`, `limit`, `window` | Event wurde gezählt, Request läuft weiter |
| `Throttled` | `eventsInWindow`, `limit`, `window`, `retryAfter` | Limit erreicht; `retryAfter` ist seit **V00.84** (JS-SEC-165) die Zeit, bis das älteste Event im Fenster dieses verlässt — eine Anfrage zu `now + retryAfter` wird zugelassen. Vorher war es stets das ganze Fenster |
| `Blocked` | `eventsInWindow`, `limit`, `window`, `retryAfter`, `throttledCount` | **V00.84** (JS-SEC-165): Schlüssel gesperrt, weil er innerhalb des Eskalationsfensters `throttledCount`-mal gedrosselt wurde; `retryAfter` ist die Zeit bis zum Ende der Sperre. Nur mit `RateLimitEscalation`; ein erschöpfendes `switch` braucht einen dritten Zweig |

### `CredentialCheckGate.Admission` (seit V00.84, ⚠️)

| Variant | Felder | Bedeutung |
|---|---|---|
| `Entered` | — (`AutoCloseable`) | Platz vergeben; Credential-Prüfung ausführen, danach `close()` |
| `Deferred` | `retryAfter` | Innerhalb von `gateWait` kein Platz frei; Login zurückgestellt, nichts gezählt |

---

## 6. Audit Events (31 sealed Records)

Alle implementieren `AuditEvent` (sealed interface) und sind über
`AuditQuery.matches(AuditEvent)` pattern-match-fähig.

### Klassisch (V00.60 + früher)

| Event | Wichtige Felder | Wird emittiert von |
|---|---|---|
| `LoginSucceeded` | `username`, `clientAddress`, `sessionId` | `MyAuthenticationService`, REST `login`-Handler, `StandaloneLoginFlow` |
| `LoginFailed` | `username`, `clientAddress`, `reason` | `recordFailure` der drei mitgelieferten Policies (`InMemoryLoginAttemptPolicy`, `StoreBackedLoginAttemptPolicy`, `NoopLoginAttemptPolicy`) — seit **V00.84** der einzige Audit-Punkt: genau ein Event pro abgelehntem Login, auch hinter dem Vaadin-`LoginView` und den REST-Handlern (JS-SEC-123, JS-SEC-124). `LoginView` und `StandaloneLoginFlow` publizieren selbst nur für einen Login, den die Policy nach der Credential-Prüfung verweigert (Sperre während der Prüfung) |
| `LogoutPerformed` | `subjectId`, `sessionId`, `scope` | `SubjectClearingLogoutService`; seit **V00.87.00** (SL178) `StandaloneLoginFlow.logout()`, wenn kein `LogoutService` registriert ist (sonst ruft der Flow den Dienst auf) |
| `LogoutIncomplete` | `subjectId`, `sessionId`, `scope`, `failedListeners` | seit **V00.87.00** (SL057) `SubjectClearingLogoutService`, wenn mindestens ein `LogoutListener` für die Sitzung scheitert; ersetzt dann das `LogoutPerformed` |
| `AccessGranted` | `subjectId`, `route` | `AuthorizationListener` (Vaadin), `RestAuthorizationFilter`; seit **V00.84.30** (SB13, CWE-778) auch `JCustosEnforcer.enforce(...)` und damit `SecuredProxy` und die generierten `@Secured`-Wrapper, Route `<Klasse>#<Methode>` (bei `SecuredProxy.wrap` das Interface, beim Wrapper die `@Secured`-Klasse). Seit V00.84.30 ruft der Wrapper `enforce` für jede Methode auf, auch für `@RequiresRole`, `@RequiresPermission`, `@RequiresAllPermissions` und `@RequiresAnyPermission`; Wrapper früherer Versionen rufen dafür `require*` auf und schreiben nur Ablehnungen mit Route `<Prüfung>:<Namen>`, bis sie neu kompiliert werden |
| `AccessDenied` | `subjectId`, `route`, `reason` | dito; seit **V00.84** auch `RestAuthenticationFilter` für eine Anfrage ohne Subjekt (`Unauthenticated:no-subject`, JS-SEC-086) und `RestOriginGuard` für eine fremde Herkunft (`csrf:origin-mismatch`, JS-SEC-163). Seit **V00.84.30** (SB13, CWE-778) auch die Methodensicherheit: `JCustosEnforcer.enforce(...)` mit den Grundschlüsseln des REST-Filters (`Unauthenticated:…`, `Forbidden:…`, `StepUpRequired:…`) bzw. `DeniedByDefault:no-annotation`; die expliziten `require*`-Prüfungen mit Route `<Prüfung>:<Namen>` (z. B. `requireAnyRole:ADMIN,AUDITOR`) und `Forbidden:missing-permission`, `Forbidden:missing-role` oder `Unauthenticated:no-subject`; `requirePolicy(...)` bei Ablehnung zusätzlich zu `PolicyEvaluated` mit Route `policy:<Name>`; `PermissionGuard.requirePermission/requireRole` mit Route `PermissionGuard:<Recht>` bzw. `PermissionGuard:role:<Rolle>` (ein `null`-Subjekt als `Unauthenticated:no-subject` ohne Subjekt-Id, auch wenn ein Subjekt gebunden ist). Die Subjekt-Id ist seit RF03 stets die des geprüften Subjekts, nie die des Aufrufers: die Id eines übergebenen `JCustosSubject`, sonst der Wert des `SubjectIdResolver` für das übergebene Objekt (nur wenn es vom Subjekttyp der Anwendung ist), sonst die Id des gebundenen Subjekts nur dann, wenn genau dieses Objekt geprüft wurde, sonst keine – prüft ein Administrator `requirePermission(andererBenutzer, ..)`, nennt das Ereignis den anderen Benutzer und nicht mehr den Administrator. Ein Aufruf, den eine Ausnahme statt einer Entscheidung ablehnt — mehrdeutige oder wiederholte Einschränkung (SB12, SB14), nicht instanziierbarer oder werfender Evaluator, fehlgeschlagene Subjektermittlung, etwa ohne registrierten `AuthenticationService` —, schreibt in `enforce`, `require*` und `requirePolicy` `AccessDenied` mit Grund `Misconfigured:<Klassenname der Ausnahme>`; die Ausnahme erreicht den Aufrufer unverändert. Erfolgreiche `require*`- und `PermissionGuard`-Prüfungen erzeugen kein Ereignis; ein Fehler der Audit-Senke ändert keine Entscheidung. Seit **V00.87.00** (SL206, CWE-779/CWE-400) bündeln die REST-Filter anonyme Ablehnungen über `RestRefusalAudit`: je Ereignistyp, Grund, Client-Adresse und Senke wird die erste Ablehnung einer Sekunde sofort mit Route veröffentlicht, der Rest als ein Ereignis ohne Route mit `refusals=<n>`; Auswertungen summieren `refusalCount()` statt Ereignisse zu zählen (Entscheidungen SL206-D1, SL206-D2). Seit **V00.87.00** (SL207, CWE-117) schreiben `RestAuthenticationFilter` und `RestOriginGuard` die Route bereinigt (`LogFieldScrubber`, höchstens 1 024 Zeichen) wie der `RestAuthorizationFilter` |
| `ActionDenied` | `subjectId`, `actionName` | `StaticActionAuthorizationService.requireAllowed`; seit **V00.84** auch `SecuredUi.action(...)` für einen Klick, dessen Anforderung nicht mehr erfüllt ist (JS-SEC-168) |
| `BruteForceLimitReached` | `username`, `clientAddress`, `failedAttempts`, `lockoutDuration` | `InMemoryLoginAttemptPolicy`; seit **V00.84** auch `StoreBackedLoginAttemptPolicy` (JS-SEC-122), eine Sperre wird einmal auditiert; eine Adresssperre (Adresslimit, JS-SEC-062) mit leerem `username` |
| `SessionCreated` | `subjectId`, `sessionId` | `TimeoutSessionPolicy.onLogin` — seit **V00.84** (JS-SEC-060) mit der **post-Rotations-ID**, da `LoginView` vor `onLogin` rotiert |
| `SessionExpired` | `subjectId`, `sessionId`, `reason` | `TimeoutSessionPolicy`, `SessionLifetimeListener`, REST-Filter, `SweepingSessionStore` (seit **V00.85.00** nur `AbsoluteLifetimeExceeded`, `IdleTimeout` nur mit `withRecordIdleExpiry(...)`, SB71); seit **V00.87.00** (SL206) gebündelt auf dem REST-Pfad – ein Ereignis kann für mehrere Ablehnungen stehen (`refusalCount()`, Feld `refusals`) |
| `SessionInvalidated` | `subjectId`, `sessionId (alt)`, `reason` | `LoginSessionRotation.afterLogin` aus `LoginView` und `AbstractOAuth2CallbackView` (B3-Rotation; seit V00.84 nach `SessionCreated` mit der neuen ID); seit **V00.84** zusätzlich mit den Gründen `Revoked` (`VaadinSessionRevocation`, `RestSessionRevocation`, JS-SEC-131), `RotationAfterLoginFailed` (JS-SEC-146), seit **V00.84.30** `PreLoginUisDetached` (`LoginSessionRotation`, SB65: der Login hat UIs entfernt, die vor ihm in der Sitzung existierten), `LoginNotConfirmed` (`LoginView`, JS-SEC-123), `RememberMeTokenReplay` (JS-SEC-128) und seit **V00.84.30** `RememberMeAccountInactive` (`StoreBackedRememberMeService` mit Sign-in-Gate, SB08); seit **V00.87.00** (SL206) gebündelt auf dem REST-Pfad – ein Ereignis kann für mehrere Ablehnungen stehen (`refusalCount()`, Feld `refusals`) |
| `RoleAssigned` | `subjectId`, `role`, `assignedBy` | `InMemoryDemoUserDirectory.assignRole`, `DemoUserStore.setRole` |
| `RoleRevoked` | `subjectId`, `role`, `revokedBy` | dito; seit **V00.84.30** (SB07) auch das Entsperren durch einen Betreiber über `LoginAttemptAdministration`: `subjectId` = kanonischer Benutzername bzw. Adressbereich, `role` = `jcustos:login-lockout` bzw. `jcustos:address-lockout` (reservierte Rollennamen, Entscheidung `b780bf50`), `revokedBy` = Handelnder; seit **V00.86.00** (S3) auf einem anderen Anmeldeweg als dem Passwort mit angehängtem Weg, etwa `jcustos:login-lockout:security-key` (mitgelieferte Policies; eine Policy der Anwendung auditiert mit ihrer eigenen Rolle) |
| `UserCreated` | `username`, `role`, `createdBy` | `InMemoryDemoUserDirectory.addUser`, `DemoUserStore.create` |
| `UserDeleted` | `username`, `deletedBy` | dito |
| `BootstrapAdminCreated` | `username` | `InitialAdminBootstrapService` auf `Created`-Returns |
| `BootstrapTokenRejected` | `reason` (Unknown / Mismatch / Expired) | dito |
| `BootstrapStateReset` | `tenant`, `recordRemoved` | seit **V00.87.00** (ER38, Entscheidung ER38-D3) `StoreBackedBootstrapStateService.reset()` bei jedem Aufruf; öffnet die Einrichtung des ersten Administrators für den Mandanten erneut |
| `PolicyEvaluated` | `subjectId`, `policyName`, `decision`, `reason` | `RequiresPolicyEvaluator`: `@RequiresPolicy`, `JCustosEnforcer.requirePolicy(..)`; seit **V00.87.00** (SL218, CWE-778) auch `@SecureRoute(policy = ...)` im Vaadin-Starter (ein Ereignis je Navigation, auch für eine unbekannte Policy) und der Klick einer `SecuredUi.action(..).requiresPolicy(..)`-Aktion (Operation `click`). Nicht auditiert: die Sichtbarkeitsauswertung von Komponenten und die Vorschau des Step-up-Guards (`RequiresPolicyEvaluator.previewDecision`) |
| `StepUpChallenged` | `subjectId`, `route`, `method`, `reason` | `AuthorizationListener` / `RestAuthorizationFilter` bei `StepUpRequired`-Decision |

### V00.70 (Phase 4c / Phase 7 / Phase 8)

| Event | Wichtige Felder | Wird emittiert von |
|---|---|---|
| `SessionStale` | `subjectId`, `sessionId`, `route`, `snapshotVersion`, `currentVersion` | `JCustosVersionEnforcer` bei Drift (Phase 4c); seit **V00.84** auch beim proaktiven Session-Ende durch `VaadinJCustosVersionChangeBridge` (JS-SEC-167) — publiziert vom Thread, der die Version geändert hat, oder vom Request der belegten Session; seit **V00.87.00** (SL207) mit bereinigter Route (`JCustosVersionEnforcer`, Entscheidung SL207-D1) |
| `PasswordResetRequested` | `subjectId`, `tokenHash` | `PasswordResetService.request` (Phase 7a); seit **V00.84** auch `credential.reset.PasswordResetService.issue` (mit dem öffentlichen Selektor, nie dem Verifier — JS-SEC-074) |
| `PasswordResetCompleted` | `subjectId`, `tokenHash` | `PasswordResetService.consume`; seit **V00.84** auch `credential.reset.PasswordResetService.consume` |
| `PasswordResetRejected` (seit **V00.84.30** — ⚠️) | `subjectId`, `selector`, `reason`, `refusals` | `credential.reset.PasswordResetService` (SB23, CWE-778, CWE-223): `issue` bei Drosselung (`THROTTLED`), unbekanntem Benutzernamen (`UNKNOWN_USER`), deaktiviertem Konto (`ACCOUNT_DISABLED`) und seit **V00.85** vollem Reset-Token-Speicher (`CAPACITY_EXCEEDED`, NB04-1; ein erschöpfendes `switch` über `Reason` braucht einen weiteren Zweig), `consume` bei jedem Fehlschlag (`MALFORMED_TOKEN`, `UNKNOWN_SELECTOR`, `EXPIRED`, `NOT_ISSUED`, `VERIFIER_MISMATCH`, `NEW_PASSWORD_REJECTED`, `SAME_AS_CURRENT`, `COMPROMISED_PASSWORD`, `UNAVAILABLE`, `CREDENTIAL_MISSING`, `CREDENTIAL_STATE`, `CLAIM_LOST`, `UPDATE_CONFLICT`, seit **V00.86** `RETIRED` für einen verdrängten oder entwerteten Link, bisher `NOT_ISSUED`). Seit **V00.86** (ER07-B) auch von `accountlifecycle.PasswordResetService`; dort trägt `selector` den Token-Hash. Bis V00.84.20 blieben diese Schritte ohne Ereignis. `subjectId` ist der Name des Datensatzes; ein Name oder Selektor, der nichts Bekanntes bezeichnet, steht bereinigt und auf 128 Zeichen gekürzt darin (`LogFieldScrubber.scrubAndBound`); leer, wenn die Anfrage kein Konto benennt. Nie Verifier, Wire-Token oder Passwort. Gebündelt wie `RateLimitExceeded` (CWE-779): je Grund, Konto und Selektor höchstens ein Ereignis pro Sekunde, `refusals` ist die Zahl der Ablehnungen; je Grund 1024 Schlüssel, darüber ein Sammelereignis mit leerem Konto und Selektor. Zurückgehaltene Zählungen veröffentlicht die nächste Ablehnung desselben Schlüssels, der erste Aufruf von `issue`/`consume` mindestens eine Sekunde nach dem vorigen Durchlauf (höchstens 256 Ereignisse) oder `publishDueRefusalAudit()` (zeitgesteuert aufrufen); beim Herunterfahren `flushRefusalAudit()` aufrufen, sonst gehen sie verloren |
| `PasswordChanged` (seit **V00.84.30** — ⚠️) | `subjectId` | `PasswordChangeService.change` nach dem Ersetzen des Passworts (SB23, CWE-778), mit dem Namen des Datensatzes (Anfrage als `ALICE`, Datensatz `alice` → `alice`). Bis V00.84.20 hinterließ eine Änderung kein Ereignis (nur `CredentialStatusChanged` bei `MUST_CHANGE`) |
| `PasswordChangeRejected` (seit **V00.84.30** — ⚠️) | `subjectId`, `reason`, `violation` | `PasswordChangeService.change` für jede Ablehnung: `NOT_FOUND` (Name der Anfrage bereinigt und gekürzt), `BLOCKED`, `RESET_REQUIRED`, `NEW_PASSWORD_REJECTED` (mit der verletzten Regel in `violation`, nie dem Passwort), `CURRENT_PASSWORD_REJECTED`, `UNAVAILABLE`, `CONFLICT`. Nicht gebündelt: eine Änderung setzt eine angemeldete Sitzung voraus. Ziel ist der mit `withAuditService(...)` gesetzte Audit-Dienst, sonst `JCustosServiceResolver.securityAuditService()`; ein werfender Audit-Dienst wird als WARN protokolliert und ändert das Ergebnis nicht |
| `EmailVerificationRequested` | `subjectId`, `email`, `tokenHash` | `EmailVerificationService.request` |
| `EmailVerified` | `subjectId`, `email`, `tokenHash` | `EmailVerificationService.consume` |
| `EmailVerificationRejected` (seit **V00.86** — ⚠️) | `subjectId`, `tokenHash`, `reason`, `refusals` | `EmailVerificationService` (ER07-B, CWE-778): abgewiesene Anforderung (`THROTTLED`, `CAPACITY_EXCEEDED`) und jede abgewiesene Bestätigung (`MALFORMED_TOKEN`, `UNKNOWN_TOKEN`, `EXPIRED`, `ALREADY_USED`, `RETIRED`). Gebündelt wie `PasswordResetRejected` (je Grund, Subjekt und Token-Hash höchstens ein Ereignis pro Sekunde, 1024 Schlüssel je Grund). Weder Klartext-Token noch Adresse. Bis V00.85 blieben diese Schritte ohne Ereignis |
| `ApiKeyUsed` | `subjectId`, `keyName`, `keyHash` | `ApiKeyAuthenticationService.authenticate` (Phase 7b) |
| `ApiKeyDenied` | `subjectId`, `keyHash`, `reason` (Unknown/ForeignTenant/Revoked/Expired; seit V00.87.00 auch AccountInactive, SC007) | dito |
| `TokenRotated` | `subjectId`, `oldHash`, `newHash` | `TokenService.rotate` |
| `RateLimitExceeded` | `scope`, `subjectId`, `limit`, `window`, `eventsInWindow` | `InMemoryRateLimitPolicy.tryAcquire` bei Throttle (Phase 7c), seit **V00.84** auch für die Ablehnungen eines gesperrten Schlüssels (`Blocked`, JS-SEC-165) und für vom `CredentialCheckGate` zurückgestellte Logins (Scope `login:credential-check`, JS-SEC-063) – je Schlüssel bzw. Gate höchstens einmal pro Sekunde, `eventsInWindow` ist dort die Zahl der Ablehnungen; bei voller Tabelle der Sammel-Scope `#throttled:untracked-keys` (RF11). Seit **V00.84.20** (CWE-779) ebenso gebündelt: die Drosselungen einer Policy ohne `RateLimitEscalation` (mit Eskalation weiterhin ein Ereignis je Drosselung, durch die Schwelle begrenzt) und die Delay-/StepUp-/Block-Entscheidungen von `InMemoryAbuseDetectionService` (Scope `ATTEMPTTYPE/DIMENSION`, je Zähler und Entscheidungsart höchstens einmal pro Sekunde, `eventsInWindow` ist die Zahl der Entscheidungen statt des Zählerstands; `limit` benennt die Entscheidungsart – `delayAt`, `stepUpAt` bzw. `blockAt` der Dimension, ein Ereignis mit `limit == blockAt` meldet Sperren –, und eine Entscheidung, die stärker ist als das letzte Ereignis des Zählers, etwa die erste Sperre nach Verzögerungen, wird sofort veröffentlicht (RF09, CWE-778) – außer für Zähler jenseits der Grenze, deren Entscheidungen im Sammelereignis gezählt werden, das höchstens einmal pro Sekunde erscheint; `subjectId` benennt den Zähler – den kanonischen Benutzernamen bzw. die Client-Adresse, bei `TENANT`/`GLOBAL` leer – statt des Benutzers des einzelnen Versuchs). Zurückgehaltene Zählungen veröffentlicht die nächste Ablehnung desselben Schlüssels oder die erste Anfrage bzw. Auswertung beliebigen Schlüssels, die mindestens eine Sekunde nach dem vorigen Durchlauf eintrifft – dieser Durchlauf veröffentlicht seit **V00.84.20** höchstens 256 Ereignisse (`RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP`, `flushDue(Instant, int)`), die Schlüssel mit dem ältesten Ereignis zuerst, beim Abuse-Service über alle Drosseln hinweg mit wechselnder Startdrossel; den Rest übernimmt der nächste Durchlauf, sodass eine beliebige Anfrage nicht mehr bis zu 10 001 Ereignisse synchron veröffentlicht; eine Bereinigung, die eine Anfrage statt eines Zeitplans auslöst, begrenzt sich über `purgeOldEvents(int)` bzw. `publishDueAudit(int)` ebenso – so die durch Anfragen ausgelöste Bereinigung des Enterprise-Autorisierungsservers mit einem gemeinsamen Budget von 256 Ereignissen für alle seine Drosseln (RF12); bleibt jede weitere Anfrage aus, erscheinen sie erst mit `purgeOldEvents()` bzw. `publishDueAudit()` der Policy oder `publishDueAudit(Instant)` des Abuse-Service (seit **V00.84.20**, RF10; zeitgesteuert aufrufen, etwa einmal pro Minute). Die Zählungen liegen nur im Speicher: Beim Herunterfahren `flushAudit()` bzw. `flushAudit(Instant)` aufrufen – veröffentlicht alle zurückgehaltenen Zählungen, fällig oder nicht –, sonst gehen sie verloren. Solange der Prozess läuft, geht keine Ablehnung und keine Entscheidung verloren, sie kann aber verspätet erscheinen. Gemeinsamer Baustein: `RefusalAuditThrottle<K>` (core/audit, ⚠️) |

### V00.71 (Credential-Pipeline)

| Event | Wird emittiert von |
|---|---|
| `CredentialVerificationSucceeded`, `CredentialVerificationFailed`, `CredentialRehashed` | `CredentialAuditPublisher`, angesteuert vom Login-Code über `ConstantCostCredentialCheck.verify(..., publisher, username, clientAddress)` und `publishRehash(...)`. **Bis V00.84.20 entstanden diese drei Ereignisse auf dem Passwortpfad nie** (SB19): Nichts erzeugte den Publisher, obwohl Dokumentation und Playbooks darauf aufbauten. Seit **V00.84.30** registriert der DX-Bootstrap einen Publisher über dem wirksamen Audit-Dienst – dem von `.audit(...)` gebauten oder, ohne `.audit(...)`, dem über `META-INF/services` bzw. `JCustosServiceResolver.setJCustosAuditService(...)` registrierten (`JCustosServiceResolver.findCredentialAuditPublisher()`, abschaltbar mit `.audit(a -> a.credentialEvents(false))`; ohne Auswahlmethode behält dieser Aufruf einen registrierten Audit-Dienst bei), und die Referenz-Demos und Skill-Vorlagen veröffentlichen damit; eigene Login-Implementierungen müssen auf die Überladung umstellen; `CredentialVerificationFailed` mit der Klassifikation `REFRESH_TOKEN_REPLAY` seit **V00.84** auch von `TokenService` bei einem Refresh-Token-Replay (JS-SEC-071), mit `REFRESH_TOKEN_ACCOUNT_INACTIVE` seit **V00.84.30** bei einem Refresh-Token, dessen Konto der `SubjectSignInGate` ablehnt (SB08), mit `REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE` seit **V00.84.30** bei einer Token-Familie, die sich nicht bis zum Ende ablaufen ließ und deshalb subjektweit widerrufen wurde (SB09) |
| `CredentialStatusChanged` | `CredentialLifecycleService`, `MassCredentialStatusChange`; seit **V00.84.30** (SB08) rufen beide nach einem Wechsel zu `DISABLED`, `LOCKED` oder `COMPROMISED` den mit `withCredentialChangeListener(...)` gesetzten `CredentialChangeListener` auf (`Cause.ACCOUNT_DISABLED`/`ACCOUNT_LOCKED`/`ACCOUNT_COMPROMISED`); `RevokingCredentialChangeListener` widerruft daraufhin Refresh- und Remember-me-Tokens und erhöht die Sicherheitsversion, `MassCredentialStatusChange.Report.revocationFailures()` zählt Listener-Fehler. **Ohne Listener widerruft ein Statuswechsel nichts** (SB20, CWE-613). Seit **V00.84.30** (SB20, CWE-640) entwerten beide Dienste mit `withResetTokenStore(...)` nach `DISABLED` und `COMPROMISED` die offenen Reset-Links des Kontos (Ausnahme: `RESET_PENDING` → `COMPROMISED` eines Kontos, das der Reset-Dienst aus `COMPROMISED` herausgeführt hat); ein Fehler dabei zählt im Massenpfad ebenfalls in `revocationFailures()`. Einen Link, den `PasswordResetService.issue` während des Statuswechsels speichert, entwertet der Reset-Dienst selbst: Er liest den Status nach dem Speichern erneut und lehnt die Anforderung ab (RF05, CWE-367). Ablauf für den Vorfall: Playbook `docs/security/credentials/playbooks/account-takeover.md` |

Seit **V00.84** (JS-SEC-117) tragen `SessionCreated`, `SessionExpired`,
`SessionInvalidated`, `SessionStale` und `LogoutPerformed` im Feld
`sessionId` die Session-Referenz — `sref-` plus die ersten 16 Hex-Zeichen
des SHA-256 (`SessionRef.of(id)`) —, nie die Live-Session-ID; die
Kern-Produzenten, die REST-Filter und der Vaadin-Adapter reduzieren schon
beim Erzeugen.

Seit **V00.84** (JS-SEC-066) gehört jeder Audit-Datensatz zu dem Request,
der ihn ausgelöst hat: `AuditEnvelope.correlationId` speichert die
Korrelations-ID, die `CorrelationIdResolver` für den Request entschieden
hat, und `LoggingAuditSink` beendet die Zeile mit `corr=<id>`. Außerhalb
eines Requests — Hintergrund-Threads, `UI.access` aus einem anderen
Thread, Standalone-Anwendungen — fehlt das Feld; es wird keine ID
erfunden. Seit **V00.84.20** (RF11 des Exit-Reviews) fehlt es ebenso bei
Ereignissen, die ein Request-Thread für andere Requests veröffentlicht:
zurückgehaltene Zählungen von `InMemoryRateLimitPolicy` und
`InMemoryAbuseDetectionService`, die ein Sweep, `publishDueAudit` oder
`flushAudit` veröffentlicht, und deren Sammelereignisse. Solche Arbeit
läuft in `AuditCorrelation.withoutCorrelation(Supplier)`. Hinter einem Reverse Proxy soll der Proxy `X-Request-ID` setzen
und einen vom Client gesendeten Wert ersetzen (Caddy:
`header_up X-Request-ID {http.request.uuid}`); der Proxy wird mit
`ClientAddressResolver.trustedProxies(...)` registriert.

`AuditQuery(types, subjectId, from, to, limit)` mit Factories
`all()`, `ofType(...)`, `forSubject(...)`. Seit **V00.87.00** (ER34,
CWE-1041) beziehen `AuditQuery` und `LoggingAuditSink` Principal und
Felder aus einer gemeinsamen, paketinternen Projektion
(`AuditEventFields`), die jede Variante genau einmal abbildet: Der
Principal – das Konto, um das es im Ereignis geht – steht als erstes Feld
und heißt immer `subject=`, auch bei `LoginSucceeded`, `LoginFailed`,
`BruteForceLimitReached` und den `Credential*`-Ereignissen (vorher
`user=`) sowie bei `UserCreated`, `UserDeleted` und
`BootstrapAdminCreated` (vorher `username=`). `forSubject(p)` trifft genau
die Ereignisse, deren Zeile `subject=p` trägt.

---

## 7. Audit-Pipeline-Bausteine

| Klasse | Modul | Rolle |
|---|---|---|
| `JCustosAuditService` (Interface) | core | API: `publish(AuditEvent)` + `query(AuditQuery)` |
| `AuditSink` (Interface) | core | Write-only, single-method, never-throws |
| `NoopJCustosAuditService` | core | Default-Fallback wenn keine SPI registriert — seit **V00.84** (JS-SEC-080, CWE-778) einmalige WARN-Meldung `audit/noop-fallback` beim ersten Rückfall; `findJCustosAuditService()` meldet jeden Noop (auch eine frische Instanz) als „nicht konfiguriert“; der DX-Bootstrap meldet fehlendes Audit als `audit/noop-fallback` (STRICT: ERROR, sonst WARNING) |
| `CompositeAuditService` | core | RingBuffer + zusätzliche Sinks; query gegen den RingBuffer |
| `DefaultCompositeAuditService` | core | No-arg, SPI-registrierbar; RingBuffer + LoggingAuditSink. Der Logging-Kanal ist der einzige dauerhafte; seit **V00.85.00** melden `loggingSink()` und `isLoggingEffective()`, ob er schreibt (SB67) |
| `RingBufferAuditSink` | core | Default-Cap 256 Events, älteste fliegen raus, thread-safe; seit **V00.87.00** (SL008, CWE-778) ein eigener Puffer für administrative Änderungen (`RoleAssigned`, `RoleRevoked`, `UserCreated`, `UserDeleted`, `BootstrapAdminCreated`, `BootstrapStateReset`, `CredentialStatusChanged`; Standard 256 Plätze, `RingBufferAuditSink(capacity, privilegedCapacity)`), den anonym auslösbare Ereignisse nicht verdrängen; `query()` führt beide Puffer in Eingangsreihenfolge zusammen. `evictedCount()` und `evictedUpTo()` zählen verdrängte Ereignisse, `audit/ring-buffer-evicting` meldet das erste Verdrängen und danach höchstens eines pro Minute auf WARN, ohne Feldwerte. Der Puffer ist keine Audit-Spur: ohne `.logging()` oder `.storeBacked(...)` meldet der Bootstrap `audit/volatile-only` |
| `LoggingAuditSink` | core | SLF4J-basierter Sink (Logger `eu.jsentinel.jcustos.audit`, Pegel `INFO`), kompaktes `AUDIT type=… field=value …`-Format, seit **V00.87.00** mit dem Principal immer als erstes Feld `subject=` (ER34; vorher je nach Ereignis `user=`, `username=` oder `subject=`); seit **V00.84** `sessionRef=` (`sref-` + 16 Hex-Zeichen SHA-256, `SessionRef`) statt der Live-Session-ID (JS-SEC-079, CWE-532) und am Zeilenende `corr=<id>`, bereinigt wie jedes andere Feld (JS-SEC-066); seit **V00.87.00** vor `corr=` das Feld `ts=<ISO-8601, UTC>` mit dem Zeitstempel des Ereignisses selbst, sodass die Zeile auch mit einem Backend ohne Zeitangabe (slf4j-simple in der Grundeinstellung) eine Zeit trägt (SL006, CWE-778), und jedes Feld nach dem Bereinigen auf 1024 Zeichen begrenzt, ein längerer Wert endet mit `~(len=<Originallänge>)` (SL007, CWE-770, `AuditFieldLimits`); seit **V00.85.00** prüft er den Pegel (SB67, CWE-778): Ist `INFO` deaktiviert, zählt er die Ereignisse (`suppressedEvents()`), meldet `audit/logging-sink-disabled` höchstens einmal pro Minute auf WARN über den Framework-Logger und schreibt nach der Rückkehr von `INFO` einmal `audit/logging-sink-enabled` mit der Zahl der fehlenden Ereignisse in den Audit-Strom; `isEffective()` zeigt den Zustand |
| `AuditCorrelation` ⚠️ | core/audit | **V00.84** (JS-SEC-066): trägt die Korrelations-ID für den Thread, der einen Request bedient — `current()`, `open(id)` / `openFor(request)` liefern einen `Scope` (`AutoCloseable`), `newId()` erzeugt eine serverseitige UUID; seit **V00.84.20** führt `withoutCorrelation(supplier)` Arbeit ohne Korrelations-ID aus, die nicht zum laufenden Request gehört, und stellt dessen ID danach wieder her (RF11). Geöffnet wird der Scope von `VaadinAuditCorrelation` (§ 8) und `RestAuditCorrelation` (§ 9) |
| `TrustedPeerCorrelationIdResolver` ⚠️ | core/audit | **V00.84**: Default-`CorrelationIdResolver` (§ 2) — `X-Request-ID` (`X_REQUEST_ID`, Headername konfigurierbar) nur von einem vertrauenswürdigen Proxy |
| `SessionRef` ⚠️ | core | **V00.84** (JS-SEC-117, CWE-532): `SessionRef.of(id)` / `ofNullable(id)` bildet die Session-Referenz (`PREFIX` `sref-` + `HEX_LENGTH` 16 Hex-Zeichen SHA-256, 21 Zeichen); ein Wert dieser Form bleibt unverändert, `isReference(value)` erkennt ihn. Gemeinsame Referenz für Log-Zeile, Audit-Events, Session-Datensätze und Dashboards |

---

## 8. Vaadin-Adapter

### Klassen & Listener

| Klasse | Zweck |
|---|---|
| `LoginView` (abstract) | Login-Form mit username/password/remember-me/Login/Cancel + Custom-Slot; seit **V00.84** (JS-SEC-124) fährt die View das Throttling-Protokoll der registrierten `LoginAttemptPolicy` selbst um `checkCredentials()` — `beforeAttempt`, dann genau eines von `confirmSuccess`, `recordFailure`, `abandonAttempt`, geschlüsselt auf Benutzername und die Adresse des `ClientAddressResolver`; Hooks `reactOnLockedOut(lockout)` und `reactOnVerificationUnavailable()`, Opt-out über `throttleLoginAttempts()` für einen `AuthenticationService`, der die Policy selbst aufruft. Seit **V00.84** (JS-SEC-063) betritt die View nach `beforeAttempt` das `CredentialCheckGate` der Policy und verlässt es, sobald `checkCredentials` zurückkehrt; ein zurückgestellter Login ruft `reactOnCredentialCheckDeferred(Duration)` (Default: `reactOnVerificationUnavailable()`). Eine View mit `throttleLoginAttempts() == false` betritt das Gate nicht. Seit **V00.84.20** (F29-Folge) stammen alle Texte der Form aus dem `I18NProvider` der Anwendung (`vaadin-i18n/translations_*.properties`): Schlüssel `jcustos.login.title`, `.username.label`, `.username.placeholder`, `.password.label`, `.password.placeholder`, `.remember-me`, `.sign-in`, `.clear` (Konstanten `LoginView.KEY_*`, ohne Parameter); ohne Übersetzung bleibt der englische Text von 00.84.00. Die Texte folgen `UI.setLocale`. Seit **V00.86.00** (S4a) fragt die View nach bestätigter Passwortprüfung den Haken `afterCredentialsVerified()` (Standard: unverändert); mit `SecondFactorRequired` bleibt bis zum zweiten Faktor kein Subjekt gebunden (`SecondFactorLogin`, `SecondFactorView`, siehe §19) |
| `VaadinTranslations` ⚠️ (`i18n/vaadin`) | **V00.84.20** (F29-Folge): `tr(component, key, fallback, params…)` liefert die Übersetzung von `key` in der Locale der UI der Komponente, sonst den englischen Fallback (mit `MessageFormat`, wenn Parameter übergeben werden). Als fehlend gilt: kein `I18NProvider` (`!{key}!`), kein Bundle oder kein Eintrag (`key`, `!de: key`), ein leerer Text oder eine Ausnahme des Providers. Genutzt von `LoginView` und `AbstractOidcLogoutView` (Schlüssel `jcustos.logout.confirmation.message` und `jcustos.logout.confirmation.button` als Default von `confirmationMessage()`/`confirmationButtonText()`) |
| `LoginListener<U>` (abstract) | `BeforeEnterListener` mit Rollen-/Subject-Lifecycle-Hooks; erkennt seit **V00.84** über `RouteRestrictionResolver` auch eine Route, die nur ihr Layout schützt |
| `LoginListeners` | Statischer Resolver für `LoginListener` (SPI + Cache + `setLoginListener`); seit **V00.87** (ER43, CWE-1108) verweigert `setLoginListener` das Ersetzen eines bereits gesetzten Listeners mit `IllegalStateException` – derselbe Listener ist idempotent, `reset()` erlaubt die bewusste Neuinitialisierung |
| `AuthorizationListener` (`@ListenerPriority(MAX_VALUE - 1)`) | Annotation-basierter Routenschutz pro Navigation; seit **V00.84** müssen die Einschränkungen des Ziels **und** jedes Router-Layouts der Kette gewähren (JS-SEC-154, `@PublicRoute` hebt keine Layout-Einschränkung auf), und jede Ablehnung ohne erreichbares Reroute-Ziel — nicht registrierte Route oder die abgelehnte View selbst — endet in der Error-View für `SecurityException` (JS-SEC-152, JS-SEC-158). Seit **V00.84.30** (SB62, CWE-636/CWE-285): Führt die Ablehnung einer Fehlernavigation auf die Error-View selbst zurück — eine eigene `HasErrorParameter`-View mit Einschränkung oder in einem eingeschränkten Layout —, bricht der Listener die Navigation mit `DeniedErrorNavigationException` ab, statt auf die laufende Navigation umzuleiten (Vaadin hätte die Umleitung übersprungen und die Error-View samt eingeschränktem Layout gerendert); die Nachbedingung wird nach dem Rückfall erneut geprüft. Weder Error-View noch Layout werden instanziiert, Vaadin zeigt seine eingebaute Fehlerseite. Error-Views gehören in ein Layout ohne Einschränkung |
| `SessionLifetimeListener` (`@ListenerPriority(MAX_VALUE)`) | Idle/Absolute-Timeout-Enforcement vor Authorization; seit **V00.84** (JS-SEC-082, JS-SEC-155, CWE-613) zusätzlich `RequestHandler` für jeden UIDL-Request und `VaadinRequestInterceptor` für Nachrichten über einen reinen WebSocket-Push-Kanal. Die Prüfung läuft unter dem Session-Lock; bei Ablauf wird der Request verbraucht (Subjekt gelöscht, `SessionExpired`, Vaadin-Session geschlossen, HTTP-Session invalidiert, der Client erhält Vaadins Session-expired-Meldung). Aktivität führt der Listener in einem eigenen Attribut, `getLastRequestTimestamp()` wird nicht mehr herangezogen. Seit **V00.87.00** (SC018, CWE-613) zählen nur noch Signale, die einen Menschen voraussetzen: eine Navigation, die der Browser auslöst (Seitenaufruf oder Neuladen, Router-Link, Vor/Zurück, clientseitige Navigation; eine serverseitige Navigation über `UI.navigate`, Weiterleitung, Fehleransicht oder `refreshCurrentRoute` zählt nicht, etwa aus einem Poll-Listener oder `ui.access`), Benutzereingaben (`pointerdown`, `keydown`, `input` am `body` jeder UI, gedrosselt auf eine Meldung je 30 s, nur `isTrusted`, auch in einem modalen Dialog) und der öffentliche Haken `SessionLifetimeListener.recordUserActivity(VaadinSession)` für Eingaben, die nicht bis `body` aufsteigen. Keine Anfrage zählt durch ihr bloßes Eintreffen, weder über XHR noch über den Push-Kanal; damit verlängern weder Polls noch die `confirmUpdate`-Quittung eines `Grid`, `TreeGrid`, `ComboBox` oder `VirtualList` nach einer Datenaktualisierung per Poll oder Push die Sitzung (bis V00.86.00 galt die Zusage nur für den Poll selbst). Ausnahme: Ein `Page.reload()` aus Servercode lässt den Browser die Seite neu laden; dieser Aufruf ist von einem Neuladen durch den Benutzer nicht zu unterscheiden und zählt. Prüft außerdem den `SessionStore`-Datensatz der aktuellen Session auf Widerruf (JS-SEC-131). Seit **V00.84.30** (SB63, CWE-613) schließt auch die Navigationsprüfung die Vaadin-Session und invalidiert die HTTP-Session bei jedem Ende — Leerlauf, absolute Lebensdauer und Widerruf —, statt das Subjekt nur zu entfernen und die Sitzung mit allen übrigen Tabs anonym weiterlaufen zu lassen; der navigierende Request zeigt noch die Anmeldeansicht, jeder andere Tab erhält mit seiner nächsten Anfrage Session-expired |
| `ApplicationServiceInitListener` | Registriert `LoginListener` als `BeforeEnterListener` pro UI |
| `VaadinSessionSubjectStore` | `SubjectStore`-Default — speichert Subject in `VaadinSession.getAttribute`; seit **V00.85.00** (SB82) beantwortet `currentFederatedLogin()` mit `VaadinFederatedLogin.current()` |
| `VaadinLogoutService<U>` | Vaadin-spezifischer `LogoutService` mit Page-Redirect / Session-Close / HTTP-Invalidate; seit **V00.84** (JS-SEC-084) Komfort-Konstruktoren mit Ziel `/` + `loginRouteName()` (zur Logout-Zeit aufgelöst, statt fest `/login`) und Session-ID im `SessionContext` für `SessionPolicy.onLogout`; seit **V00.84.30** (SB63, CWE-613) schließt der Dienst bei `closeVaadinSessionOnLogout == false` alle übrigen UIs der Sitzung über `VaadinLogoutGateway.closeOtherUis(String)`. Ebenfalls seit **V00.84.30** (SB26, CWE-613/CWE-778): `AllSessionsOfSubject` beendet die Sitzungen des Subjekts tatsächlich — auf diesem Knoten sofort über `VaadinSessionRevocation.terminateAllOf(String)` (benötigt einen `SubjectIdResolver`; die Sitzung des Aufrufers eingeschlossen, sie wird zur Login-Route umgeleitet), auf allen Knoten über `REVOKED`-Datensätze im registrierten Session-Store (Mandant über `useTenant(TenantId)`, Standard `TenantId.DEFAULT`); je widerrufenem Datensatz bzw. je Sitzung einer eigenen Registry genau ein `LogoutPerformed`, je auf diesem Knoten beendeter Sitzung zusätzlich `SessionInvalidated` (Grund `Revoked` über den Datensatz, `LogoutAllSessions` über den Resolver; eine Sitzung kann beide tragen). Eine eigene `SubjectSessionRegistry` (Sieben-Argument-Konstruktor) und registrierte `LogoutListener` werden weiterhin bedient; die Datensätze werden vorher gelesen, sodass auch eine `StoreBackedSubjectSessionRegistry` über denselben Store jede Sitzung einzeln an die Listener meldet. Ohne Resolver, ohne Store, ohne eigene Registry und ohne `LogoutListener` wirft der Aufruf `IllegalStateException`; der Vaadin-Bootstrap meldet dann `logout/all-sessions-ineffective` (WARNING in jedem Modus). Beendet, widerruft und plant der Aufruf keine Sitzung des Subjekts (etwa kein aktiver Datensatz unter dem Mandanten), protokolliert er die Warnung `logout/all-sessions-nothing-ended` ohne Subjekt-Id; lebende Sitzungen anderer Benutzer, auch die des Aufrufers, unterdrücken sie seit RF01 nicht mehr. Findet der Store keinen Datensatz des Subjekts im Mandanten, obwohl auf diesem Knoten Sitzungen endeten, folgt die Warnung `logout/all-sessions-store-revoked-nothing` (andere Knoten werden nicht erreicht). Mehrmandantenfähig über `logoutAllSessions(SubjectId, TenantId)` (RF01): Der Mandant wird je Aufruf übergeben, widerrufen werden die Datensätze dieses Mandanten, und auf diesem Knoten enden nur Sitzungen, die der `SubjectIdResolver` diesem Mandanten zuordnet – `alice` eines anderen Mandanten behält ihre Sitzung; `logout(subjectId, AllSessionsOfSubject)` beendet lokal weiterhin die Sitzungen der Subjekt-Id in jedem Mandanten; `SessionPolicy.onLogout` wird für diesen Scope nicht aufgerufen. Seit **V00.86.00** (RF02, CWE-613) entfernt `logout(…, CurrentSession)` vor dem Leeren des Subjekts die Assurance der Sitzung (`VaadinAuthenticationAssurance.forgetAtLogout()`), auch wenn Vaadin- und HTTP-Sitzung offen bleiben, und markiert die Sitzung; die nächste Passwortanmeldung desselben Subjekts übernimmt damit keinen früheren Schlüsselnachweis mehr, auch nicht, wenn der Store beim Logout ausfiel (die Rotation verwirft dann den Rest, `DISCARDED_AFTER_LOGOUT`) |
| `VaadinLogoutGateway` / `DefaultVaadinLogoutGateway` | Thin Wrapper über `UI.getPage().setLocation`, `VaadinSession.close`, `WrappedSession.invalidate`; seit **V00.84** (JS-SEC-084) `currentSessionId()` (Default-Methode, der Default-Gateway liefert die WrappedSession-ID); seit **V00.84.30** (SB63) `closeOtherUis(String)` (Default-Methode ohne Wirkung; der Default-Gateway schließt unter dem Session-Lock jedes andere UI, entfernt es aus der Sitzung und leitet ein UI mit verbundenem Push vorher auf die Zielroute um) |
| `VaadinAccessContextFactory` | Baut `AccessContext` aus `BeforeEnterEvent`; `subjectId` und `displayName` des `JCustosSubject` seit **V00.84** (JS-SEC-083) aus dem `SubjectIdResolver`, nie aus `toString()` (ohne Resolver: Identitäts-Handle) |
| `VaadinAccessDecisionMapper` / `VaadinNavigationAccessDecisionMapper` | Mappen `AccessDecision` / `NavigationAccessDecision` auf Vaadin-Navigation |
| `JCustosAnnotationScanner` | Scannt Class/Method/AnnotatedElement nach `@JCustosAnnotation`-Meta-Annotation (cached); erbt entlang der Superklassen-Kette **und seit V00.84 entlang der Interfaces** (JS-SEC-081, CWE-862) — die am stärksten abgeleitete Einschränkung gewinnt. Seit **V00.84** außerdem: eine Methode ohne eigene Einschränkung erbt die ihrer Klasse (JS-SEC-070), `scan(Method, Class)` löst eine geerbte oder überschriebene Methode so auf, wie sie auf der übergebenen Klasse läuft (Methode, dann Klasse, dann überschriebene Deklaration — JS-SEC-114), zusammengesetzte Annotationen wirken eine Ebene tief (JS-SEC-154). Seit **V00.84.30** (SB12, CWE-863): Erbt ein Typ ohne eigene Einschränkung von mehreren Obertypen (Oberklasse und Interfaces oder mehrere Interfaces) unterschiedliche Einschränkungen, wirft der Scan eine `IllegalStateException` mit beiden Quellen, statt still die zuerst gefundene zu übernehmen; dasselbe gilt für überschriebene Methodendeklarationen in gleichrangigen Obertypen. Gleiche Einschränkungen, Diamanten über dasselbe Interface und eine von einem abgeleiteten Obertyp überschriebene Einschränkung sind kein Konflikt. Ein solcher Typ muss eine eigene Einschränkung tragen. Ebenfalls seit **V00.84.30** (SB14, CWE-862): Eine mit `@Repeatable` deklarierte Einschränkung, die zweimal an einem Element steht, legt der Compiler als eine Container-Annotation ab; der Scanner erkennt den Container jetzt und wirft eine `IllegalStateException`, statt das Element als unbeschränkt zu behandeln. Das gilt auch für einen von Hand geschriebenen Container mit einem Element und für einen zusammengesetzten Annotationstyp, der die Einschränkung wiederholt trägt. Mehrere Werte gehören in ein Array-Attribut einer einzigen Annotation. Ebenfalls seit **V00.84.30** (SB15, CWE-862): `scan(Method, Class)` findet die Einschränkung an der Methode eines generischen Interfaces oder einer generischen Oberklasse auch dann, wenn die Handler-Klasse die implementierende Methode von einer Basisklasse erbt, die den generischen Typ nicht kennt (`class SinkHandlers extends PlainSink implements Sink<String>`); die Brückenmethoden werden dafür in jedem Typ der Kette gesammelt, nicht nur in der deklarierenden Klasse. Bekannte, sicherheitlich unkritische Überrestriktion: Eine geerbte Überladung, deren Parametertypen die gemeinsame Brückenmethode ebenfalls annimmt, erhält dieselbe Einschränkung. Seit **V00.87** (SL021, CWE-862): Eine Einschränkung, deren `@JCustosAnnotation` keinen Evaluator nennt und nicht als `kind = ADVICE` gekennzeichnet ist, wirft eine `IllegalStateException` mit Annotation und gebundener Klasse – direkt, geerbt und in einer zusammengesetzten Annotation; bis dahin galt das Element als unbeschränkt |
| `RouteRestrictionResolver` ⚠️ (`authorization/impl`) | **V00.84** (JS-SEC-154): löst die Einschränkungen einer Navigation auf — Ziel plus jedes Router-Layout der Kette, alle müssen gewähren; gemeinsame Quelle für `AuthorizationListener`, `LoginListener` und die Start-up-Discovery. Seit **V00.84.30** (SB62): `errorViewLayoutChain(Class)` liefert die Layout-Kette einer Error-View so, wie Vaadin sie bei der Fehlernavigation bildet (`@ParentLayout`-Kette, kein automatisches `@Layout`) |
| `LoginSessionRotation` ⚠️ | **V00.84** (JS-SEC-146, CWE-384): die öffentliche Post-Login-Sequenz `afterLogin(...)` — Session-ID-Rotation, `SessionPolicy.onLogin`, Rotations-Audit, Hook `onSessionRotated`, Security-Version-Snapshot; genutzt von `LoginView` und `AbstractOAuth2CallbackView` (der Callback scheitert geschlossen: ohne Rotation wird der Login zurückgenommen, `SessionInvalidated(RotationAfterLoginFailed)`). Seit **V00.84.30** (SB65, CWE-384) schließt die Sequenz nach dem Wechsel der ID jedes andere UI der Sitzung, entfernt es aus ihr und trennt die Push-Verbindungen, auch die des anmeldenden UI, das sich mit dem neuen Cookie neu verbindet: `changeSessionId()` behält das Sitzungsobjekt, und eine WebSocket-Verbindung ist an dieses Objekt gebunden, nicht an das Cookie. Ein UI, das sich nicht entfernen lässt, gilt als gescheiterte Rotation (`Outcome.rotated() == false`, die Aufrufer beenden die Sitzung); die Anzahl entfernter UIs steht in `Outcome.detachedUis()`, im Log und als zusätzliches `SessionInvalidated(PreLoginUisDetached)` im Audit. Die alte ID wird als abgelöst vermerkt (nur ihre `SessionRef`); `RetiredSessionIdGuard` weist Anfragen ab, die die Sitzung vor der Rotation unter ihr aufgelöst haben und auf die Sperre des Logins warteten. Andere Tabs derselben Sitzung laden nach einem Login neu. Seit **V00.87.00** (SC020, CWE-367) nimmt `afterLogin(hook, expected)` die Sicherheitsversion entgegen, die bei der Prüfung des Nachweises galt, und hält sie als Snapshot fest; eine Erhöhung zwischen Prüfung und Rotation ist damit Drift, die die erste Anfrage der Sitzung findet. `LoginView` liest die Version, sobald `checkCredentials` das Subjekt gebunden hat (mit dem Haken `versionKeyOf(username)` schon vor der Prüfung; eine Erhöhung während der Prüfung verweigert den Login mit `login/credential-changed`, ein abweichender Schlüssel mit `login/version-key-mismatch`), der OAuth2-Callback und die Anmeldung mit Sicherheitsschlüssel lesen sie direkt nach dem Binden; `securityVersionOfBoundSubject()` liefert sie |
| `RetiredSessionIdGuard` ⚠️ | **V00.84.30** (SB65, CWE-384): per `META-INF/services` registrierter `VaadinServiceInitListener`. Nimmt für jede Anfrage, die ein UI anlegen kann (`v-r=init`, Seitenaufruf mit `eagerServerLoad`), die Sitzungssperre vor allen Vaadin-Handlern und hält sie bis zum Ende der Anfrage; legt die Anfrage eine beim Login abgelöste ID vor (angeforderte Session-ID oder Session-Cookie, auch mit Container-Suffix wie `.node0`) und nicht die aktuelle, antwortet er mit `403`, bevor ein UI entsteht. Das UI des Logins und jedes danach angelegte UI der Sitzung erhalten eine Push-Verbindung, die einen Handshake unter der abgelösten ID abweist (Vaadin verbindet unter der Sitzungssperre; ein WebSocket wird an den Cookies seines Handshakes erkannt). Die Sitzung bleibt bestehen, nur die veraltete Anfrage scheitert |
| `VaadinSessionRevocation` ⚠️ (`session/vaadin`) | **V00.84** (JS-SEC-131, CWE-613): `revoke(record)` / `terminate(sessionId, …)` beenden die Live-Session auf demselben Knoten sofort (Subjekt, Snapshot und Token-Credential gelöscht, `SessionInvalidated(Revoked)`, Vaadin-Session geschlossen, HTTP-Session invalidiert); `useSessionStore(store)` registriert den Store für die Prüfung pro Request — der Bootstrap übernimmt diese Registrierung bei `.sessions(s -> s.storeBacked(...))` (`bootstrap-session-revocation`). Vergleicht über `SessionRef`, findet also Datensätze unter Referenz und unter Live-ID. Seit **V00.87** (ER43, CWE-1108) prozessglobal mit Konfliktschutz: ein anderer Store wird mit `IllegalStateException` abgewiesen, `useSessionStore(null)` schaltet die Prüfung mit Warnung ab; ebenso verweigern `SessionManagementContext`, `VaadinRouteContext` und der Vaadin-Bootstrap eine abweichende zweite Konfiguration, bevor sie globalen Zustand ändern |
| `CurrentSubject` ⚠️ (core, `authorization/api`) | **V00.84** (ER30, JS-SEC-097, CWE-1041/CWE-532): die eine Fassade für Subjekt-Lookup und Subjekt-ID — `subjectType()`, `current()`, `currentPropagatingFailures()`, `subjectIdOf(Object)`, `resolvedSubjectIdOf(Object)` (nur der Resolver-Wert, ohne Handle; F21), `currentJCustosSubject()`, `clear()`. Regel: der Wert des registrierten `SubjectIdResolver`; ohne Resolver, bei einem Fehler oder leerem Wert das Identitäts-Handle `SimpleClassName@identityHash`; nie `toString()`, nie leer. Lookups werfen nicht und lesen Fehler als „kein Subjekt“; die Lebensdauerprüfung nutzt `currentPropagatingFailures()`, damit ein unlesbarer Subject-Store den Request weiter stoppt. Genutzt von `VaadinAccessContextFactory`, `SecuredVisibility`, `LoginSessionRotation`/`LoginView`, `SessionLifetimeListener`, `JCustosVersionEnforcerListener`, `AuthorizationListener`, `LoginListener`, der OIDC-Logout-View und `JCustosEnforcer` |
| `VaadinAuditCorrelation` ⚠️ (`net/vaadin`) | **V00.84** (JS-SEC-066): Request-Interceptor, den jCustos-vaadin per `META-INF/services` als `VaadinServiceInitListener` registriert; öffnet für jeden Request den `AuditCorrelation`-Scope und schließt ihn am Ende. Ein Request-Interceptor der Anwendung, der aus einem später geladenen Service-Init-Listener stammt, auditiert ohne ID |
| `RouteNameCheck` ⚠️ (`jCustos-dx-vaadin`) | **V00.84** (JS-SEC-152): prüft einen Routennamen gegen die Route-Registry (`REGISTERED` / `UNREGISTERED` / `UNAVAILABLE`); Grundlage der Bootstrap-Befunde `vaadin/login-route-unresolved` und `vaadin/step-up-route-unresolved`. Die Registry ist auch aus `VaadinServiceInitListener.serviceInit` lesbar, nur nicht außerhalb eines Service (`ServletContextListener`, `main`) |
| `ErrorViewRestrictionCheck` ⚠️ (`jCustos-dx-vaadin`) | **V00.84.30** (SB62, CWE-636/CWE-285): prüft alle in der Route-Registry eingetragenen Error-Views mit `RouteRestrictionResolver` und meldet jede, deren Klasse oder `@ParentLayout`-Kette eine Einschränkung trägt (`check()` liefert `Result<List<RestrictedErrorView>, String>`, Fehlschlag ohne aktuellen `VaadinService`). Grundlage des Befunds `vaadin/error-view-restricted`: WARNING, in STRICT und PRODUCTION ERROR; dieselbe Meldung im `VaadinDiagnosticContributor` |
| `DeniedErrorNavigationException` ⚠️ (`authorization`) | **V00.84.30** (SB62): ungeprüfte Unterklasse von `SecurityException` mit generischer Nachricht `Access denied`; bricht eine abgelehnte Fehlernavigation ab, deren Error-View die laufende Navigation selbst ist |

### Login-View-Features

- Stabile Test-IDs: `loginview-tf-username`, `loginview-pf-password`, `loginview-btn-login`, `loginview-btn-cancel`, `loginview-cb-remember-me`
- Custom-Element-Slot via `setCustomElements(Component)` / `clearCustomElements()`
- LUMO-Theme-Variants vorverdrahtet
- Nach erfolgreichem Login (seit **V00.84** über `LoginSessionRotation.afterLogin(...)`, JS-SEC-146) wird die HTTP-Session-ID zuerst über `HttpServletRequest.changeSessionId()` rotiert (seit **V00.84**, JS-SEC-060, CWE-384; Fallback `VaadinService.reinitializeSession` nur für Nicht-Servlet-Requests), seit **V00.84.30** (SB65) werden danach alle übrigen UIs der Sitzung geschlossen und entfernt und die Push-Verbindungen getrennt; dann folgt `SessionPolicy.onLogin` mit der **neuen** ID (`SessionCreated` trägt die Referenz der überlebenden ID, `SessionRef`), `SessionInvalidated` für die alte ID und der Hook `onSessionRotated(alt, neu)` — dort legen Anwendungen `SessionStore`-Einträge an oder schlüsseln sie um (`SessionStore.rekey`, `SessionRecord.withSessionId`)
- `captureJCustosVersionSnapshot()` (Phase 4c-Followup): wenn sowohl `JCustosVersionStore` als auch `SubjectIdResolver` als SPI registriert sind, liest die View beim erfolgreichen Login die aktuelle `JCustosVersion` und schreibt sie in den `VaadinJCustosVersionContext`. Strict-no-op + exception-swallowing, blockiert den Login-Flow nie.

### Phase-4c JCustosVersion-Enforcement (⚠️)

| Klasse | Zweck |
|---|---|
| `VaadinJCustosVersionContext` (Package `session/vaadin`) | Per-VaadinSession Snapshot-Carrier (`record(subjectId, tenant, snapshot, sessionId)` / `current()` / `clear()`). Survives Session-Rotation. |
| `JCustosVersionEnforcerListener` (`@ListenerPriority(Integer.MAX_VALUE)`) | BeforeEnter-Listener vor `AuthorizationListener`. On Drift: clear snapshot + reroute zur konfigurierten LoginView-Klasse. Seit **V00.84** (JS-SEC-082, JS-SEC-155) auch `RequestHandler` und `VaadinRequestInterceptor`: `register(ServiceInitEvent)` verdrahtet alle drei Eintrittspunkte, dann wird Drift auf jeder Client-Nachricht unter dem Session-Lock durchgesetzt (Subjekt löschen, Snapshot leeren, `SessionStale`, Session schließen, Request verbrauchen — der Client erhält Vaadins Session-expired-Meldung). Seit **V00.84.30** (SB63, CWE-613) schließt und invalidiert auch die Navigationsprüfung die Sitzung bei Drift, sodass die übrigen Tabs ihre geschützten Ansichten nicht anonym weiter bedienen. Seit **V00.85.00** (SB91, CWE-636) markiert `register(...)` den Service (`VersionEnforcement`), und `resolvingPerRequest(supplier, target)` löst den Enforcer erst bei der Prüfung auf |
| `VersionEnforcement` ⚠️ (Package `session/vaadin`) | **V00.85.00** (SB91, CWE-636, CWE-613): Kennzeichen im `VaadinContext`, dass auf dem Service ein `JCustosVersionEnforcerListener` (`markRegistered`/`isRegistered`) bzw. eine `VaadinJCustosVersionChangeBridge` registriert ist. Fehlt der Listener bei registriertem `JCustosVersionStore`, meldet die Diagnose `vaadin/version-enforcer-missing` und der erste Login mit Snapshot eine WARN-Zeile (einmal je Service); der Bootstrap vermerkt im Laufzeitbericht den INFO-Hinweis `vaadin/version-enforcement-needs-listener`. Wer den Listener vollständig von Hand anhängt, ruft `markRegistered(...)` zusätzlich auf |
| `VaadinJCustosVersionChangeBridge` ⚠️ (Package `session/vaadin`) | **V00.84** (R8, JS-SEC-167, CWE-613): beendet eine offene Session, sobald sich die Security-Version ihres Subjekts ändert — ohne auf den nächsten Request zu warten. Als `JCustosVersionChangeListener` eines `ObservableJCustosVersionStore` registriert (`register(ServiceInitEvent, ObservableJCustosVersionStore)`), merkt sie sich den Subjekt-Schlüssel jeder UI und führt bei einer Änderung `UI.access` aus: eine gedriftete Session wird wie bei der Prüfung pro Request beendet (Subjekt, Snapshot und Token-Credential gelöscht, `SessionStale` mit Session-Referenz und offener Route, jede UI der Session per `Page.setLocation` auf das Reroute-Ziel geschickt und gepusht, Session geschlossen, HTTP-Session invalidiert); eine Session ohne Drift bekommt ihre Secured-Komponenten neu ausgewertet. Mit `@Push` verlässt der Browser die Seite ohne Klick; ohne Push endet die Session serverseitig sofort, der Browser erhält beim nächsten Request Vaadins Session-expired-Antwort. `VaadinJCustosStarter.serviceInit(...)` registriert die Bridge, wenn der registrierte Store beobachtbar ist |

### Phase-8a/b Components (`jCustos-vaadin/components/` — ⚠️)

| Klasse | Zweck |
|---|---|
| `SecuredVisibility` + `SecuredVisibilityMode` (HIDE / DISABLE) | Zentraler Decision-Point. `Requirement(requiredRoles, requiredPermissions)` (AND-composed), `Target`-Interface, `apply()` + `isAllowed()`. SPI-backed `currentJCustosView()` resolved via `AuthenticationService.subjectType()` + `SubjectStore` + `AuthorizationService`. Missing SPI → denial. Seit **V00.84**: ohne gebundenes Subjekt wird jede Anforderung abgelehnt, `SecuredUi.requiresRole()`/`requiresPermission()` lehnen ein leeres Array mit `IllegalArgumentException` ab (JS-SEC-135), und eine abgelehnte Komponente ohne `HasEnabled` (`Composite`, eigene `@Tag`-Komponente, `Icon`) wird im HIDE-Modus tatsächlich verborgen (JS-SEC-153). Ebenfalls seit **V00.84**: das Subjekt kommt über `CurrentSubject`, Rollen und Permissions werden vor der Herausgabe der Sicht aufgelöst — ein fehlschlagender `AuthorizationService` lehnt ab, statt aus `apply(...)` zu werfen (JS-SEC-097); `SecuredVisibility.refreshAll(UI)` wertet alle Secured-Bindings einer UI neu aus (JS-SEC-167), innerhalb von `ui.access(...)` aufrufen, etwa nach einer Rollenänderung ohne Versionssprung. Seit **V00.84.30** (SB64, CWE-602, CWE-285) ist eine im HIDE-Modus abgelehnte Komponente mit `HasEnabled` zusätzlich deaktiviert (Rollen-, Permission- und Policy-Pfad): `Tabs`/`TabSheet` übernahmen eine clientseitige Auswahl (`selected`) eines verborgenen, aber aktivierten `Tab` und hängten dessen Inhalt an; eine Auswahl eines deaktivierten `Tab` setzt Vaadin zurück. Eigene `Target`-Implementierungen erhalten im HIDE-Fall `setEnabled(false)` statt `setEnabled(true)`. Die Bindung schützt die Komponente und ihre Kinder, nicht den Inhalt, den ein Elterncontainer ihr zuordnet; den Inhaltscontainer eines gesicherten Reiters mit derselben Anforderung binden. |
| `SecuredBindingRegistry` ⚠️ | **V00.84** (R8, JS-SEC-167): Register pro UI (als Komponentendaten gehalten, Komponenten schwach referenziert) aller Secured-Bindings — `SecuredButton`, `SecuredRouterLink`, `SecuredMenuItem` und die `SecuredUi`-Bindings des Starters inklusive `requiresPolicy(...)`. `refreshAll(UI)` verwirft eingesammelte und inzwischen an eine andere UI gehängte Komponenten und verbirgt eine Komponente, deren Neuauswertung wirft |
| `ComponentTarget` ⚠️ | **V00.84** (ER30, JS-SEC-097): das eine öffentliche `SecuredVisibility.Target` für eine Vaadin-`Component` mit der Semantik von JS-SEC-153; ersetzt die vier bisherigen privaten Adapter |
| `SecuredButton` (Default DISABLE) | Vaadin-Button-Subklasse. Checkt auf Konstruktor und onAttach; `refresh()` für manuelle Re-Checks. |
| `SecuredRouterLink` (Default HIDE) | Vaadin-RouterLink-Subklasse. Router-explicit Konstruktor für headless tests. |
| `SecuredMenuItem.bind(MenuItem, Requirement, …)` | Binding-Helper, da MenuItem vom Parent-MenuBar erzeugt wird (kein Subclass-Pattern möglich). Seit **V00.84** bei jedem Attach neu ausgewertet, wie `SecuredButton` und `SecuredRouterLink` (JS-SEC-167). |
| `SessionManagementView` | Reusable Composite. Grid über `SessionStore.findAll()` (Tenant/Subject/SessionId/Status/Created/LastActivity/Version/Action). Per-Row Revoke via `Consumer<SessionRecord>`. Apps subclassen mit `@Route` + `@RequiresPermission`. **V00.84 (JS-SEC-068, CWE-306):** Drei-Argument-Konstruktor mit `Requirement`; der Revoke-Handler prüft das aktuelle Subjekt serverseitig gegen die Anforderung, auditiert eine Ablehnung als `AccessDenied` und lässt den Store unberührt. **V00.84 (JS-SEC-131):** mit `VaadinSessionRevocation::revoke` als Revoke-Callback beendet „Revoke“ die Session beim Klick; die Spalte „Session id“ zeigt `SessionRef.of(...)` statt der Live-ID. Seit **V00.87.00** (SC019, CWE-639/CWE-668) zeigt und widerruft die Ansicht nur noch die Sitzungen ihres Bereichs `SessionManagementScope`: Standard aller Konstruktoren ist `currentTenant()`, der Mandant des angemeldeten Administrators (`SessionStore.findByTenant`); ein Widerruf lädt den Datensatz neu und wird abgewiesen, wenn der gespeicherte Datensatz fehlt oder einem anderen Mandanten gehört (`AccessDenied` mit `session-management:tenant-mismatch` und dem handelnden Subjekt). Ist kein Mandant bestimmbar, bleibt das Grid leer, ein Hinweis erscheint, und jeder Widerruf wird abgewiesen. Die mandantenübergreifende Verwaltung wählt der Vier-Argument-Konstruktor mit `SessionManagementScope.allTenants()` ausdrücklich; `SessionManagementScope.of(...)` übernimmt den Mandanten aus einer eigenen Ermittlung. Das Grid zeigt höchstens `MAX_LISTED_SESSIONS` (500) Datensätze und sortiert vor dem Kürzen (`LISTING_ORDER`): zuerst `ACTIVE`, dann `EXPIRED`, dann `REVOKED`, jeweils die neuesten zuerst – so bleiben die jüngsten aktiven Sitzungen sichtbar und widerrufbar, auch wenn abgelaufene und widerrufene Datensätze in der Aufbewahrungsfrist des Stores den Rest füllen. Bis V00.86.00 sah jeder Administrator die Sitzungen aller Mandanten. Seit **V00.87.00** (ER45) stammen alle Texte der Ansicht aus dem `I18NProvider` der Anwendung (`vaadin-i18n/translations_*.properties`): Schlüssel `jcustos.sessions.title`, `.description`, `.column.tenant`, `.column.subject`, `.column.session-id`, `.column.status`, `.column.created-at`, `.column.last-activity`, `.column.version`, `.column.action`, `.revoke` sowie die Statusnamen unter `jcustos.sessions.status.active`, `.expired`, `.revoked` (Konstanten `SessionManagementView.KEY_*`, ohne Parameter); ohne Übersetzung bleibt der bisherige englische Text. Die Texte folgen `UI.setLocale`. |
| `LockoutManagementView` | ⚠️ **V00.84.30** (SB07, CWE-645, experimentell): Reusable Composite „Locked Accounts“ über `LoginAttemptAdministration.lockouts(...)` (Scope/Tenant/User/Address/Failures/Locked until/Level/Action), höchstens `MAX_LISTED_LOCKOUTS` (500) Zeilen. Per-Row Unlock über `unlock` bzw. `unlockAddress`, zugeordnet dem aktuellen Subjekt (ohne auflösbares Subjekt verweigert die Policy mit `lockout/missing-actor`). Apps subclassen mit `@Route` + `@RequiresPermission(LoginAttemptAdministration.PERMISSION)`; der Zwei-Argument-Konstruktor mit `Requirement` prüft den Unlock-Handler serverseitig und auditiert eine Ablehnung als `AccessDenied`. Seit **V00.86.00** (S3): Mit `SignInPathPolicies.administration()` zeigt die Ansicht nach „Scope“ die Spalte „Sign-in path“ (Schlüssel `jcustos.lockout.column.path`, Namen unter `jcustos.lockout.path.<code>`), und Unlock hebt nur den Weg der Zeile auf; mit der Verwaltung einer einzelnen Passwort-Policy bleibt die Ansicht unverändert. Seit **V00.87.00** (SC008) zeigt die Spalte „Tenant“ auch bei der In-Memory-Policy den tatsächlichen Mandanten, und Unlock hebt nur die Sperre dieses Mandanten auf; Adresssperren erscheinen unter `default`. Seit **V00.87.00** (SC013, CWE-639) auf den Mandanten des Administrators beschränkt: Jeder Konstruktor ohne Bereich verwendet `SessionManagementScope.currentTenant()` (wie `SessionManagementView`), das Grid listet `lockouts(tenant, 500)`, Unlock lehnt eine Zeile eines anderen Mandanten ab (`AccessDenied` mit `lockout-management:tenant-mismatch`, `REASON_TENANT_MISMATCH`); ohne bestimmbaren Mandanten bleibt das Grid leer (Hinweis `jcustos.lockout.tenant-unresolved`). Ein Administrator des Mandanten `TenantId.DEFAULT` gilt unter `currentTenant()` und `of(...)` als nicht bestimmbar (SB69, Regel aus `JCustosPolicies.sameTenant`; Entscheidung SC013-D2): Grid leer, Hinweis, jedes Entsperren abgelehnt und auditiert. Eine Einzelmandanten-Anwendung übergibt ausdrücklich `SessionManagementScope.currentTenantAllowingDefault()` (neu, `allowsDefaultTenant()`). Neuer Konstruktor `(administration, requirement, scope)`, `scope()`, Texte `jcustos.lockout.description.tenant` und `jcustos.lockout.status.refused-tenant`. `SessionManagementScope.allTenants()` ist die ausdrückliche Wahl einer Betreiberansicht; eine Verwaltung ohne `separatesTenants()` erscheint nur in den Einzelmandanten-Bereichen. |
| `SessionManagementRoute` + `SessionManagementAccess` (`jCustos-dx-vaadin`) | Vom Bootstrap aktivierte Route `/session-management`. **V00.84 (JS-SEC-068):** trägt `@ProtectedBy(SessionManagementAccess)`; der Evaluator prüft die mit `.sessionManagementView(Requirement)` veröffentlichte Anforderung — ohne Anforderung fail-closed (`Forbidden`), ohne Subjekt `Unauthenticated`. `.sessionManagementView()` ohne Anforderung ist deprecated und meldet `session-management-view-without-requirement` (ERROR in PRODUCTION/STRICT, WARNING sonst). Die frühere Deny-by-Default-Ausnahme in `AuthorizationListener` und die Discovery-Ausnahme sind entfallen. Seit JS-SEC-131 ist das echte Beenden der Session (`VaadinSessionRevocation`) der Standard-Revoke der Route. Seit **V00.87.00** (SC019) gilt der Bereich der Ansicht auch für die Route: `.sessionManagementView(Requirement)` beschränkt sie auf den Mandanten des Administrators, `.sessionManagementView(Requirement, SessionManagementScope.allTenants())` öffnet sie für alle Mandanten und meldet `session-management-view-all-tenants` (WARNING); ist im Mandantenbereich kein Mandant bestimmbar, verweigert `SessionManagementAccess` die Navigation mit `session-management:tenant-unresolved`. |

### Vaadin-Starter (`jCustos-vaadin-starter`, seit V00.84 erweitert)

| Klasse | Zweck |
|---|---|
| `VaadinJCustosStarter` (`starter/profile`) | Profile `developmentDefaults()` / `productionDefaults()` / `strictDefaults()`. Seit **V00.84** (JS-SEC-168, CWE-1188) setzen `productionDefaults()` und `strictDefaults()` zusätzlich `.denyByDefault(true)` und, wenn eindeutig, `.loginRoute(...)` — die Route der einen registrierten `LoginView`-Route bzw. der vom registrierten `LoginListener` genannten; `developmentDefaults()` setzt nur den Modus. Ein späteres `.loginRoute(...)` nach `.use(profile)` gewinnt; eine nicht annotierte Route ist unter diesen Profilen erst mit `@PublicRoute` öffentlich |
| `VaadinJCustosStarter.serviceInit(event, rerouteTarget[, options])` (implementiert von `VaadinJCustosServiceInit` ⚠️) | **V00.84** (JS-SEC-168): ein Aufruf aus dem `VaadinServiceInitListener` nach `install()` verdrahtet die Service-Teile (`VaadinJCustosServiceInit.Part`): `JCustosVersionEnforcerListener.register(...)` immer, mit Auflösung des `JCustosVersionStore` je Prüfung (seit **V00.85.00**, SB91: die Reihenfolge von Starter und Bootstrap spielt für die Prüfung keine Rolle mehr), `VaadinJCustosVersionChangeBridge` bei einem zum Aufrufzeitpunkt registrierten `ObservableJCustosVersionStore`, `JCustosErrorHandler.install(...)` und — mit `Options.withOidcSessionRegistry(...)` — `VaadinSessionRegistryCleanup` des OIDC-Moduls (per Name geladen, ohne Abhängigkeit). `Options.defaults().withoutErrorHandler()` lässt den Fehlerbehandler weg. Liefert und loggt die installierten Teile und meldet jeden übersprungenen; handgeschriebene Init-Listener für dieselben Teile entfallen, sonst werden sie doppelt registriert |
| `SecuredUi.action(component, onClick)` ⚠️ (`starter/ui`) | **V00.84** (JS-SEC-168): wertet die Anforderung beim Binden, beim Attach, aus `refreshAll(UI)` **und beim Eintreffen des Klicks** aus. Der Klick eines Subjekts, das sie nicht mehr erfüllt, führt `onClick` nicht aus, wertet das Steuerelement sofort neu aus (Default deaktiviert, mit `hideWhenDenied()` verborgen), wird als `secured-ui/action-refused` geloggt und als `ActionDenied` auditiert; eine werfende Prüfung lehnt den Klick ab. `SecuredUi.button(...).onClick(...)` führt den Klick weiterhin aus, sobald Vaadin ihn zustellt. `SecuredUi.component(...).bind()` wird seit **V00.84** bei jedem Attach neu ausgewertet |
| `JCustosErrorHandler` ⚠️ (`starter/errors`) | **V00.84** (R7, JS-SEC-067, CWE-209): opt-in `ErrorHandler`, `JCustosErrorHandler.install(ServiceInitEvent)` aus dem `VaadinServiceInitListener`; jede danach erzeugte Session bekommt ihn. Fragt zuerst `ErrorHandlerUtil.handleErrorByRedirectingToErrorView(...)` wie Vaadins Default, sodass etwa eine `AccessDeniedException` die `HasErrorParameter`-View erreicht; sonst zieht er eine 16-stellige Base32-Referenz aus `SecureRandom`, loggt `Unhandled error, reference <ref>` mit Stacktrace auf ERROR und zeigt dem Nutzer nur die Referenz (`jcustos.error.reference`, `{0}` = Referenz, sonst englischer Text). Abgebrochene Verbindungen werden nicht gemeldet, der Handler rekursiert nicht; `showReference(UI, String)` überschreibbar |

---

## 9. REST-Adapter

| Klasse | Zweck |
|---|---|
| `RestRequest` / `RestResponse` / `RestHandler` (Interfaces) | Framework-light Abstractions, kein Spring/Jakarta-Servlet-Lock-in; `RestRequest` seit **V00.84** mit `remoteAddress()` als `Optional<String>`, nie leer (JS-SEC-061, SP06) und `headerValues(String)` — `headers()` fügt wiederholte Listen-Header mit `", "` zusammen, ein wiederholter `Authorization`-, `X-Api-Key`- oder `Cookie`-Header wird mit `400` abgelehnt (JS-SEC-113); `RestResponse.header(String, String)` ist seit **V00.87** abstrakt, ein Adapter ohne Implementierung kompiliert nicht mehr und verliert die `WWW-Authenticate`-Challenge nicht still (ER48) |
| `BodyRestRequest` | `RestRequest`-Variante mit Body |
| `BearerTokenExtractor` | Liest `Authorization: bearer <token>` (case-insensitive Scheme); seit **V00.84** kein Token, wenn `Authorization` zweimal ankommt (JS-SEC-113) |
| `RestAuthenticationFilter` | "Authenticated-only" Filter — `401` ohne Subject oder bei abgelaufener Session; rendert über den publizierten Decision-Mapper (Body-Strategie, `WWW-Authenticate: Bearer`) und auditiert `AccessDenied` (`Unauthenticated:no-subject`) bzw. `SessionExpired` (JS-SEC-086); seit **V00.84** auch `401` für eine widerrufene Session (`RestSessionRevocation`, JS-SEC-131); seit **V00.84.30** (SB60, CWE-613) prüft er ohne `SessionMetadata` vom Resolver die absolute Lebensdauer am `createdAt` des gefundenen `SessionStore`-Datensatzes (gilt ebenso für `RestAuthorizationFilter`) |
| `RestAuthorizationFilter` | Annotation-basierter Filter — `200`/Handler, `401 Unauthorized` (no subject), `403 Forbidden` (missing role/permission); emittiert AccessGranted / AccessDenied / SessionExpired. Rendert über den im Konstruktor übergebenen oder den publizierten Decision-Mapper (`RestDecisionContext.mapperOrDefault()`), jedes `401` mit `WWW-Authenticate: Bearer` (JS-SEC-086). Seit **V00.84**: Überladung `authorizeAndHandle(request, response, handler, method, handlerClass)` löst eine geerbte oder überschriebene Handler-Methode auf der Handler-Klasse auf (JS-SEC-114); `401` für eine widerrufene Session (JS-SEC-131); eine Policy-Route verlangt ein Subjekt (JS-SEC-157). Seit **V00.85** (SB86, CWE-863): Der Handler läuft nur bei einer `Granted`-Entscheidung, der der Mapper zustimmt; ein Mapper kann `Granted` mit `false` weiterhin ablehnen, eine Ablehnung mit `true` aber nicht mehr in einen Durchlass verwandeln (WARN `rest/decision-mapper-admitted-denial`, höchstens einmal je Minute) |
| `RestAccessContextFactory` | Baut `AccessContext` aus `RestRequest` (resourceType="rest-endpoint") |
| `HttpStatusDecisionMapper` | `AuthorizationDecision` → HTTP-Status; jedes `Unauthenticated`-401 trägt `WWW-Authenticate: Bearer` (RFC 7235), Step-Up `StepUp method="…"`; Body über die konfigurierte `RestErrorBodies`-Strategie |
| `BootstrapRestStatusMapper` | Bootstrap-spezifisches Status-Mapping |
| `RestHeaders` | Helper für Header-Lookup |
| `RestHeaderLines` ⚠️ | **V00.84** (JS-SEC-113, CWE-348): Helfer für Adapter, die mehrzeilige Header liefern — `joined(...)` baut `headers()` regelkonform, `values(...)` liefert alle Zeilen, `rejectDuplicates(...)` antwortet `400` auf einen wiederholten `Authorization`-, `X-Api-Key`- oder `Cookie`-Header |
| `RestDecisionContext` | Hält den vom Bootstrap publizierten Decision-Mapper; **V00.84** (JS-SEC-086): `mapperOrDefault()` ist öffentlich (publizierter Mapper, sonst `HttpStatusDecisionMapper`) — eigene Ablehnungen eines Handlers laufen über `RestDecisionContext.mapperOrDefault().apply(decision, response)` |
| `RestSessionRevocation` ⚠️ | **V00.84** (JS-SEC-131, CWE-613): Widerrufsprüfung der drei REST-Filter. Mit registriertem `SessionStore` (`.sessions(s -> s.storeBacked(...))` am `RestSecurity.bootstrap()` oder `useSessionStore(...)`) und einem Resolver mit `resolveSessionId` beendet ein `REVOKED`- oder ein gesehener und dann entfernter Datensatz die Session: `401` über den Mapper, `SessionInvalidated(Revoked)`, kein Handler. `EXPIRED` allein beendet nichts, Store-Fehler werden geloggt; Gedächtnis gesehener Datensätze pro Knoten 10 000 (`SEEN_CAPACITY`), für mehrere Knoten `requireRecord(true)` |
| `RestAuditCorrelation` ⚠️ | **V00.84** (JS-SEC-066): `run(request, action)` / `call(request, supplier)` öffnen den `AuditCorrelation`-Scope eines REST-Requests; innerhalb eines bereits geöffneten Scopes gilt dessen ID. `RestAuthenticationFilter`, `RestAuthorizationFilter` und `RestJCustosVersionFilter` entscheiden darin, ebenso `RestSessionRevocation.allow(...)`; eigene Login- oder Token-Handler und eigene Router umhüllen ihren Dispatch damit, wie in `demo-rest` und in den Routern der REST-Skill-Demos |
| `RestOriginGuard` ⚠️ | **V00.84** (JS-SEC-163, CWE-352): Opt-in-Schutz gegen CSRF für REST-Sessions, die auf einem Cookie laufen. Prüft jeden Request mit unsicherer Methode (`GET`, `HEAD`, `OPTIONS`, `TRACE` passieren): `Sec-Fetch-Site: same-origin` oder `none` passiert, sonst muss `Origin` die eigene Herkunft aus `Host` oder einen Eintrag der Allowlist nennen (Schema, Host und Port exakt); `null`, Pfad, User-Info, Query, Fragment und ein wiederholtes `Origin` werden abgelehnt. Ohne beide Header passiert ein Nicht-Browser-Client, außer mit `MissingHeaders.REFUSE`. Ablehnung: `403` über den Decision-Mapper und `AccessDenied` mit `csrf:origin-mismatch`. `RestOriginGuard.sameOrigin()`, `withAllowedOrigins(Set)` (ersetzt den `Host`-Vergleich, hinter einem Proxy nötig), `withMissingHeaders(...)`; `RestSecurity.bootstrap().originGuard(guard)` installiert ihn prozessweit (`install`, `installed`, `reset`, `bootstrap-origin-guard`), der Router ruft `RestOriginGuard.installed()` als ersten Schritt, die drei REST-Filter führen einen installierten Guard vor ihren eigenen Prüfungen aus. Für Bearer-Tokens nicht nötig; `OidcLogoutHandler` nutzt `originAccepted(...)`. Doku: `docs/security/csrf.md` |
| `RestRateLimit` ⚠️ | **V00.84** (JS-SEC-165, CWE-799): `respond(decision, response[, body])` schreibt für `Allowed` nichts und liefert `false`, beantwortet `Throttled` und `Blocked` gleich (429, `Retry-After`, derselbe generische Body) und liefert `true` — `if (RestRateLimit.respond(policy.tryAcquire(key), response)) return;`. Einen REST-Filter für Rate-Limits gibt es nicht |
| `RestThrottleResponses` ⚠️ | **V00.84** (JS-SEC-063): `tooManyRequests(response, retryAfter[, body])` antwortet `429` mit `Retry-After` in ganzen Sekunden, aufgerundet, mindestens 1 (`retryAfterValue`); für das Credential-Check-Gate eines eigenen Login-Handlers und für `RestRateLimit` |
| `RestLockoutAdministrationHandler` ⚠️ | **V00.84.30** (SB07, CWE-645, experimentell): REST-Gegenstück zu `LockoutManagementView` über `LoginAttemptAdministration`. Die Anwendung bindet ihn unter einem Pfad ihrer Wahl ein, z. B. `/admin/lockouts`, und zwar über `guardedBy(RestAuthorizationFilter)`: Die Klasse trägt `@RequiresPermission(LoginAttemptAdministration.PERMISSION)` (`admin:lockouts`), ohne Berechtigung antwortet der Filter `403` und der Handler läuft nicht. `GET` listet die Sperren als JSON (`limit`, Default 100, höchstens 500; mit `user` und optional `tenant` nur die Sperre dieses Kontos), `POST` mit genau einem der Parameter `user` oder `address` (auch der gelistete IPv6-Bereich wie `2001:db8:1:2::/64`) hebt die Sperre auf und antwortet mit dem `UnlockOutcome`. Fehler als JSON `{code, message}`: `lockout/invalid-target` und `lockout/invalid-request` `400`, `lockout/foreign-tenant` `404`, `lockout/missing-actor` `401`, `lockout/store-failed` `503`; andere Methoden `405` mit `Allow: GET, POST`; wiederholte Query-Parameter werden abgewiesen; jede Antwort trägt `Cache-Control: no-store`; Benutzernamen werden JSON-maskiert (auch `<`, `>`, `&`). Das Entsperren wird dem aufgelösten Subjekt zugeordnet. Seit **V00.86.00** (S3): optionaler Parameter `path` (`password`, `security-key`, `totp`, `recovery-code`, `enrolment-link`) beschränkt `GET` und `POST` auf einen Anmeldeweg (bei `GET` gilt `limit` für diesen Weg allein, Sperren anderer Wege verdrängen ihn nicht); ohne `path` listet `GET ?user=` die Sperren des Kontos auf allen Wegen und `POST` hebt alle Wege auf. Jede gelistete Sperre trägt `path`, jedes Ergebnis `paths`; ein unbekannter Weg ist `lockout/invalid-request` `400`. Seit **V00.87.00** (SC013, CWE-639) mandantenbezogen: `new RestLockoutAdministrationHandler(admin, subjects, RestTenantResolver)` beschränkt jede Anfrage auf den Mandanten des Aufrufers (`GET` listet nur ihn, ein abweichender `tenant` ist `403` `lockout/tenant-mismatch`, ein nicht bestimmbarer Mandant `403` `lockout/tenant-unresolved`, beides als `AccessDenied` auditiert; ein Aufrufer, den der Resolver dem Mandanten `TenantId.DEFAULT` zuordnet, gilt ebenfalls als nicht bestimmbar, SB69); der Zwei-Argument-Konstruktor ist der ausdrückliche Einzelmandanten-Bereich und als einziger für `TenantId.DEFAULT` offen; `RestLockoutAdministrationHandler.allTenants(admin, subjects)` ist die ausdrückliche Betreiberkonsole über alle Mandanten (Verhalten bis 00.86.00). Neu: `RestTenantResolver` (`defaultTenant()`, `of(user, subjectIdResolver)`) |
| `RestJCustosVersionContext` + `RestJCustosVersionFilter` (Phase 4c, ⚠️) | Drift-Filter; `RestSubjectResolver.resolveJCustosVersionContext` als opt-in Default-Methode. Bei Drift: `401 + WWW-Authenticate: SessionStale` (RFC 7235-Style) und Audit-Event; Status und Body über den publizierten Decision-Mapper (JS-SEC-086). Seit **V00.84** läuft vor der Drift-Prüfung die Widerrufsprüfung (`RestSessionRevocation`, JS-SEC-131), und das `SessionStale`-Event trägt `sessionReference(sessionId)` statt des Bearer-Tokens (JS-SEC-117). |

### Phase-8d OpenAPI-Metadaten (`jCustos-rest/openapi/` — ⚠️)

| Klasse | Zweck |
|---|---|
| `OpenApiJCustosMetadataGenerator.generate(Class<?>)` | Extrahiert die fünf framework-supplied `@Requires…`-Annotationen aus Handler-Klassen. Produziert eine JSON-freie `HandlerJCustosMetadata`-Struktur, die Apps in ihren eigenen OpenAPI-Build mergen. Custom `@JCustosAnnotation`-Annotationen werden bewusst nicht exportiert (App-spezifische Semantik). Seit **V00.87.00** (SL205, CWE-1068/CWE-684) liefert er zusätzlich `operations`: je öffentlicher Handler-Methode (`getMethods()`, geerbte eingeschlossen) die Regel, die `RestAuthorizationFilter` anwendet – über `JCustosAnnotationScanner.scan(method, handlerClass)` und `RestAuthorizationFilter.isDeclaredPublic(Method, Class)`. Eine Methodeneinschränkung ersetzt die der Klasse (keine UND-Verknüpfung), `@PublicRoute` öffnet eine Methode einer eingeschränkten Klasse, geerbte und überschreibende Methoden tragen die geltende Einschränkung, Überladungen haben eigene Schlüssel, zwei Einschränkungen an einem Element sind `INVALID`; `@ProtectedBy` und eigene Einschränkungen erscheinen als `RESTRICTED_NOT_EXPORTABLE`, nie als offen. Bis V00.86.00 beschrieb die Javadoc eine UND-Verknüpfung, die die Laufzeit nie anwandte. |
| `JCustosRequirement` (Record + sealed `Scheme(PERMISSION \| ROLE \| POLICY)` + `Operator(ALL \| ANY)`) | Ein einzelnes Security-Requirement; Requirements werden nicht kombiniert (SL205) |
| `HandlerJCustosMetadata` (Record) | Class-level + per-method `JCustosRequirement`-Listen (nur zur Information, so wie geschrieben); seit **V00.87.00** `operations` (Schlüssel `OperationSecurity.signatureOf(Method)`) und `operation(Method)` mit der geltenden Regel – Grundlage für den `security`-Abschnitt (SL205-D1) |
| `OperationSecurity` ⚠️ (Record, seit **V00.87.00**) | Signatur, Methodenname, `Access` (`RESTRICTED`, `RESTRICTED_NOT_EXPORTABLE`, `PUBLIC`, `UNRESTRICTED`, `INVALID`), das eine `JCustosRequirement` einer eingeschränkten Operation und der Typ der geltenden Einschränkung |

---

## 10. Standalone-Adapter

| Klasse | Zweck |
|---|---|
| `ThreadLocalSubjectStore` | `SubjectStore`-Default — per-Thread-Bindings, **nicht** inherited; `threadConfined()` liefert `true`. Seit **V00.87** (SL179, CWE-613) beendet `StandaloneLoginFlow.logout()` die Bindungen auf **allen** Threads (`invalidateAll()`, Abmelde-Epoche je Bindung), sodass eine auf einem Pool-Thread vergessene Bindung die Abmeldung nicht überdauert; `ThreadLocalSubjectStore.perThreadLogout()` behält für Server mit einem Benutzer je Thread die frühere Abmeldung nur des aufrufenden Threads |
| `SubjectBinding.runAs` / `callAs` / `wrap` | Seit **V00.87** (SL179, CWE-613, CWE-226): bindet ein Subjekt für die Dauer einer Aufgabe und stellt im `finally` den vorherigen Zustand des Threads wieder her (auch bei Ausnahme); der threadgebundene Token-Slot wird bei einem anderen Subjekt während der Aufgabe geleert und danach wiederhergestellt. Nach einer Abmeldung während der Aufgabe bleibt der Thread ohne Subjekt; ein Store, den alle Threads teilen, wird nicht beschrieben (`standalone/subject-binding-shared-store`, einmalige Warnung) |
| `StandaloneThreadPropagationContext.wrap(executor)` | dx-standalone: übergibt mit `.threadPropagation(t -> t.inheritOnSubmit())` das Subjekt des Einreichers an den Worker-Thread. Seit **V00.87** (SC017, CWE-613, CWE-488) läuft die Aufgabe auf einem Pool-Thread genau mit dem Zustand des Einreichers (ein anonymer Einreicher ergibt eine anonyme Aufgabe), und der Pool-Thread behält danach keine Bindung, auch keine, die die Aufgabe selbst gesetzt hat (Anmeldung im Hintergrund), und keinen Token im threadgebundenen Slot; eine Abmeldung in der Aufgabe bleibt wirksam. Nur eine Aufgabe auf dem einreichenden Thread (direkter oder Caller-runs-Executor) erhält danach den eigenen Eintrag des Einreichers zurück; zuvor setzte der Wrapper den vorherigen Eintrag des Pool-Threads wieder ein. Seit **V00.84.30** (SB59, CWE-362, CWE-613) nur in einen threadgebundenen Store (`SubjectStore#threadConfined()`); einen Store, den alle Threads teilen, lässt der Wrapper unverändert (einmalige Warnung je Prozess) — zuvor hob das Zurückschreiben eine Abmeldung auf und ersetzte die Identität des nächsten Benutzers. Der Bootstrap meldet die Kombination als `standalone/thread-propagation-with-shared-store` (ERROR in STRICT/PRODUCTION, sonst WARNING) |
| `StandaloneLoginFlow<T, U>` | Login-Treiber: konsultiert `LoginAttemptPolicy` → `AuthenticationService` → bindet Subject → emittiert `LoginSucceeded`; `LoginFailed` publiziert seit **V00.84** die Policy in `recordFailure` (Grund `REASON_NO_SUBJECT` bzw. `REASON_CREDENTIALS_REJECTED`), der Flow selbst nur für einen Login, den die Policy nach der Prüfung verweigert (JS-SEC-123). Eine vom KDF-Limiter abgewiesene Prüfung gibt den Versuch zurück, zählt keinen Fehlschlag und reicht `CredentialVerificationUnavailableException` an den Aufrufer weiter (JS-SEC-126). Seit **V00.84** betritt der Flow nach `beforeAttempt` das `CredentialCheckGate` der Policy; ein zurückgestellter Login wirft `CredentialCheckDeferredException` mit `retryAfter()` (JS-SEC-063) |
| `SecuredProxy.wrap(Interface, impl)` | JDK Dynamic Proxy — enforce per Methode oder Klasse via `JCustosEnforcer.enforce(method, declaringClass)`; Einschränkungen auf Super-Interfaces werden vererbt, und unter `setDenyByDefault(true)` wird eine Methode ohne Einschränkung abgelehnt, sofern sie oder ihr Interface nicht `@PublicRoute` trägt (seit V00.84, JS-SEC-081); eine geerbte Methode wird seit V00.84 so geprüft, wie sie auf der übergebenen Klasse läuft (`JCustosAnnotationScanner.scan(Method, Class)`, JS-SEC-114). Seit **V00.87** (SC012, CWE-863) läuft eine nicht überschriebene Default-Methode nach ihrer eigenen Prüfung auf dem Proxy (`InvocationHandler.invokeDefault`), sodass ihre Aufrufe über `this` mit der Einschränkung der aufgerufenen Methode geprüft werden; zuvor lief ihr Rumpf auf dem Delegate, und eine `@RequiresRole("ADMIN")`-Methode lief ungeprüft. Überschreibt der Delegate die Methode in einem Sub-Interface, das der Proxy nicht implementiert, wird der Aufruf mit `IllegalStateException` abgelehnt. Ist der Delegate selbst ein JDK-Proxy (`PropagatingProxy`, Metrik- oder Logging-Proxy), wird eine Default-Methode nach ihrer eigenen Prüfung ebenfalls mit `IllegalStateException` abgelehnt (SC012-D3), weil der innere Proxy ihren Rumpf an sich selbst ausführen würde; `PropagatingProxy.wrap(I, SecuredProxy.wrap(I, impl))` behält alle Prüfungen. Ein handgeschriebener Decorator, der eine Default-Methode an einen anderen Proxy weiterreicht, ist nicht erkennbar |
| `SecuredProxy.requireAllowed(Class, methodName)` / `requireAllowed(Class, methodName, parameterTypes...)` | Single-shot Enforcement für Lambdas/Callbacks. Seit **V00.87** (ER41, CWE-863) muss der Name genau eine von der Klasse deklarierte Methode bezeichnen (Bridge- und synthetische Methoden zählen nicht); bei mehreren Überladungen wirft die Variante ohne Parametertypen `IllegalArgumentException` und prüft nichts — zuvor entschied die unbestimmte Reihenfolge von `getDeclaredMethods()`, welche Überladung geprüft wurde. Die Variante mit Parametertypen löst die Methode über `getDeclaredMethod` auf |
| `LoginResult<U>` (sealed) | `Success` / `Rejected` / `LockedOut` |

---

## 10b. Method Security via Annotation Processor (`jCustos-processor`)

| Klasse / Datei | Zweck |
|---|---|
| `@Secured` (in jCustos-core, `…/authorization/annotations`) | Compile-Time-Trigger — markiert eine **konkrete Klasse** für die Wrapper-Erzeugung. `RetentionPolicy.SOURCE`, Target `TYPE`. |
| `SecuredAnnotationProcessor` | `BasicStaticProxyAnnotationProcessor<Secured>` aus `com.svenruppert:proxybuilder:00.11.01`. Generiert `<Type>Secured extends <Type>` und setzt vor jedes `super.<method>(…)` den Aufruf `JCustosEnforcer.enforce(Method, Class)`, wie bei `SecuredProxy`. Seit **V00.84** (JS-SEC-156, JS-SEC-159) lief darüber alles, was das native Mapping nicht abdeckte — `@ProtectedBy`, eigene `@JCustosAnnotation`-Annotationen, zusammengesetzte und von Supertypen geerbte Einschränkungen, Methoden ohne Einschränkung (Deny-by-Default) —, seit **V00.84.30** auch `@RequiresPolicy` (SB11) und die bisher nativ auf `JCustosEnforcer.require…(…)` abgesenkten `@RequiresRole`, `@RequiresPermission`, `@RequiresAllPermissions` und `@RequiresAnyPermission` (SB13, CWE-778): Wrapper und Proxy entscheiden und auditieren damit jeden Aufruf gleich (`AccessGranted`/`AccessDenied`, Route `<Klasse>#<Methode>`). Seit **V00.84.30** (SB14) zählt jedes Element einer Container-Annotation einer `@Repeatable`-Einschränkung als eigene Einschränkung: Eine wiederholte Einschränkung, auch über einen zusammengesetzten Annotationstyp, und ein von Hand geschriebener Container führen zu `processing/multiple-security-annotations`. Seit **V00.84.30** (SB44, CWE-862) schreibt der Processor den Wrapper selbst: Ist sein Name in der Kompilierung bereits belegt — eine von Hand geschriebene oder liegen gebliebene Klasse, ein veralteter generierter Wrapper unter den Compiler-Eingaben, eine zweite `@Secured`-Klasse mit demselben `@ProxyName` —, bricht die Kompilierung mit `processing/wrapper-not-written` an der `@Secured`-Klasse ab, statt die vorhandene Klasse ohne Guards an Stelle des Wrappers zu übersetzen. Ein Wrapper eines früheren Builds, der nur in der Klassenausgabe liegt, wird wie bisher ersetzt. Der Wrapper-Index führt eine Klasse erst, wenn ihr Wrapper geschrieben ist, und nennt den tatsächlich geschriebenen Namen (auch mit `@ProxyName`). Marker am Wrapper: `@GeneratedByProxyBuilder(processor, sourceClass, proxyBuilderVersion="00.11.00", date, comments)` (RUNTIME-reflectable via `proxybuilder-annotations`) + `@DelegatesTo("Owner#method(params)")` pro generierter Methode. |
| `META-INF/services/javax.annotation.processing.Processor` | Registriert den Processor für `javac` / Maven-Compiler. |
| `JCustosEnforcer` (in jCustos-core) | Zentrale Enforcement-API, geteilt mit `SecuredProxy`. Methoden: `requirePermission`, `requireAllPermissions`, `requireAnyPermission`, `requireRole`, `requireAnyRole`, `requirePolicy`; plus die Generic-`enforce(Method, Class)` für den Dynamic-Proxy-Pfad. Seit **V00.84.30** (SB11) ist `requirePolicy(…)` die Prüfung für handgeschriebene Aufrufer mit selbst gewähltem Kontext und schreibt je Aufruf ein `PolicyEvaluated`-Audit-Ereignis; `requirePolicy(String)` prüft kontextfrei (Operation `"invoke"`, Ressourcenname = Policy-Name) und ist **nicht** gleichwertig zu `@RequiresPolicy`. Wirft `AccessDeniedException` on deny. Seit **V00.84**: unter Deny-by-Default wird ein Element ohne Einschränkung abgelehnt, sofern es oder seine Klasse nicht `@PublicRoute` trägt (JS-SEC-081); `requirePolicy` wirft ohne Subjekt, außer die Policy erlaubt anonyme Aufrufe (JS-SEC-157). Seit **V00.84.30** (SB13, CWE-778) werden die Entscheidungen auditiert: `enforce` schreibt je Entscheidung `AccessGranted` oder `AccessDenied`, die expliziten Prüfungen und `requirePolicy` schreiben bei Ablehnung `AccessDenied`, eine durch Ausnahme abgelehnte Prüfung `AccessDenied` mit `Misconfigured:<Ausnahmeklasse>` (Tabelle der Audit-Ereignisse oben). Die expliziten `require*`-Prüfungen sind seitdem für handgeschriebene Prüfungen im Methodenrumpf gedacht; generierte Wrapper rufen `enforce` auf. |

Konsumenten binden das Modul über `<annotationProcessorPaths>` in
`maven-compiler-plugin` ein — nie als reguläre Compile-Dependency, da
der Processor selbst zur Runtime nicht im Classpath stehen muss. Die
generierte `<Type>Secured`-Klasse hat **keine** Restanforderungen ans
Konsumenten-Projekt außer den Markern `@GeneratedByProxyBuilder` /
`@DelegatesTo` aus `proxybuilder-annotations`: Konsumenten deklarieren
`com.svenruppert:proxybuilder-annotations:00.11.01` als Compile-Dependency
und schließen `io.dropwizard.metrics` und `com.squareup:javapoet` davon aus
(seit **V00.84**, JS-SEC-141; `demo-standalone` zeigt die Deklaration).

Annotation-Mapping (Method-Level wins über Class-Level). Seit **V00.84.30** erzeugt der Processor für jede Annotation denselben Aufruf `JCustosEnforcer.enforce(JCUSTOS_GUARD_METHOD_<n>, <Type>.class)`; der Laufzeit-Scanner wählt die Einschränkung und den Evaluator wie bei `SecuredProxy`. Die Tabelle nennt die Absenkung bis V00.84.20; bestehende Wrapper behalten sie bis zur Neukompilierung:

| Annotation | Generierter Enforcer-Call bis V00.84.20 | seit V00.84.30 |
|---|---|---|
| `@RequiresPermission("a")` | `JCustosEnforcer.requirePermission("a")` | `enforce(Method, Class)` (SB13) |
| `@RequiresPermission({"a","b"})` | `JCustosEnforcer.requireAllPermissions("a","b")` | `enforce(Method, Class)` (SB13) |
| `@RequiresAllPermissions({"a","b"})` | `JCustosEnforcer.requireAllPermissions("a","b")` | `enforce(Method, Class)` (SB13) |
| `@RequiresAnyPermission({"a","b"})` | `JCustosEnforcer.requireAnyPermission("a","b")` | `enforce(Method, Class)` (SB13) |
| `@RequiresRole("ADMIN")` | `JCustosEnforcer.requireRole("ADMIN")` | `enforce(Method, Class)` (SB13) |
| `@RequiresRole({"A","B"})` | `JCustosEnforcer.requireAnyRole("A","B")` | `enforce(Method, Class)` (SB13) |
| `@RequiresPolicy("p")` | `JCustosEnforcer.requirePolicy("p")` mit Operation `"invoke"` und ohne Audit-Ereignis | `enforce(Method, Class)` (SB11): Operation = Methodenname, Ressourcenname = `@Secured`-Klasse, `PolicyEvaluated`-Audit-Ereignis wie bei `SecuredProxy` |

Seit V00.84.30 (SB13, CWE-778) schreibt der Wrapper damit für jede Einschränkung dieselben Audit-Ereignisse wie `SecuredProxy`: je Aufruf ein `AccessGranted` oder `AccessDenied` mit Route `<@Secured-Klasse>#<Methode>` und denselben Grundschlüsseln. Die Meldung einer `AccessDeniedException` aus einem neu generierten Wrapper ist die des Evaluators (z. B. `Missing required role` statt `None of the candidate roles held: ADMIN`).

Diagnostics für `@Secured` auf `final` Klassen oder Method-Security-
Annotationen auf `final`/`private`/`static`-Methoden werden vom
proxybuilder-Base-Processor als `Diagnostic.Kind.ERROR` emittiert.
Seit **V00.84** (JS-SEC-156) meldet `jCustos-processor` zusätzlich selbst:
eine Einschränkung auf einer Methode, die der Wrapper nicht überschreibt
(`final`, `static`, `private`, `protected`, package-private, eine
`Object`-Methode, per `@SkipProxy` oder `excludeMethodNames`
ausgeschlossen), ist der Compile-Fehler
`processing/unenforceable-security-annotation`; eine native und eine
eigene (oder zusammengesetzte) Einschränkung auf einem Element sind
`processing/multiple-security-annotations`. Außerdem seit **V00.84**
(JS-SEC-156, JS-SEC-159): Eine nicht annotierte Überschreibung einer
eingeschränkten Supertyp-Methode, die der Wrapper auslässt, und eine
Klassen-Einschränkung auf einer ausgeschlossenen öffentlichen Methode
ergeben ebenfalls `processing/unenforceable-security-annotation`; eine
ausgeschlossene öffentliche Methode ganz ohne Einschränkung ergibt die
Warnung `processing/deny-by-default-not-applied`; eine Einschränkung, die
über mehr als eine Ebene zusammengesetzt ist, ergibt
`processing/nested-composed-security-annotation`. `@PropagateToken` zählt
nicht als Einschränkung.

---

## 11. Subject-Stores im Vergleich

| Adapter | Implementation | Scope | Inheritance |
|---|---|---|---|
| Vaadin | `VaadinSessionSubjectStore` | Vaadin-Session-Attribute | Folgt der VaadinSession |
| REST | anwendungsdefiniert via `RestSubjectResolver` | Pro Request | — |
| Standalone | `ThreadLocalSubjectStore` | Per-Thread | **Nicht** inherited (by design) |

---

## 12. First-Run-Bootstrap

| Komponente | Zweck |
|---|---|
| `BootstrapMode` (enum) | `TRANSIENT_CONSOLE` / `PERSISTENT_FILE` / `DISABLED` |
| `BootstrapConfigurationLoader` | Lädt aus sysprop `security.bootstrap.*` > env > defaults |
| `BootstrapStateService` | `bootstrapRequired()` / `hasAdministrator()`; seit **V00.87.00** (ER38) ein `BootstrapStateTracker`. Mit einem `BootstrapStateStore` (Konstruktor `(adminStore, mode, stateStore, tenant, clock)`) hält der Dienst zusätzlich einen dauerhaften Abschlussvermerk: Ist er gesetzt, bleibt die Einrichtung auch ohne Administrator geschlossen (Entscheidung ER38-D2); ohne Store entscheidet wie bisher allein der Administratorbestand. Die Persistenz-Demos (`demo-jcustos-*-persistence`, `demo-jcustos-*-hardening`) und die `BootstrapWiring`-Vorlagen der Persistenz-Skills verwenden den Store der Framework-Ablage (`EclipseStoreJCustosStorage.bootstrapStateStore()`); die In-Memory-Demos behalten den Zweiargument-Konstruktor |
| `BootstrapTokenStore` (SPI) | In-Memory oder File-backed (`./data/bootstrap.token`, POSIX 0600); eine untergeschobene oder zu weit berechtigte Token-Datei wird seit **V00.84** nicht übernommen, ein Erstellungszeitpunkt mehr als fünf Minuten in der Zukunft gilt als abgelaufen (JS-SEC-130) |
| `BootstrapTokenGenerator` | 25-stelliger XXXX-XXXX-…-XXXX-Token, kryptographisch sicher |
| `BootstrapTokenOutput` (SPI) | Console (TRANSIENT) oder File (PERSISTENT) |
| `BootstrapStartup.initializeIfRequired` | Wird beim Service-Init aufgerufen; throw bei `DISABLED && !hasAdmin`; seit **V00.87.00** (SL002) entfernt der Start ein verbliebenes Token, wenn keine Einrichtung offen ist (`bootstrap/stale-token-removed`, Audit `BootstrapTokenDiscarded`), und bricht im Modus `PERSISTENT_FILE` ab, wenn das Löschen scheitert; Überladung mit `Clock` (SL005) |
| `InitialAdminBootstrapService.createInitialAdmin(...)` | Validiert Token, Username (`[A-Za-z0-9._-]{1,64}`), Passwort-Policy; auditiert `BootstrapAdminCreated` / `BootstrapTokenRejected`, seit **V00.87.00** (SL001) mit der Client-Adresse aus `CreateInitialAdminCommand.clientAddress()` und zusätzlich `BootstrapSetupRejected` für Abweisungen nach gültigem Token (`InvalidUsername`, `PasswordPolicyViolation`, `InternalError`); seit **V00.87.00** (ER38) vermerkt der Dienst den Abschluss über `BootstrapStateTracker.recordCompletion()` vor dem Invalidieren des Tokens und beantwortet nach `Created` jeden weiteren Aufruf derselben Instanz mit `AlreadyInitialized` |
| `AdministratorAccountStore` (SPI) | Persistierung des Admins; im demo-vaadin ein `VaadinAdministratorAccountStore` |
| Konfigurierbare TTL für Token (Default 24 h, `PT24H`; `security.bootstrap.token.ttl` / `SECURITY_BOOTSTRAP_TOKEN_TTL`) | seit **V00.87.00** (SL005): Dienst aus derselben `BootstrapConfiguration` bauen wie den Start (`new InitialAdminBootstrapService(..., config[, clock])`); der Fünf-Argument-Konstruktor setzt fest 24 h und ist `@Deprecated(forRemoval = true)` |
| Single-use: Token wird auf `Created` invalidiert | |

---

## 13. Demos — Feature-Matrix

### `demo-vaadin` (Standalone, lokale Auth)

| Feature | Pfad / Klasse |
|---|---|
| Login-View mit Custom-Select | `/login` (`MyLoginView`) |
| Bootstrap-Setup | `/setup` (`SetupView`) |
| AppLayout mit Drawer-Tabs | `/` (`MainView`) — Home / Admin / User roles / Audit log / Nerd Zone / My Area / Public / Playground |
| Role-Admin-UI mit Create/Delete/Assign/Revoke | `/admin/roles` (`AdminRolesView`) |
| Audit-Grid mit Type-Filter | `/audit` (`AuditView`) |
| Rollen | ADMIN, Q_ADMIN, NERD, USER, NOBODY |
| Permissions | `demo:view`, `demo:edit`, `demo:admin`, `audit:read`, `admin:roles` |
| Lockout-Banner mit `formatDuration` | s / min / min+s / h / h+min |
| B3-Rotation auf Login-Success | via `TimeoutSessionPolicy.Config.rotateSessionAfterLogin=true` |

### `demo-rest` (JDK HttpServer + CLI)

| Endpoint | Methode | Auth | Zweck |
|---|---|---|---|
| `/api/bootstrap/status` | GET | open | Bootstrap-Status |
| `/api/bootstrap/admin` | POST | bootstrap-token | Initial-Admin anlegen |
| `/api/login` | POST | open | Token holen (Ratenbegrenzung je Adresse) |
| `/api/jwt/demo` | POST | JWT im `Authorization`-Header | JWT gegen den konfigurierten `JwtValidator` prüfen |
| `/api/logout` | POST | bearer-token | Token revoken |
| `/api/me` | GET | bearer-token | Aktuelles Subject |
| `/api/operations` | GET | bearer-token | Erlaubte Operationen für Subject |
| `/api/documents` | GET / POST | `document:read` / `document:create` | Dokumente listen / anlegen |
| `/api/documents/{id}` | DELETE | `document:delete` | Dokument löschen |
| `/api/documents/inspect` | GET | `document:read` oder `document:create` (`@RequiresAnyPermission`) | Dokument-Übersicht |
| `/api/owned-documents/{id}` | GET | Richtlinie `document.owner-or-admin` (`@RequiresPolicy`) | Dokument des Eigentümers |
| `/api/password-reset/request` | POST | open, Drossel | Reset-Link anfordern; Antwort stets `{"subjectId","status":"accepted"}`, das Token geht an den `JCustosNotificationSender` |
| `/api/password-reset/consume` | POST | Reset-Token im Rumpf, Drossel | Reset-Link einlösen |
| `/api/auth/token/issue` | POST | bearer-token oder API-Schlüssel | Refresh-Token-Paar für das angemeldete Subject |
| `/api/auth/token/refresh` | POST | Refresh-Token im Rumpf, Drossel | Paar rotieren |
| `/api/auth/token/revoke` | POST | Refresh-Token im Rumpf, Drossel | Refresh-Token widerrufen |
| `/api/admin/status` | GET | `admin:access` | Admin-Status |
| `/api/admin/users` | GET / POST | `admin:roles` | User listen / anlegen |
| `/api/admin/users/{username}` | PUT / DELETE | `admin:roles` | Rolle setzen / User löschen |
| `/api/audit` | GET | `audit:read` | Audit-Events (Query-Params `type`, `subject`) |
| `/api/admin/api-keys` | POST | `admin:roles` | API-Schlüssel ausstellen (`X-Api-Key`); ⚠️ **V00.84.30** (SB32): nur für ein bestehendes Konto, Ablauf nach höchstens 90 Tagen (`expiresAt` kürzt) |
| `/api/admin/api-keys/revoke` | POST | `admin:roles` | API-Schlüssel widerrufen |

⚠️ **V00.84.30** (SB32, CWE-613, CWE-269): Rechteentzug beendet beide Zugangswege. Löschen
oder Herabstufen eines Benutzers erhöht seine `JCustosVersion` und widerruft die API-Schlüssel
des Kontos, seine Refresh-Tokens und Passwort-Reset-Links; verliert das Konto `admin:roles`
(oder wird es gelöscht), auch alle Schlüssel, die es ausgestellt hat – samt Schlüsseln, die mit
einem dieser Schlüssel ausgestellt wurden. Der Subject-Resolver prüft jeden Schlüssel bei jeder
Verwendung gegen das Konto (gelöscht → `401`, `ApiKeyDenied` mit Grund `SubjectRemoved`),
gewährt nur die Schnittmenge aus Schlüssel-Scopes und Rollenrechten und liefert dem
`RestJCustosVersionFilter` den Versionsstand bei Ausstellung – jede spätere Versionserhöhung
beantwortet den Schlüssel mit `401 SessionStale`. Beim Löschen entfallen auch die Dokumente
des Kontos, damit ein späteres Konto gleichen Namens nichts erbt. Ein Statuswechsel über den
`CredentialLifecycleService` (deaktiviert, gesperrt, kompromittiert) widerruft ebenfalls die
Schlüssel des Kontos und die von ihm ausgestellten Schlüssel. Wird das Konto oder ein
ausstellender Administrator während der Ausstellung gelöscht oder herabgestuft, widerruft
`createApiKey` den neuen Schlüssel sofort und antwortet mit `409`. Bis V00.84.20 blieben
Schlüssel eines gelöschten oder herabgestuften Kontos unbefristet gültig.

⚠️ **V00.84.30** (SB33, CWE-613, CWE-770): Der Leerlauf-Timeout wirkt dauerhaft.
`DemoSubjectResolver.resolveSessionMetadata` liefert `lastActivityAt` wie vor der Anfrage und
befragt selbst die registrierte `SessionPolicy`; eine Sitzung, die sie nicht als `Active`
bewertet (jenseits von Leerlaufzeit oder absoluter Lebensdauer), wird bei der ersten
abgewiesenen Anfrage widerrufen (Token und `SessionRecord`), jede Wiederholung mit demselben
Token erhält `401`. Die Methode liest dabei nur; Aktivität wird erst vermerkt, nachdem der
REST-Filter die Anfrage angenommen hat (`DemoSubjectResolver.recordActivity`, siehe SB39).
Bis V00.84.20 frischte die abgewiesene Anfrage selbst `lastActivityAt` auf, und schon
der nächste Versuch wurde wieder bedient. Zusätzlich widerruft `DemoTokenStore` bei jeder
Anmeldung alle Tokens, die die Richtlinie nicht mehr als `Active` bewertet
(`revokeExpired(SessionPolicy)`, neuer Konstruktor mit Richtlinien-`Supplier`), samt
Sitzungsdatensätzen – auch die wegen Versionsdrift abgewiesenen Tokens, sobald sie im Leerlauf
ablaufen. Die REST-Skill-Demos und die Skill-Vorlage `MyRestSubjectResolver` folgen demselben
Muster: `resolveSessionMetadata` liest nur und widerruft eine abgelaufene Sitzung; erst der
`Router` ruft nach der Annahme `TokenStore.touch` auf, und `touch` lässt eine Sitzung, die die
Richtlinie nicht als `Active` bewertet, unverändert.

⚠️ **V00.84.30** (SB39, CWE-613): Nur eine angenommene Anfrage verlängert die Sitzung.
`DemoSubjectResolver.resolveSessionMetadata` liest nur noch und vermerkt keine Aktivität mehr;
der `DemoHttpRouter` ruft die neue Methode `DemoSubjectResolver.recordActivity(RestRequest)`
erst im Handler auf, den der REST-Filter nach seiner Entscheidung aufruft. Eine mit `401` oder
`403` abgewiesene Anfrage lässt `lastActivityAt` unverändert; bis V00.84.20 verlängerte auch eine
Anfrage ohne die nötige Berechtigung die Sitzung. `recordActivity` lässt eine Sitzung, die die
`SessionPolicy` als abgelaufen bewertet, unberührt. Die REST-Skill-Demos und die Vorlagen
`Router`, `MyRestSubjectResolver` und `TokenStore` der Skill `jcustos-rest` folgen demselben
Muster: Der `Router` ruft `TokenStore.touch` nach der Annahme auf einer eingeschränkten Route
auf, `touch` liefert jetzt `boolean` statt `Optional<Session>`. Aus den Vorlagen erzeugte
Anwendungen übernehmen die Änderung von Hand.

⚠️ **V00.84.30** (SB34, CWE-645, CWE-307): `-Djcustos.demo.rest.trusted-proxies` (IP-Literale
oder CIDR-Bereiche, kommagetrennt) registriert beim Start
`ClientAddressResolver.trustedProxies(...)`, sofern noch kein Resolver registriert ist; ein
ungültiger Eintrag verweigert den Start. Ohne die Eigenschaft bleibt der Verbindungs-Peer die
Client-Adresse, und der Start protokolliert eine Warnung: Alle Anmeldungen über eine vorgeschaltete
Schicht fallen dann in einen Zähler (Missbrauchssperre ab 120 Versuchen pro Stunde).

⚠️ **V00.85.00** (SB73, NB03; CWE-306, CWE-640, CWE-770, CWE-203): Die öffentlichen Routen
geben keine Zugangsdaten mehr an anonyme Aufrufer heraus und sind begrenzt.

- `POST /api/auth/token/issue` liegt hinter dem `RestAuthenticationFilter` und stellt das Paar
  nur für das angemeldete Subject aus; ohne Anmeldung `401`, eine abweichende `subjectId` im
  Rumpf `403`. Der Rumpf darf leer sein. Bis V00.84.30 war die Route anonym und stellte für
  jede genannte `subjectId` ein Paar mit 30 Tage gültigem Refresh-Token aus.
- `POST /api/password-reset/request` antwortet für bekannte und unbekannte Konten gleich
  (`200`, `subjectId`, `status: accepted`) und liefert das Klartext-Token nicht mehr aus. Es
  geht an den `JCustosNotificationSender`, in der Demo an einen protokollierenden Ausgang
  (`DemoNotificationOutbox`, maskiert im Log, über HTTP nicht erreichbar). Bis V00.84.30
  enthielt die Antwort `token` und `expiresAt`: Wer einen Benutzernamen kannte, erhielt einen
  gültigen Reset-Link. Nur der Entwicklungsschalter
  `-Djcustos.demo.insecure-reset-token-echo=true` stellt die beiden Felder wieder her; der
  Start protokolliert dann eine Warnung.
- Reset-Anforderung, Reset-Einlösung und die Token-Routen zählen je Client-Adresse (eigene
  Schlüssel `reset:ip:`, `reset-consume:ip:`, `token:ip:`, je 60 Anfragen pro Minute) und
  antworten darüber mit `429` und `Retry-After`. Eine abgewiesene Anforderung verdrängt den
  ausstehenden Link nicht; die Drossel `RESET_REQUEST` des Reset-Dienstes je Konto (SB17)
  bleibt davor bestehen.
- Der Router liest höchstens 64 KiB Rumpf und antwortet bei mehr mit `413`; eine `subjectId`
  über 256 Zeichen oder mit Steuerzeichen ergibt `400`.
- Ein Hintergrund-Thread entfernt alle fünf Minuten abgelaufene Refresh-Tokens und
  Reset-Links und endet mit `stop()`.

Migration: Clients von `token/issue` melden sich vorher an und senden das Bearer-Token mit.
Integrationstests lesen das Reset-Token aus dem Benachrichtigungskanal statt aus der Antwort.
Es ändert sich keine Bibliotheks-API; `DemoHandlers` erhält zwei Konstruktoren mit der
zusätzlichen Ratenbegrenzung und `enableInsecureResetTokenEcho()`.

⚠️ **V00.85.00** (SB74; CWE-400, CWE-770): Eine einzelne langsame oder übergroße Anfrage hält
den Server nicht mehr an.

- Jeder Austausch läuft auf einem eigenen virtuellen Thread (`HttpServer.setExecutor`). Bis
  V00.84.30 führte der Standard-Executor des JDK jeden Handler auf dem einzigen
  Dispatcher-Thread aus; ein anonymer Client, der einen Rumpf ankündigte und tröpfchenweise
  sendete, blockierte damit alle übrigen Anfragen einschließlich Login, Bootstrap und Widerruf.
- Jeder blockierende Schritt eines Handlers auf seiner Verbindung (Rumpf lesen, Antwort
  schreiben, ungelesenen Rumpf verwerfen) hat ein Gesamtbudget von 10 Sekunden
  (`DemoRestServer.REQUEST_DEADLINE`, `DemoRequestDeadline`). Nach Ablauf wird die Verbindung
  geschlossen, auch wenn laufend Bytes eintreffen. `DemoRestServer.main` setzt zusätzlich die
  JDK-Systemeigenschaft `sun.net.httpserver.maxReqTime=10`, sofern sie nicht gesetzt ist; sie
  begrenzt auch das Lesen der Kopfzeilen und gilt JVM-weit.
- Der Router entscheidet die Route aus Methode und Pfad, bevor er den Rumpf liest. Nur eine
  bediente Route mit `POST`, `PUT` oder `PATCH` liest ihn; unbekannte Routen, `405` und `GET`
  puffern nichts. Ein angekündigter `Content-Length` über 64 KiB ergibt `413`, bevor ein
  Rumpf-Byte gelesen wird, ein fehlerhafter oder widersprüchlicher `400`; beide Antworten
  schließen die Verbindung (`Connection: close`). Der Rumpf wird nicht mehr über einen
  `String` doppelt kopiert.
- Benutzername (Login, Benutzer anlegen), Anzeigename und Dokumenttitel sind auf 256 Zeichen
  begrenzt (`DemoHandlers.MAX_FIELD_LENGTH`), ein Benutzername mit Steuerzeichen ist ebenfalls
  `400`. Ein abgewiesener Login-Name erzeugt weder Rate-Limit-Schlüssel noch Versuchszähler,
  Missbrauchs- oder Audit-Ereignis noch Logzeile.
- `DemoUserStore` leitet Schlüssel nicht mehr unter seinem Monitor ab; parallele Anmeldungen
  warten nicht aufeinander. Wurde der Hash während der Prüfung ersetzt, ist das kein Urteil
  (`CredentialVerificationUnavailableException`, `503` mit `Retry-After`).
- RF06 (CWE-367, CWE-613): Der Login nimmt den Versions-Snapshot des Tokens, bevor er das
  Konto liest. Rollenwechsel und Löschen ändern zuerst das Konto und erhöhen danach die
  Version; seit die Handler parallel laufen, konnte ein Login zwischen beiden Lesevorgängen ein
  Token mit der alten Rolle und der neuen Version erhalten. Jetzt ist eine Änderung entweder im
  gelesenen Konto sichtbar, oder das Token ist veraltet und wird bei der ersten Verwendung mit
  `401 SessionStale` abgewiesen; das gilt auch für ein gelöschtes und unter demselben Namen neu
  angelegtes Konto. Scheitert der Versionsspeicher beim Snapshot, gilt das wie jede andere
  gescheiterte Prüfung als Fehlversuch (`401`); die Prüfgenehmigung wird freigegeben.

Migration: keine Bibliotheks-API betroffen. Clients mit Rümpfen über 64 KiB oder Feldern über
256 Zeichen erhalten `413` bzw. `400`; CLI und `demo-vaadin-rest-client` senden nur kleine
Rümpfe.

Plus CLI-Client (`DemoClient.main`) mit Login, Operation-Listing,
Document-Operations.

### `demo-vaadin-rest-client` (Vaadin-UI gegen `demo-rest`)

- Bootstrap über `/setup` schickt `POST /api/bootstrap/admin` an Backend
- Login schickt `POST /api/login`, cached `RemoteUser` lokal
- Role-Admin-UI gegen Backend (`PUT /api/admin/users/{username}`)
- Audit-View gegen Backend (`GET /api/audit`)
- `HttpDemoBackendClient` als einzige HTTP-fähige Klasse

⚠️ **V00.84.30** (SB34, CWE-645, CWE-307, CWE-778): Die Vaadin-Schicht gibt die Browser-Adresse
an das Backend weiter. `RestBackedAuthenticationService` ermittelt sie vor dem Backend-Aufruf und
ruft `DemoBackendClient.login(credentials, clientAddress)` auf, `/setup`
`createInitialAdmin(request, clientAddress)` (beides neue Default-Methoden, die ohne Überschreibung
die Adresse verwerfen); `HttpDemoBackendClient` setzt daraus genau einen `X-Forwarded-For`-Wert,
nur für ein IP-Literal und ohne Namensauflösung. `demo-rest` nimmt den Header nur von den Peers in
`-Djcustos.demo.rest.trusted-proxies` an (für den Demo-Verbund `127.0.0.1,::1`); ohne die
Eigenschaft gilt kein Header, und der Start warnt. Die Vaadin-Schicht drosselt selbst je Adresse:
`DemoPolicyInitListener` setzt über `.bruteForce(newLoginAttemptPolicy())` einen Adresszähler
(30 Fehlversuche in 15 Minuten) und höchstens acht gleichzeitige Prüfungen; die SPI-Registrierung
von `InMemoryLoginAttemptPolicy` ist entfernt. Dieser Adresszähler bremst einen einzelnen Browser
nur; den gemeinsamen Zähler des Backends beseitigt erst `-Djcustos.demo.rest.trusted-proxies`.
Bis V00.84.20 kam jede Anmeldung unter der Adresse
der Vaadin-Schicht an: 120 Anmeldungen pro Stunde, auch erfolgreiche, sperrten alle Benutzer für
30 Minuten aus.

⚠️ **V00.85.00** (SB75, CWE-703, CWE-645): Eine Antwort des Backends ohne Urteil über das Passwort
zählt in der Vaadin-Schicht nicht mehr als Fehlversuch. `HttpDemoBackendClient.login(...)` liefert
`LoginResult.InvalidCredentials` nur für 401 und 400; 429 und 503 (mit `Retry-After`, höchstens
eine Stunde), jeder andere 5xx- oder unerwartete Status, 200 ohne Token oder mit nicht lesbarem
Rumpf, Transportfehler und Unterbrechung ergeben `LoginResult.Unavailable(retryAfter, reason)`.
`RestBackedAuthenticationService` wirft dafür `CredentialVerificationUnavailableException`;
`LoginView` gibt den Versuch zurück, zählt nichts und schreibt kein `LoginFailed`, und `MyLoginView`
meldet „Sign-in is temporarily unavailable“. Bis V00.84.x sperrten fünf Anmeldungen während eines
Ausfalls oder einer Drosselung des Backends den Benutzernamen lokal über den Ausfall hinaus.
`LoginResult.TransportError` entfällt (Migrationshinweis in `docs/v00.50.00/demo-vaadin-rest-client.md`).

### `demo-standalone` (CLI)

Zeigt **beide** Method-Security-Pfade nebeneinander:

| Kommando | Permission/Role | Pfad | Service |
|---|---|---|---|
| `list` | `book:list` (MEMBER) | Runtime / Dynamic-Proxy | `LibraryService` (Interface) |
| `borrow <title>` | `book:borrow` (MEMBER) | Runtime / Dynamic-Proxy | `LibraryService` |
| `return <title>` | `book:return` (MEMBER) | Runtime / Dynamic-Proxy | `LibraryService` |
| `add <title>` | `book:add` (LIBRARIAN) | Runtime / Dynamic-Proxy | `LibraryService` |
| `remove <title>` | `@RequiresRole("ADMIN")` | Runtime / Dynamic-Proxy | `LibraryService` |
| `members` | `member:list` (MEMBER) | Compile-Time / `MemberDirectorySecured` | `MemberDirectory` (konkrete Klasse) |
| `invite <name> <email>` | `member:add` OR `member:invite` (LIBRARIAN) | Compile-Time | `MemberDirectory` |
| `remove-member <name>` | `member:remove` AND `member:audit-log` (ADMIN) | Compile-Time | `MemberDirectory` |
| `reset-members` | `@RequiresRole("ADMIN")` | Compile-Time | `MemberDirectory` |
| `help` / `quit` | — | — | UI |

Seeded Users: `admin/admin`, `librarian/librarian`, `alice/alice` — seit
**V00.84** (JS-SEC-137) nur mit dem Entwicklungsschalter
`-Djcustos.demo.insecure-seed-accounts=true`, der außerhalb von
`DEVELOPMENT` abgelehnt wird; ohne Schalter startet die Demo ohne
Benutzer. Passwörter laufen durch die Credential-Pipeline statt im
Klartext.
Bücher (`LibraryService`) werden via `SecuredProxy.wrap(...)` gesichert
(JDK Dynamic Proxy auf das Interface). Members (`MemberDirectory`)
werden via `new MemberDirectorySecured()` instanziiert — die Klasse
wird zur Compile-Zeit vom `SecuredAnnotationProcessor` generiert.
Beide Pfade landen im selben `JCustosEnforcer`.

### Claude-Code-Skills: Installation und Drift-Prüfung (seit V00.84.30)

Seit **V00.84.30** (SB35, CWE-1104) gibt es für die 13 Skills unter
`docs/skills/claude/` einen Installationsweg. Bis dahin wurden sie
einmalig von Hand nach `~/.claude/skills/` kopiert; Kopien vom Stand
00.81.10 erzeugten noch im Dezember 2026 die in 00.84.00 behobenen
Muster (Token ohne Ablauf, doppelte Routen, Seed-Konten, PBKDF2 statt
Argon2id), und der Build blieb grün.

| Baustein | Zweck |
|---|---|
| `scripts/install-skills.sh [<skill>...]` | Installiert die Skills des ausgecheckten Stands nach `${CLAUDE_SKILLS_DIR:-$HOME/.claude/skills}`, leert jedes Zielverzeichnis vorher und schreibt je Skill die Stempeldatei `.jcustos-skill-stamp` (jCustos-Version, Tag, Commit, SHA-256-Manifest aller Dateien) |
| `scripts/install-skills.sh --check` | Vergleicht die installierten `jcustos-*`-Kopien mit dem ausgecheckten Stand; Exit-Code 1 bei abweichender, fehlender oder überzähliger Datei, fehlendem Stempel oder einem installierten Skill, den der Stand nicht mehr liefert |
| `metadata.jcustos-version` in jeder `SKILL.md` | Die Version, für die der Skill geschrieben ist; Schritt 0 jedes Skills vergleicht sie mit `jcustos.version` des Zielprojekts und bricht ab, wenn das Projekt neuer ist |
| `scripts/install-skills.sh --check-versions` / `--set-version` | Hält die Versionsangaben der Skills und der Pom-Snippets auf der Reactor-Version (ohne `-SNAPSHOT`); `--set-version` gehört zum Versionssprung jedes Release-Fensters |
| `scripts/gate.sh` | `preflight` schlägt bei abweichenden Versionsangaben fehl; die Stufe `skills` meldet abweichende installierte Kopien als WARN |
| `deploy-jsentinel.sh`, `clean-bundle-for-central.sh` | Verweigern ein Release, solange Versionsangaben oder installierte Kopien abweichen |

### OIDC-Skill: Client-Secret nur zur Laufzeit (seit V00.84.30)

Seit **V00.84.30** (SB36, CWE-798, CWE-540) schreibt der Skill `jcustos-vaadin-oidc` das
Client-Secret eines vertraulichen Clients nicht mehr als String-Literal in das generierte
`OidcClients.java`; bis V00.84.20 erfragte der Agent das Secret und setzte es über den
Slot `{{CLIENT_SECRET}}` in den Quelltext und damit in Versionsverwaltung und Class-Files.
Der Slot entfällt. Der neue Slot `{{CLIENT_AUTH}}` (`confidential` | `public`) wählt eine der
beiden Vorlagen `OidcClientAuth.confidential.java.tmpl` bzw. `OidcClientAuth.public.java.tmpl`:

| Variante | Verhalten |
|---|---|
| `confidential` | `ClientSecretBasic` mit `SecretValue.ofChars(...)`; das Secret kommt aus der Datei, die die System-Property `{{APP_PREFIX}}.oidc.client-secret-file` oder die Umgebungsvariable `OIDC_CLIENT_SECRET_FILE` nennt (reguläre Datei, kein Symlink, höchstens 4096 Byte UTF-8, auf POSIX `rw-------` und Eigentümer = Prozessbenutzer), sonst aus `OIDC_CLIENT_SECRET`. Fehlt es oder scheitert eine Prüfung, wirft `clientAuth()` eine `IllegalStateException`, die die Namen, nie den Wert nennt; kein Rückfall auf ein leeres Secret |
| `public` | `NoneAuthentication(CLIENT_ID)`, PKCE trägt den Nachweis; nie ein `ClientSecretBasic` mit leerem Secret |

Secret-Dateien in Containern (RF11 des Exit-Reviews V00.84.30): Ein Docker-Swarm-Secret mit der
`uid` des Prozesses und `mode: 0400` besteht die Prüfungen. Die Dateien eines
Kubernetes-Secret-Volumes bestehen sie nicht und lassen sich nicht direkt benennen: Jeder
Schlüssel ist ein symbolischer Link nach `..data/`, die Datei dahinter gehört root und trägt
`defaultMode` (ohne Angabe 0644); in einem Pod, der nicht als root läuft, scheitern auch ein
`subPath`-Mount und `..data/<Schlüssel>`. Ein initContainer, der als Benutzer der Anwendung
läuft, kopiert das Secret in eine Datei mit Modus 0400 in einem `emptyDir`; das Rezept steht in
der `SKILL.md` des Skills (Abschnitt *Secret files in containers*) und entspricht dem Rezept
für Pepper-Schlüssel (Entscheidung F25). Hat das Image keinen Eintrag in der Benutzerdatenbank
für die uid, ermittelt die Eigentümerprüfung den Prozessbenutzer über eine Probedatei in
`java.io.tmpdir`; bei `readOnlyRootFilesystem: true` muss `/tmp` daher beschreibbar bleiben (ein
`emptyDir` im Arbeitsspeicher, im Rezept enthalten), sonst wird auch die Kopie abgewiesen. Die
Prüfungen bleiben unverändert streng.

`OidcClients` wertet die Client-Authentisierung einmal aus und stellt sie als
`OidcClients.get().clientAuthentication()` bereit; die frühere öffentliche statische Methode
`OidcClients.clientAuth()` entfällt, und `OidcBootstrapExtension` zeichnet die
Client-Authentisierung nicht mehr auf (sie war wirkungslos, SB41). Bereits erzeugte Projekte
rendern die drei Dateien neu, stellen Datei oder Variable im Deployment bereit, rotieren das
Secret beim Identity Provider und bereinigen die Git-Historie. Regressionstest:
`OidcClientAuthSkillTemplateTest` in `jCustos-identity-oidc-vaadin` rendert und kompiliert die
Vorlagen und durchsucht alle Skills nach Secret-Slots.

### REST-Skill-Demos: Client-Adresse hinter einem Reverse-Proxy (seit V00.84.30)

Seit **V00.84.30** (SB37, CWE-348, CWE-645) übergeben die REST-Skill-Demos (`demo-jcustos-rest`,
`demo-jcustos-rest-persistence`, `demo-jcustos-rest-hardening`) und die `RestServer`-Vorlagen
der Skills `jcustos-rest` und `jcustos-rest-persistence` den Client-Adress-Resolver
ausdrücklich an `.clientAddress(...)`. `-Djcustos.demo.trusted-proxies` (IP-Literale oder
CIDR-Bereiche, kommagetrennt) registriert `ClientAddressResolver.trustedProxies(...)`; das
Login-Limit von `AuthHandler` (60 Versuche pro Minute und Adresse) und die Ereignisse
`LoginFailed`/`LoginSucceeded` verwenden dann die vom Proxy weitergereichte Adresse. Ohne die
Eigenschaft registriert der Start `ClientAddressResolver.remoteAddress()` und protokolliert eine
Warnung; hinter einem Reverse-Proxy teilen sich sonst alle Clients einen Zähler, und ein
anonymer Absender blockiert jede Anmeldung mit 429. Ein ungültiger Eintrag lässt den Start mit
`IllegalArgumentException` scheitern. Aus einer älteren Skill-Vorlage erzeugte Anwendungen
ergänzen die Zeile `.clientAddress(ClientAddressResolver.trustedProxies(...))` im eigenen
`RestServer`.

### REST-Skill-Demos: kein Ersetzen eines Kontos (seit V00.84.30)

Seit **V00.84.30** (SB38, CWE-694, CWE-613, CWE-754) ersetzt `POST /api/users` in den
REST-Skill-Demos und in den Vorlagen der Skills `jcustos-rest`, `jcustos-rest-persistence` und
`jcustos-rest-hardening` kein vorhandenes Konto mehr. Ein bereits vergebener Benutzername
ergibt `409 {"error":"user already exists"}`; Datensatz, Hash und Token des vorhandenen Kontos
bleiben unverändert. Bis V00.84.20 überschrieb der Aufruf das Konto in der Liste, während der
alte Datensatz die offenen Token weiter auflöste. Mit dem Namen des einzigen Administrators
entfernte er den letzten Administrator; in den Varianten `-persistence` und `-hardening`
antwortete danach jede Route mit 503.

`UserDirectory` gibt die Änderungen als `Result<User, UserDirectoryError>` zurück
(`USERNAME_TAKEN`, `ID_TAKEN`, `UNKNOWN_USER`, `LAST_ADMINISTRATOR`); eine abgelehnte Änderung
schreibt und auditiert nichts. Die neue Methode `createUser(username, password, name, roles)`
vergibt die Id aus einem Zähler, den das Verzeichnis unter seiner Sperre fortschreibt und nie
zurücksetzt; `PersistentUserDirectory` speichert ihn über
`UserDirectoryPersistence.save(snapshot, highestIssuedId)` (Default-Methode) mit, sodass auch
nach einem Neustart keine Id doppelt vergeben wird. Die Sperre für den letzten Administrator
prüft das Verzeichnis selbst bei `deleteUser` und `revokeRole`. Ein kompromittiertes Konto wird
über die neue Route `PUT /api/users/{id}/password` (`admin:roles`) zurückgesetzt: Sie behält die
Id, schreibt `PasswordChanged` und widerruft die Token des Kontos; in der Hardening-Variante
läuft das Passwort durch `PasswordPreflight`, und `VersionBumper.bump` wird aufgerufen. Aus
einer älteren Skill-Vorlage erzeugte Anwendungen übernehmen `UserDirectory`,
`UserDirectoryError`, das Verzeichnis, `UsersHandler` und die neue Routenzeile in `RestServer`.

### Vaadin-Skill-Demos: ein Login sieht Löschung und Rollenentzug (seit V00.84.30)

Seit **V00.84.30** (SB40, CWE-367, CWE-362) setzt sich in den Vaadin-Skill-Demos
(`demo-jcustos-vaadin`, `-persistence`, `-hardening`), in `demo-vaadin` und in den Vorlagen der
Skills `jcustos-vaadin` und `jcustos-vaadin-persistence` ein Löschen oder ein Rollenentzug gegen
ein gleichzeitig laufendes Login durch. Bis V00.84.20 gab `findByCredentials` die Kopie des
Kontos zurück, die vor der Schlüsselableitung gelesen worden war, und schrieb sie bei einem
veralteten Hash mit dem neuen Hash zurück. Ein während der Ableitung gelöschtes Konto stand
danach wieder im Speicher und im persistierten Snapshot, eine entzogene Rolle ebenso; die neue
Sitzung erhielt den alten Datensatz. In der Härtungsvariante wurde die Sitzung zudem mit der
bereits erhöhten Sicherheitsversion aufgezeichnet und von der Drift-Erkennung nie als veraltet
erkannt.

- Das Verzeichnis liest das Konto nach der Verifikation unter seiner Sperre erneut
  (`confirmVerified`). Ist es verschwunden oder trägt es einen anderen Hash, schlägt das Login
  fehl; sonst liefert es den aktuellen Datensatz. Der neue Hash eines veralteten Hashes wird
  außerhalb der Sperre berechnet und nur auf den aktuellen Datensatz geschrieben.
- `MyAuthenticationService.authenticate(Credentials)` prüft und liefert den Benutzer aus einem
  Lesezugriff; `MyLoginView.checkCredentials()` bindet genau diesen Benutzer. Je Login läuft
  nur noch eine Schlüsselableitung.
- `MyLoginView.navigateToApp()` liest den gebundenen Benutzer nach Sitzungsaufzeichnung und
  Versions-Snapshot erneut. Ein inzwischen gelöschtes Konto beendet die Sitzung mit dem Grund
  `subject-removed-during-login`, ein geänderter Datensatz wird neu gebunden.

Ein Sonderfall bleibt: Melden sich zwei Sitzungen desselben Kontos genau gleichzeitig an und
verlangt der gespeicherte Hash einen Rehash, schlägt das später fertige Login fehl, weil es den
Rehash nicht von einem Passwortwechsel unterscheiden kann. Aus einer älteren Skill-Vorlage
erzeugte Anwendungen übernehmen `InMemoryUserDirectory` bzw. `PersistentUserDirectory`,
`MyAuthenticationService` und `MyLoginView` neu. Gespeicherte Daten und Snapshot-Format bleiben
unverändert.

### Vaadin-Skill-Demos: keine Benutzer-Id wird zweimal vergeben (seit V00.84.30)

Seit **V00.84.30** (RF10, CWE-694, CWE-613, CWE-863) vergibt das Verzeichnis in den
Vaadin-Skill-Demos (`demo-jcustos-vaadin`, `-persistence`, `-hardening`) und in den Vorlagen der
Skills `jcustos-vaadin`, `jcustos-vaadin-persistence` und `jcustos-vaadin-hardening` keine
Benutzer-Id doppelt. Seit SB31 liest der Autorisierungsdienst die Rollen einer Sitzung über die
Id, die die Sitzung trägt. Bis dahin vergab `AdminRolesView` die Id eines neuen Kontos als
„höchste Id der Liste + 1“; das Löschen des Kontos mit der höchsten Id gab diese Id wieder frei.
Eine Sitzung, die das Löschen nicht erreichte – ihr Inventareintrag war nie gespeichert worden,
oder das Konto wurde außerhalb der Ansicht gelöscht –, übernahm dann die Rollen des nächsten
angelegten Kontos, etwa die eines neuen Administrators.

- `UserDirectory.createUser(username, password, name, roles)` vergibt die Id unter der Sperre
  des Verzeichnisses: eins über der höchsten je vergebenen Id, auch über der Id gelöschter
  Konten. Ein vergebener Benutzername ergibt `Result.failure(UserDirectoryError.USERNAME_TAKEN)`;
  das vorhandene Konto bleibt unverändert. `AdminRolesView` legt Konten nur noch darüber an.
- `addUser` und `registerWithHashedPassword` lehnen einen vergebenen Benutzernamen und jede Id
  ab, die nicht über `highestIssuedId()` liegt, mit `IllegalStateException`; nichts wird
  geschrieben.
- `PersistentUserDirectory` speichert die höchste vergebene Id mit jedem Snapshot über die neue
  Default-Methode `UserDirectoryPersistence.save(snapshot, highestIssuedId)` und liest sie beim
  Start über `loadHighestIssuedId()` wieder ein. `EclipseStoreUserDirectoryPersistence` legt sie
  im Feld `AppUsersRoot.highestIssuedId` ab und speichert sie im selben Commit wie die Konten.
  Ein vor V00.84.30 geschriebener Speicher oder eine eigene Persistenz ohne die beiden Methoden
  fällt auf die höchste gespeicherte Id zurück.
- `AdministratorAccountStoreImpl` vergibt dem ersten Administrator eine Id über der höchsten je
  vergebenen (mindestens 1000), auch wenn die Einrichtung nach einem Neustart erneut läuft.

Aus einer älteren Skill-Vorlage erzeugte Anwendungen übernehmen `UserDirectory`, die neue
`UserDirectoryError`, `InMemoryUserDirectory` bzw. `PersistentUserDirectory`,
`UserDirectoryPersistence` mit beiden Implementierungen, `AdministratorAccountStoreImpl` und
`AdminRolesView` neu. Eine eigene `UserDirectory`-Implementierung ergänzt `createUser` und
`highestIssuedId`.

### Persistente Skill-Demos: eine nicht gespeicherte Änderung gilt nicht (seit V00.85.00)

Seit **V00.85.00** (SB77, CWE-460, CWE-755) ändert `PersistentUserDirectory` in den Demos
`demo-jcustos-{rest,vaadin,standalone}-{persistence,hardening}` und in den Vorlagen der Skills
`jcustos-rest-persistence`, `jcustos-vaadin-persistence` und `jcustos-standalone-persistence`
den Speicherzustand nur noch nach erfolgreichem Speichern. Jede Änderung – Anlegen,
Einrichtung des ersten Administrators, Passwortwechsel, Löschen, Rollenzuweisung und
-entzug, Hash-Erneuerung nach einem Login – entsteht auf einer Kopie; die Kopie wird gespeichert
und erst danach übernommen. Scheitert das Speichern (volle Platte, I/O-Fehler, geschlossener
Speicher oder der `java.lang.Error` bei fehlendem
`--add-exports java.base/jdk.internal.misc=ALL-UNNAMED`), bleibt das Verzeichnis unverändert,
der Fehler wird auf `ERROR` protokolliert und weitergereicht. Bis V00.84.30 blieb die Änderung
im Speicher wirksam: Eine entzogene `ADMIN`-Rolle fehlte bis zum nächsten Neustart und war
danach wieder vorhanden, ein wiederholter Entzug antwortete mit 200, ohne etwas zu speichern,
ein gelöschtes Konto kehrte nach dem Neustart zurück, und ein nur im Speicher angelegter erster
Administrator hob den Einrichtungsschutz auf.

- `EclipseStoreUserDirectoryPersistence` stellt bei einem gescheiterten Commit den vorherigen
  Inhalt seines Wurzelobjekts wieder her; `load()` liefert im selben Prozess den gespeicherten
  Stand.
- `DELETE /api/users/{id}` widerruft die Token des Kontos auch dann, wenn das Löschen nicht
  gespeichert werden kann (Antwort 500, das Konto bleibt bestehen); die Hardening-Variante
  erhöht zusätzlich die Sicherheitsversion. `AdminRolesView` beendet in diesem Fall die
  Sitzungen des Kontos bzw. erhöht die Version. Ein erneuter Versuch löscht das Konto.

Gespeicherte Daten und Schnittstellen bleiben unverändert. Aus einer älteren Skill-Vorlage
erzeugte Anwendungen übernehmen `PersistentUserDirectory`,
`EclipseStoreUserDirectoryPersistence`, `UsersHandler` bzw. `AdminRolesView` neu.

### Vaadin-Demos: kein Ersetzen eines Kontos, der letzte Administrator bleibt (seit V00.85.00)

Seit **V00.85.00** (SB38-B, CWE-694, CWE-754) gilt der Schutz aus SB38 auch für die
Rollenverwaltung der Vaadin-Demos (`demo-jcustos-vaadin`, `-persistence`, `-hardening`,
`demo-vaadin`) und für die Vorlagen der Skills `jcustos-vaadin`, `jcustos-vaadin-persistence`
und `jcustos-vaadin-hardening`. Das Verzeichnis lehnt unter seiner Sperre ab, das letzte Konto
mit der Rolle `ADMIN` zu löschen oder ihm diese Rolle zu entziehen; `AdminRolesView` meldet die
Ablehnung als Warnung, beendet keine Sitzung und erhöht keine Version. Bis V00.84.30 führte das
Verzeichnis beides aus: Die Rollenverwaltung sperrte sich selbst aus, und in den Varianten
`-persistence` und `-hardening` wurde die Einrichtung des ersten Administrators wieder
erforderlich.

- `UserDirectory.deleteUser`, `assignRole` und `revokeRole` (Skill-Demos) bzw.
  `DemoUserDirectory.deleteUser`, `assignRole` und `revokeRole` (`demo-vaadin`) geben
  `Result<…, UserDirectoryError>` zurück: den geänderten Benutzer, `UNKNOWN_USER` oder
  `LAST_ADMINISTRATOR`. Eine abgelehnte Änderung schreibt und auditiert nichts.
- In `demo-vaadin` legte `AdminRolesView` neue Konten mit „höchste Id der Liste + 1“ über
  `addUser` an, und `addUser` überschrieb ein Konto gleichen Namens. Wer im Dialog „New user“
  den Namen des einzigen Administrators mit der Rolle `USER` eintrug, ersetzte den letzten
  Administrator; der alte Datensatz blieb unter seiner Id zurück. Jetzt vergibt
  `DemoUserDirectory.createUser(username, password, name, roles)` die Id unter der Sperre des
  Verzeichnisses (eins über der höchsten je vergebenen Id) und lehnt einen vergebenen Namen mit
  `USERNAME_TAKEN` ab; die Ansicht meldet „the username is already taken“. `addUser` und
  `registerWithHashedPassword` lehnen einen vergebenen Namen oder eine vergebene Id mit
  `IllegalStateException` ab. `VaadinAdministratorAccountStore` vergibt dem ersten
  Administrator eine Id über `highestIssuedId()` (mindestens 1000). In den Vaadin-Skill-Demos
  galt dieser Teil bereits seit RF10.

Migration: Aufrufe, die den Rückgabewert von `deleteUser`, `assignRole` oder `revokeRole`
ignorieren, kompilieren weiter; eine eigene Verzeichnis-Implementierung passt die
Rückgabetypen an, in `demo-vaadin` ergänzt sie zudem `createUser` und `highestIssuedId`. Aus
einer älteren Skill-Vorlage erzeugte Anwendungen übernehmen `UserDirectory`,
`UserDirectoryError`, `InMemoryUserDirectory` bzw. `PersistentUserDirectory` und
`AdminRolesView` neu. Gespeicherte Daten bleiben unverändert.

### REST-Skill-Demos: Passwortwechsel und Löschen setzen sich gegen ein laufendes Login durch (seit V00.85.00)

Seit **V00.85.00** (SB38-C, CWE-367) erhält in den REST-Skill-Demos (`demo-jcustos-rest`,
`-persistence`, `-hardening`) und in den Vorlagen der Skills `jcustos-rest`,
`jcustos-rest-persistence` und `jcustos-rest-hardening` ein Login kein Token mehr, wenn das
Passwort des Kontos gewechselt oder das Konto gelöscht wurde, während das Login das alte
Passwort prüfte. Bis V00.84.30 prüfte das Verzeichnis das Passwort außerhalb seiner Sperre,
und `AuthHandler` stellte das Token erst danach aus – unter Umständen nach dem
`TokenStore.revokeAllOf` von `PUT /api/users/{id}/password` bzw. `DELETE /api/users/{id}`. Die
Sitzung überlebte den Wechsel bis zum Ende ihrer Lebensdauer; in der Härtungsvariante las das
Login den Versions-Snapshot erst nach dem `VersionBumper.bump`, sodass auch die
Drift-Erkennung sie nicht als veraltet erkannte. Das Fenster entsprach etwa einer
Schlüsselableitung.

- Das Verzeichnis führt je Konto einen Anmeldedaten-Stand (Zähler im Speicher). Er wird beim
  Anlegen und bei jedem gespeicherten Passwortwechsel aus einem verzeichnisweiten Zähler neu
  vergeben und beim Löschen entfernt; eine Rollenänderung und die Erneuerung eines veralteten
  Hashes lassen ihn unverändert. Ein nicht gespeicherter Passwortwechsel (SB77) ändert ihn
  nicht.
- Die neue Methode `UserDirectory.verifyCredentials(Credentials)` liefert ein
  `VerifiedLogin(user, credentialVersion)`; Hash und Stand werden gemeinsam unter der Sperre
  gelesen. `findByCredentials` bleibt als Default-Methode erhalten.
- `AuthHandler` fragt nach dem Ausstellen des Tokens mit
  `UserDirectory.isCredentialVersionCurrent(VerifiedLogin)`, ob der geprüfte Stand noch gilt.
  Gilt er nicht, widerruft das Login das gerade ausgestellte Token und den Sitzungsdatensatz,
  auditiert `LoginFailed` mit dem Grund `AuthHandler.CREDENTIALS_CHANGED_REASON` und antwortet
  mit 401. Ein Wechsel nach dieser Frage beendet das Token über `revokeAllOf`; in keiner
  Reihenfolge bleibt ein Token gültig.

Migration: Eine eigene `UserDirectory`-Implementierung ersetzt `findByCredentials` durch
`verifyCredentials` und ergänzt `isCredentialVersionCurrent`. Aus einer älteren Skill-Vorlage
erzeugte Anwendungen übernehmen `UserDirectory`, `VerifiedLogin`, `InMemoryUserDirectory` bzw.
`PersistentUserDirectory` und `AuthHandler` neu. Gespeicherte Daten bleiben unverändert; der
Anmeldedaten-Stand wird nicht gespeichert, weil die Token, die er schützt, einen Neustart
ebenfalls nicht überdauern.

### REST-Skill-Demos: eine langsame oder übergroße Anfrage hält den Server nicht an (seit V00.85.00)

Seit **V00.85.00** (SB78, CWE-400, CWE-770) hält in den REST-Skill-Demos (`demo-jcustos-rest`,
`-persistence`, `-hardening`) und in den Vorlagen der Skills `jcustos-rest` und
`jcustos-rest-persistence` eine einzelne Verbindung, die einen Rumpf ankündigt und zurückhält,
den Server nicht mehr an. Bis V00.84.30 setzten die Demos keinen Executor: Der JDK-`HttpServer`
führte jeden Handler auf seinem einzigen Dispatcher-Thread aus, das JDK setzt standardmäßig
keine Frist für das Lesen einer Anfrage, und `Router.readBody` las mit `readAllBytes()` ohne
Obergrenze. Ein anonymes `POST /api/auth/login` (oder `POST /api/setup`, solange die
Erstinstallation aussteht) mit `Content-Length: 100` und einem einzigen Byte blockierte damit
Anmeldung, Sitzungswiderruf, Benutzerverwaltung und Audit-Abfrage für alle Clients. Dasselbe
Muster in `demo-rest` hat SB74 behoben.

- Jeder Austausch läuft auf einem eigenen virtuellen Thread (`HttpServer.setExecutor`);
  `RestServer.stop()` beendet die Threads und den Fristen-Timer mit dem Server.
- Jeder blockierende Schritt eines Handlers auf seiner Verbindung (Rumpf lesen, Antwort
  schreiben, ungelesenen Rumpf beim Schließen verwerfen) hat ein Gesamtbudget von 10 Sekunden
  (`RestServer.REQUEST_DEADLINE`, neue Klasse `RequestDeadline`). Nach Ablauf wird die
  Verbindung geschlossen, auch wenn laufend Bytes eintreffen. Der `503`-Wächter der
  Erstinstallation schreibt innerhalb desselben Budgets. `RestServer.main` setzt zusätzlich die
  JDK-Systemeigenschaft `sun.net.httpserver.maxReqTime=10`, sofern sie nicht gesetzt ist; sie
  begrenzt auch das Lesen der Kopfzeilen und gilt JVM-weit.
- `Router.readBody` liest höchstens `Router.MAX_BODY_BYTES` (64 KiB). Ein angekündigter
  `Content-Length` darüber ergibt `413`, bevor ein Rumpf-Byte gelesen wird, ein
  `chunked`-Rumpf darüber ebenfalls `413` (`Router.RequestBodyTooLargeException`), ein
  fehlerhafter oder widersprüchlicher `Content-Length` `400`; diese Antworten schließen die
  Verbindung (`Connection: close`). Eine unbekannte Route liest keinen Rumpf.
- Handler laufen nun parallel. Die Prüf-und-Änderungs-Abläufe des Benutzerverzeichnisses
  (Vergabe der Id, letzter Administrator, Namenskollision) laufen bereits seit SB38 unter
  dessen Sperre. Der `Router` hält den Zustand einer Anfrage in Austausch-Attributen, die das
  JDK je Austausch führt; `RestServer.start` verweigert deshalb den Start mit
  `-Djdk.httpserver.attributes=context`, der sie zwischen parallelen Anfragen teilen würde.
- Unter der Sperre des Benutzerverzeichnisses läuft keine Schlüsselableitung mehr (RF07,
  CWE-400). `addUser`, `createUser` und `changePassword` von `InMemoryUserDirectory` und
  `PersistentUserDirectory` prüfen Name bzw. Id unter der Sperre, berechnen den Hash außerhalb
  und prüfen vor dem Speichern erneut (bei zwischenzeitlicher Änderung `USERNAME_TAKEN`,
  `ID_TAKEN` bzw. `UNKNOWN_USER`). Eine Passwortänderung gilt nur dem Konto, für das sie
  angefordert wurde: Wird es währenddessen gelöscht oder gelöscht und unter derselben Id neu
  angelegt, antwortet `PUT /api/users/{id}/password` mit `404`, ohne das Konto
  wiederherzustellen oder das Passwort des neuen Kontos zu ändern; eine Rollenänderung in der
  Zwischenzeit verhindert sie nicht. Das Ersetzen eines veralteten Hashes bei der Anmeldung
  berechnet ihn in `PersistentUserDirectory` ebenfalls außerhalb und speichert ihn nur über dem
  geprüften Hash. Die Audit-Ereignisse `UserCreated` und `PasswordChanged` werden nach dem
  Freigeben der Sperre veröffentlicht. Zuvor wartete jede Anmeldung, die ihr Konto seit SB38-C
  unter dieser Sperre liest, auf die Schlüsselableitung (und den Speichervorgang) einer
  parallelen Benutzeranlage, Passwortänderung oder Hash-Erneuerung.

Migration: keine Bibliotheks-API betroffen; `RestServer.start(int)` und `stop()` behalten ihre
Signatur. Aus einer älteren Skill-Vorlage erzeugte Anwendungen übernehmen `RestServer`,
`Router`, `RequestDeadline` und `InMemoryUserDirectory` bzw. `PersistentUserDirectory` neu
oder setzen im eigenen Server einen Executor, eine Anfragefrist und eine Rumpf-Obergrenze.
Clients mit Rümpfen über 64 KiB erhalten `413`.

### `demo-vaadin-rest-client`: ein Widerruf am Backend erreicht die Vaadin-Schicht (seit V00.85.00)

Seit **V00.85.00** (SB76, CWE-613, CWE-672, CWE-863) behandelt `demo-vaadin-rest-client` den
beim Login übernommenen `RemoteUser` als Cache begrenzter Frische. Bis V00.84.30 galten Rollen
und Berechtigungen des Logins für die ganze Sitzung, und eine `401` des Backends erzeugte nur
einen Hinweistext: Ein am Backend herabgestufter, gelöschter oder abgemeldeter Benutzer behielt
alle Ansichten, die die Vaadin-Schicht selbst entscheidet (Audit-Puffer, Admin- und
Policy-Seiten), bis zum Ende der Sitzung – bei aktiver Nutzung bis zu zwölf Stunden.

- `BackendSnapshotRevalidator` (eigener `VaadinServiceInitListener`, Priorität vor dem
  `AuthorizationListener`) ruft vor einer Navigation zu einer nicht öffentlichen Route
  `GET /api/me` auf, höchstens einmal je `demo.backend.revalidate-interval`
  (`DEMO_BACKEND_REVALIDATE_INTERVAL`, Standard `PT30S`, `PT0S` = bei jeder Navigation); ein
  Login gilt als Bestätigung. Eine `401` beendet die Sitzung, geänderte Rollen oder
  Berechtigungen ersetzen den Cache vor der Entscheidung, ein nicht erreichbares Backend
  verweigert die Navigation (Weiterleitung zur Login-Ansicht, die Sitzung bleibt bestehen).
- Aktionen innerhalb einer geöffneten Ansicht, die die Vaadin-Schicht selbst entscheidet
  (Aktualisieren und Filter der `AuditView`, „Try edit“ der `ResourcePolicyDemoView`, lokaler
  Guard der `PermissionDemoCard`), rufen vorher `BackendSnapshotRevalidator.confirmCurrent()`
  auf – gleiche Drosselung, gleiche Folgen. Ohne diesen Schritt hätte ein widerrufener
  Administrator auf einer geöffneten Audit-Ansicht weiterhin neue Audit-Ereignisse abrufen
  können.
- `BackendSessionGuard` beendet die Sitzung bei jeder `401` aus einer Aktion
  (`BackendOperationCard`, `AdminRolesView`): Token entfernen,
  `VaadinSessionRevocation.endCurrentSession("BackendUnauthenticated")`, Neuladen der Seite
  auf der Login-Ansicht in einer neuen Sitzung.
- Endet eine Sitzung, meldet ein Session-Destroy-Listener ein noch gebundenes Token am Backend
  ab.

Kompatibilität: Nur das Demo-Modul ist betroffen; es ändert sich keine Bibliotheks-API.

### Skill `jcustos-vaadin-rest-client`: die Abmeldung widerruft das Token am Backend (seit V00.85.00)

Seit **V00.85.00** (SB79, CWE-613) widerruft eine mit `jcustos-vaadin` und
`jcustos-vaadin-rest-client` erzeugte Anwendung – und die Referenzausgabe
`demo-jcustos-vaadin-rest-client` – das Bearer-Token des REST-Backends, wenn ihre Sitzung
endet. Bis V00.84.30 definierte `RestBackendClient` zwar `logout()`, doch nichts rief es auf:
Der registrierte `VaadinLogoutService` räumte nur den Zustand des Vaadin-Servers ab. Das Token
blieb nach der Abmeldung, nach einem Sitzungs-Timeout und nach einem Widerruf unter
`/admin/sessions` am Backend bis zu zwölf Stunden gültig, und das Backend-Audit verzeichnete
kein `LogoutPerformed`.

- Neue Vorlage `BackendRevokingLogoutService` (`LogoutService`-Dekorator): Bei
  `LogoutScope.CurrentSession` ruft er zuerst `RestBackendClient.logout()` und danach – in
  einem `finally` – den lokalen `VaadinLogoutService` auf. Ein nicht erreichbares Backend
  kostet eine WARN-Zeile ohne Token, nie die lokale Abmeldung.
- Neue Vorlage `BackendRevocationInitListener`: Ein Session-Destroy-Listener widerruft das
  Token jeder Sitzung, die beim Ende noch eines hält (Timeout, Widerruf in der
  Sitzungsverwaltung, Abmeldung aller Sitzungen eines Subjekts).
- `RestBackendClient` erhält `revoke(String)` (Timeout fünf Sekunden,
  `RestBackendClient.LOGOUT_TIMEOUT`, Fehler als WARN statt Ausnahme) und
  `tokenOf(VaadinSession)`; `logout()` delegiert an `revoke` und leert danach das
  Sitzungsattribut.
- Der Bootstrap-Listener von Ebene 1 wird nur in der Methode `logoutService(...)` angepasst
  (Snippet `JCustosBootstrapInitListener-logoutService.java.snippet`); `MainLayout` bleibt
  unverändert.

Migration: Bereits erzeugte Anwendungen werden nicht automatisch korrigiert. Sie übernehmen
die beiden neuen Vorlagen, die Methoden `logout()`, `revoke(String)`, `currentToken()` und
`tokenOf(VaadinSession)` aus `RestBackendClient.java.tmpl`, das Snippet für
`logoutService(...)` und die Zeile
`<Basispaket>.security.bootstrap.BackendRevocationInitListener` in
`META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener` (siehe `SKILL.md`,
Abschnitt „Signing out must reach the backend“). Es ändert sich keine Bibliotheks-API.

### `demo-jcustos-vaadin-rest-client`: die Anmeldung legt den Sitzungsdatensatz an (seit V00.85.00)

Seit **V00.85.00** (SB72, CWE-613, CWE-684) speichert die `MyLoginView` der Referenzausgabe
`demo-jcustos-vaadin-rest-client` bei jeder Anmeldung einen `SessionRecord` im
`SessionStore`, den der Bootstrap für die anfragebezogene Widerrufsprüfung (JS-SEC-131)
registriert. Bis V00.84.30 überschrieb sie den Hook `onSessionRotated` nicht. Die Bibliothek
legt keine Datensätze an, daher blieb die Sitzungsverwaltung unter `/admin/sessions` leer:
Keine Sitzung ließ sich widerrufen, und ein auf `REVOKED` gesetzter Datensatz eines anderen
Knotens fand keine Sitzung. Javadoc und Modultest behaupteten das Gegenteil; der Test legte
den Datensatz selbst an.

- `MyLoginView.onSessionRotated` speichert nach der Rotation der Sitzungs-Id einen
  Datensatz mit Status `ACTIVE`, Subjekt = Id des Backend-Benutzers, Schlüssel ausschließlich
  `SessionRef.of(<Sitzungs-Id>)`, nie die Sitzungs-Id selbst (JS-SEC-117) – wie in den
  übrigen Vaadin-Demos.
- Ein Fehler beim Speichern blockiert die Anmeldung nicht, wird aber als WARN-Zeile mit dem
  Klassennamen der Ausnahme protokolliert (kein Id-Wert im Log).
- `SessionRevocationBrowserlessTest` meldet sich jetzt über die echte `MyLoginView` gegen ein
  Loopback-Backend an und speichert den Anmeldedatensatz an keiner Stelle selbst.

Migration: Anwendungen, die nach dieser Referenz entstanden sind und eine Sitzungsverwaltung
mit `storeBacked(...)` verwenden, ergänzen denselben Hook in ihrer Login-Ansicht. Die
Skill-Vorlage `jcustos-vaadin-rest-client` enthält keine Sitzungsverwaltung und ist nicht
betroffen. Es ändert sich keine Bibliotheks-API.

---

## 14. Test-Infrastruktur

| Toolchain | Modul | Zweck |
|---|---|---|
| `jCustos-test` (eigenes Modul) | core / vaadin / rest / standalone / demo-vaadin / demo-standalone | Wiederverwendbare Fakes (`FakeAuthenticationService`, `FakeAuthorizationService`), `InMemorySubjectStore`, `RecordingAuditSink`, JUnit-5-`JCustosTestExtension`, `AccessContexts` / `JCustosSubjects` / `SyntheticAnnotations`-Helper. Konsumiert per `<scope>test</scope>`. |
| Vaadin Browserless Testing 1.0.0 (`com.vaadin:browserless-test-junit6`; der Kern `browserless-test-shared` kommt seit **V00.84** in 25.3.2 über die Vaadin-BOM) | vaadin / demo-vaadin | UI-Adapter-Tests ohne Browser; `BrowserlessTest`-Basisklasse, `navigate(Class)`, `$view(Class)`, typed Tester (`ButtonTester`, `GridTester`, `ComboBoxTester`, `NotificationTester`, `ConfirmDialogTester`) |
| `com.google.testing.compile:compile-testing` 0.21.0 | jCustos-processor | Annotation-Processor-Tests: `Compiler.javac().withProcessors(...).compile(...)`, `assertThat(compilation).succeeded()`, `generatedSourceFile(...).contentsAsUtf8String().contains(...)`. |
| JUnit Jupiter 6.1.0 | alle | Test-Framework |
| PIT 1.x | alle | Mutation Testing |

### Mutation Coverage (Stand 2026-05-31, V00.70 Refresh)

PIT-Re-Runs für die V00.70-Stacks. Die Library-Module liegen alle
bei ≥ 79 %, drei davon ≥ 95 %. Die nicht voll erreichte
jCustos-vaadin-Marke kommt überwiegend von `VoidMethodCallMutator`-
Mutationen auf Vaadin-Component-Settern in den Phase-8-UI-Klassen
(`SessionManagementView`, `SecuredButton`-Konstruktor-Setup etc.) —
das Entfernen eines `setSizeFull()` / `addClassName(…)` / `add(…)`-
Aufrufs hat keinen testbar-beobachtbaren Effekt im JUnit-Harness.
Das Mutations-Surface ohne UI-Konstruktion liegt deutlich höher.

| Modul | Coverage | Kommentar |
|---|---:|---|
| jCustos-core | **86 %** (1191/1381) | Up from 79 % historisch / 82 % erste V00.70-Messung. `LoggingAuditSinkAllVariantsTest`, `CompositeAuditServiceTest`, `DefaultCompositeAuditServiceTest` ergänzt — Audit-Paket von 39 % auf solid. |
| jCustos-vaadin | **79 %** (242/305) | UI-Konstruktion-Mutationen (`VoidMethodCallMutator` auf Vaadin-Settern in `SessionManagementView` etc.) dominieren die Lücke; Phase-4c `session.vaadin`-Paket bei 91 %, `authorization.impl` bei 91 %. |
| jCustos-rest | **95 %** (86/91) | Unverändert hoch. Phase-4c-Filter + Phase-8d-OpenAPI-Generator vollständig gecovert. |
| jCustos-standalone | **97 %** (33/34) | Unverändert. |
| jCustos-test | (kein PIT-Run; Tests prüfen ihre Fakes direkt) | |
| jCustos-processor | (PIT-Run noch offen — Phase 5c-Followup) | |
| jCustos-persistence-testkit | (kein PIT-Run; Contracts werden über Consumer verifiziert) | |
| jCustos-persistence-eclipsestore | (PIT-Re-Run nach Phase 4a noch offen) | |
| demo-vaadin | 70 % | (alte Messung, vor V00.70-Demo-Glue) |
| demo-rest | 49 % | |
| demo-vaadin-rest-client | 10 % | |
| demo-standalone | 86 % | |

PIT-Property-Fix: Der historische Parent-POM-Typo
`pitest-test-classes=junit.com.svenruppert.*` ließ PIT 0 Tests
finden (sämtliche Mutationen "no coverage"). Bei V00.70 auf
`com.svenruppert.*` korrigiert, sonst zeigt der Re-Run irrführende
0 %-Werte.

### Test-Totals (Stand 2026-05-30, nach Phase-8-Commit)

| Modul | Tests |
|---|---:|
| jCustos-core | 921 |
| jCustos-vaadin | 172 |
| jCustos-rest | 71 |
| jCustos-standalone | 30 |
| jCustos-persistence-eclipsestore | 104 |

Alle Module grün.

---

## 15. Public Helper-Statics

| Static | Modul | Zweck |
|---|---|---|
| `JCustosServiceResolver.<service>()` / `.find<Service>()` / `.set<Service>(...)` / `.resetAll()` | core | Zentrale SPI-Lookup-Fassade |
| `SubjectStores.subjectStore()` / `.findSubjectStore()` / `.setSubjectStore(...)` / `.reset()` | core | SubjectStore-Resolver |
| `LoginListeners.loginListener()` / `.findLoginListener()` / `.setLoginListener(...)` / `.reset()` | vaadin | LoginListener-Resolver |
| `RolePermissionResolver.permissionsForRoles(roles, mapping)` | core | Merge-Helper |
| `RoleMatcher.containsAny(...)` / `.containsAll(...)` | core | Rollen-Matching |
| `PermissionMatcher.matches(...)` / `.containsAll(...)` | core | Permission-Matching (mit Wildcard `resource:*`) |
| `JCustosAnnotationScanner.scan(Class/Method/AnnotatedElement)` / `.scan(Method, Class)` | core | Annotation-Resolution mit Cache; `scan(Method, Class)` seit **V00.84** für Methoden, wie sie auf einer bestimmten Klasse laufen (JS-SEC-114) |
| `SessionRef.of(id)` / `.ofNullable(id)` / `.isReference(value)` | core | **V00.84** (JS-SEC-117): Session-Referenz `sref-…` für Audit, Logs, Session-Datensätze und Dashboards |
| `SubjectKeyCanonicalizer.defaults()` / `.exact()` | core | **V00.84** (JS-SEC-123, CWE-178): ein Schlüssel pro Konto — Default NFKC, Kleinschreibung (`Locale.ROOT`), getrimmt; `exact()` für Verzeichnisse mit Groß-/Kleinschreibung; seit **V00.84.30** (SB06) sind beide Ergebnisse auf `MAX_KEY_LENGTH` (256) begrenzt, `boundedKey(...)` begrenzt die Ausgabe eines eigenen Kanonisierers. Dieselbe Instanz an Login-Policies, `InMemoryCredentialStore` und `InMemoryAbuseDetectionService` übergeben |
| `CurrentSubject.current()` / `.subjectIdOf(subject)` / `.clear()` | core | **V00.84** (JS-SEC-097): Subjekt-Lookup und Subjekt-ID nach einer Regel — Resolver-Wert, sonst Identitäts-Handle, nie `toString()` |
| `EndpointSecurity.requireHttps(uri, errorCode)` / `.isLoopbackHost(host)` / `.devModeEnabled()` | core | **V00.84** (JS-SEC-098): die eine https-Regel für ausgehende Endpunkte; `http` zu Loopback nur mit `-Djcustos.dev=true` |
| `BoundedJson.parseObject(json)` | core | **V00.84** (JS-SEC-098): der begrenzte JSON-Leser (intern, ⚠️) |
| `OAuth2FormPost.post(...)` / `.postWithoutClientAuthentication(...)` | core | **V00.84** (JS-SEC-098): der eine Form-POST an Token-Endpunkte |
| `AuditCorrelation.current()` / `.open(id)` / `.openFor(request)` | core | **V00.84** (JS-SEC-066): Korrelations-ID des aktuellen Requests |
| `AuditCorrelation.withoutCorrelation(supplier)` | core | **V00.84.20** (RF11): Arbeit eines Request-Threads ohne dessen Korrelations-ID ausführen, etwa das Veröffentlichen zurückgehaltener Audit-Zählungen |
| `RestAuditCorrelation.run(request, action)` / `.call(request, supplier)` | rest | **V00.84** (JS-SEC-066): Korrelations-Scope für eigene REST-Handler und Router |
| `RestRateLimit.respond(decision, response)` | rest | **V00.84** (JS-SEC-165): 429 mit `Retry-After` für `Throttled` und `Blocked` |
| `RestOriginGuard.install(guard)` / `.installed()` / `.reset()` | rest | **V00.84** (JS-SEC-163): prozessweiter Origin-Guard |
| `SecuredVisibility.refreshAll(UI)` | vaadin | **V00.84** (JS-SEC-167): alle Secured-Bindings einer UI neu auswerten |
| `VaadinJCustosStarter.serviceInit(event, rerouteTarget)` | vaadin-starter | **V00.84** (JS-SEC-168): Versionsprüfung, Versions-Bridge, Fehlerbehandler und OIDC-Cleanup in einem Aufruf |
| `RestDecisionContext.mapperOrDefault()` | rest | **V00.84** (JS-SEC-086): Decision-Mapper, über den eigene REST-Ablehnungen gerendert werden |
| `RestHeaderLines.joined(...)` / `.rejectDuplicates(...)` | rest | **V00.84** (JS-SEC-113): mehrzeilige Header für `RestRequest`-Adapter |
| `Secured.wrap(Class, impl)` / `Secured.requireAllowed(Class, methodName)` | standalone | Dynamic-Proxy-Enforcement |
| `SecuredProxy.requireAllowed(Class, methodName, parameterTypes...)` | standalone | **V00.87** (ER41, CWE-863): Single-shot Enforcement für eine Überladung, über die Parametertypen bestimmt |

---

## 16. Was nicht im Scope ist (Roadmap-Negativliste)

- ❌ **Spring Security / Jakarta Security Replacement** — bewusst minimalistisch.
- ❌ **SAML / LDAP / Kerberos** — kann als eigener Adapter obendrauf gebaut
  werden, aber nicht im Kern. OAuth2, OIDC und JWT sind dagegen
  inzwischen im Scope: die Verträge liegen in `jCustos-core`
  (`oauth2/api`, `oidc/api`, `jwt/api`), die Implementierungen in eigenen
  Modulen (`jCustos-jwt`, `jCustos-oauth2*`, `jCustos-identity-oidc*`,
  sechs Hersteller-Profile `jCustos-identity-vendor-*`).
- ❌ **Eigener Cluster-Store** — jCustos liefert keinen JDBC-, Redis- oder
  Hazelcast-Adapter; die In-Memory-Defaults sind single-node, und Eclipse
  Store ist eine eingebettete Speicherung für einen Prozess, kein
  Cluster-Store. Mehrere Knoten sind seit **V00.84** dennoch ein
  dokumentierter Betriebsfall (JS-SEC-166):
  `docs/security/deployment/cluster.md` nennt die Stores, die alle Knoten
  teilen müssen, die Bausteine, die bewusst pro Knoten bleiben
  (Abuse-Erkennung, KDF-Limiter, Credential-Check-Gate), und was ein Store
  für mehrere Knoten garantieren muss. Die Contract-Suites
  (`LoginAttemptStoreContract`, `RateLimitStoreContract`) prüfen zwei
  Knoten auf einem Store, seit **V00.85.00** (SB89) zusammen mit
  `SessionStoreContract` auch das Verhalten eines begrenzten Stores an
  seiner Grenze, und `StoreBackedLoginAttemptPolicy` sperrt pro
  Konto über alle Adressen.
- ❌ **Policy-Composing-DSL** — Annotationen und Code sind die
  Konfigurations-Schicht.
- ❌ **`security-javafx`** — geplant, wartet auf realen JavaFX-Bedarf.
  `jCustos-standalone` deckt funktional Swing / JavaFX / CLI ab.

---

## 17. Versions- & Plattform-Eckdaten

- **Java 26** (Sealed Types, Records, Pattern Matching durchgängig)
- **Vaadin 25.3.11** (vaadin-core, kein Hilla; mindestens 25.3.10 wegen GHSA-g2p2-75pc-2pm6, Enforcer-Regel `ban-vulnerable-vaadin`)
- **Jetty 12.1.15 EE11** (`jetty-ee11-maven-plugin`) als Dev-Server für die Vaadin-Demos
- **Maven 4** (pinned via `./mvnw`; Minimum `4.0.0-rc-5`)
- **Eclipse Store 4.1.0** (`org.eclipse.store:storage-embedded`) für
  die durable Persistence-Referenz in `jCustos-persistence-eclipsestore`
- **proxybuilder 00.11.01** (`com.svenruppert:proxybuilder` +
  `proxybuilder-annotations`) für den Compile-Time-Processor
- **Bouncy Castle 1.86** (`org.bouncycastle:bcprov-jdk18on`) im optionalen
  `jCustos-crypto-bc`
- **Lizenz:** EUPL v1.2
- **Aktuelle Version:** `00.84.00` (§1–§17 dokumentieren den V00.70.00-Kernstand, ergänzt um die mit **V00.84** markierten Änderungen; § 18 das V00.80.00-Delta Betrieb & Forensik; alles Weitere in den `RELEASE-NOTES-*.md`)
- **Betriebsleitfäden (V00.84):** `docs/security/deployment/reverse-proxy.md`,
  `docs/security/deployment/reverse-proxy-embedded-jetty.md` (eingebettetes
  Jetty 12 hinter einem TLS-Proxy: Connector auf Loopback, Cookie-Attribute,
  kein Server-Banner, `X-Request-ID`, Adresslimit, Origin-Guard),
  `docs/security/deployment/cluster.md`, `docs/security/csrf.md`,
  `docs/security/release-verification.md`

---

## 18. V00.80.00 — Betrieb & Forensik (Delta zu §1–§17)

> Die Abschnitte 1–17 beschreiben den V00.70.00-Stand; die Releases
> V00.71–V00.79.41 sind in den jeweiligen `RELEASE-NOTES-*.md` inventarisiert.
> V00.80.00 liefert Konzept-Ziel 9 (Betrieb & Monitoring), Ziel 8
> (Event-Integrationen) und Ziel 7 (Tamper-Evident Audit) — sieben neue
> Module plus Erweiterungen in `jCustos-events`/`jCustos-events-rest`.

### Neue Module (Reaktor: 61)

| Modul | Zweck |
|---|---|
| `jCustos-monitoring` | ⚠️ Ziel 9: `JCustosMetricsPublisher`-SPI (Counter/Gauges, never-throw) + `JCustosMetricNames`-Katalog (9 Konzept-Namen `security.eventbus.*` verbatim + auth/session/audit-Namen) + `MetricsEventBusListener`-Bridge (rejected.total als Umbrella + Drilldowns) + `JCustosHealthIndicator`/`JCustosHealthCheck` (dx-`HealthFinding`-Modell) + `MonitoringDiagnosticContributor` |
| `jCustos-events-webhook` | ⚠️ Ziel 8: `WebhookEventPublisher` — signierte Envelopes per JDK-HttpClient (bounded Queue + Virtual-Thread-Worker, Retry/Backoff+Jitter, Dead-Drop-Counter, Bearer via Supplier nie geloggt, https-Pflicht außer Loopback, bewusst KEIN zweiter HMAC-Layer) |
| `jCustos-events-opentelemetry` | ⚠️ Ziel 8: `OpenTelemetryEventPublisher` — Envelope → OTel-LogRecord via Logs-Bridge-API (api-only, noop-safe); `jcustos.*`-Attribut-Vokabular ohne Payload/Signatur |
| `jCustos-events-siem` | ⚠️ Ziel 8: `SiemEventExporter` (Appendable-basiert — Framework liefert nur Formatting) + `CefEnvelopeFormatter` (CEF:0) / `LeefEnvelopeFormatter` (LEEF 2.0) / `JsonLinesEnvelopeFormatter` (NDJSON, Full-Mode als Opt-in) |
| `jCustos-audit-integrity` | ⚠️ Ziel 7: `AuditChainStore`-SPI (append-only, Linkage-CAS) + `AuditChainEntryHasher` (`jsentinel-audit-chain/v1`, H(prev‖entry)) + `AuditChainAppender` + `InMemoryAuditChainStore` + `AuditIntegrityVerifier` (sealed Result, 5 Break-Reasons, fail-closed) + `SignedAuditBatch`/`AuditBatchSigner`/`AuditBatchVerifier` (events-Key-SPIs, kein zweiter Signing-Stack) + `AuditExportService`/`AuditExportNdjsonCodec` (verifizierbare NDJSON-Exporte) + `AuditIntegrityListener`/`AuditRelevancePolicy`/`HashChainingAuditSink`; seit 00.84.30 (SB47) Payload-Grenze im Appender (Standard 64 KiB, `audit-integrity/payload-too-large`, die Zuführungen ketten stattdessen einen Ersatzeintrag mit Länge und Digest), optionale SPI `AuditChainCapacityReporting` (Warnschwelle `audit-integrity/chain-store-capacity-warning`) und Roll-over `AuditChainRollover.closeAndStartNew` mit Vorgänger-Eintrag, den der Verifier über `expectedPredecessor` prüft |
| `jCustos-audit-integrity-testkit` | ⚠️ `AuditChainStoreContract` (`@Test default`-Suite) + `TestkitChainEntries` (korrekt gehashte Ketten-Fixtures inkl. `tampered(...)`); seit 00.84.30 `AuditChainStoreWriteVolumeContract` für persistente Speicher (Schreibmenge je Anhängen wächst nicht mit der Kette, SB46) |
| `jCustos-audit-integrity-persistence-eclipsestore` | ⚠️ `EclipseStoreAuditChainStorage.openAt(Path)` — restart-sichere Kette (StorageTreeHardening, RW-Lock); Kette verifiziert über Prozess-Grenzen hinweg; seit 00.84.30 (SB46) Einträge und Checkpoints in Chunks zu 256 – ein Anhängen schreibt eine begrenzte Datenmenge, Speicherstände bis 00.84.x werden beim ersten Öffnen einmalig übertragen (vorher Sicherung anlegen, kein Rückweg auf 00.84.x); seit 00.84.30 (SB47) Grenzen über `openAt(Path, Limits)` (Standard: Warnung ab 1 Mio. Einträgen bzw. 1 GiB Payload, Abweisung ab 4 Mio. bzw. 4 GiB); seit 00.85.00 Online-Sicherung über `backupTo(Path)`, Wiederherstellen = `openAt` auf der Sicherung, danach Prüfung mit `AuditIntegrityVerifier` |

### Erweiterungen in `jCustos-events` / `jCustos-events-rest`

- ⚠️ **Envelope-Tap**: `SignedEnvelopePublisher`-SPI + `JCustosEventBus.subscribeEnvelope(...)` — EIN Kontrakt für alle Exporter; Fan-out nach Store-Append, Fehler-isoliert (`envelopePublisherFailureCount()`).
- ⚠️ **In-Tree-Publisher**: `LoggingEventPublisher` (named Stream `eu.jsentinel.jcustos.events`), `EventStreamPublisher` (`java.util.concurrent.Flow`), `JCustosAlert`/`JCustosAlertSink`/`LoggingAlertSink`/`JCustosAlertPublisher` (Schwelle default ERROR — kritische Verifikationsfehler erzeugen Alerts).
- ⚠️ **Self-Observability**: Marker `EventBusSelfObservabilityEvent` (die 6 INTEGRITY-Records), `EventBusObservabilityPublisher` (direct-dispatch, nie durch die signierte Pipeline → strukturell rekursionsfrei), `SelfObservabilityEvents.fromVerification(...)` (genau EIN Event pro Fehler; Replay → CRITICAL), `DeadLetterRecorder`.
- ⚠️ **Strict-Mode-Consume-Wiring**: `ConsumeFailureAction`/`ConsumeFailurePolicy` (`strict()` fail-closed / `operationalDefaults()` / Builder) + `ConsumeFailureHandler` (Event + Metrik-Seam + optional Dead-Letter + Operator-Log mit stabilen `events/...`-Codes; Fehlkonfiguration scheitert beim Wiring); `EventPublishService` mit optionalem Handler-Parameter, HTTP-Mapping unverändert.
- ⚠️ **Wire-Codec-Umzug**: `EnvelopeWireCodec`/`EventWireException` jetzt in `eu.jsentinel.jcustos.events.wire` (+ `encodeMetadata(...)`-Projektion ohne Payload/Signatur); events-rest behält einen `@Deprecated(forRemoval)`-Delegator für ein Release. `CanonicalJson` ist public (Export-Codec-Reuse).
- ⚠️ **V00.84 — Schlüsselbindung an den Producer** (JS-SEC-101): `JCustosEventVerificationKeyResolver.mayVerify(keyId, producerId, tenantId)` wird nach der Signaturprüfung gefragt; ein Schlüssel, der nicht an den beanspruchten Producer gebunden ist, ergibt `KeyNotAuthorizedForProducer`. `JdkKeyStoreKeyManagement` bindet über den Alias-Namen oder `withProducerBinding(...)`; ein eigener Resolver erbt „Key-ID = Producer-ID“.
- ⚠️ **V00.84 — Payload-Metadaten-Prüfung** (JS-SEC-107): `ConsumePipeline` dekodiert die kanonische Payload und vergleicht Event-Typ, Event-ID, Tenant, Subjekt und Zeitpunkt mit dem Envelope; Abweichung, nicht dekodierbare Payload oder unbekannter Content-Type ergeben `PayloadMetadataMismatch`. `Valid.payload()` liefert die geprüfte Payload — Konsumenten lesen das Event dort statt `canonicalPayload` selbst zu dekodieren.
- ⚠️ **V00.84 — Sequenzen und Ablehnungen**: ein frischer Scope akzeptiert nur bis `maxInitialSequence` (Default 1), eine begrenzte Lücke ist über `maxTolerableGap` tolerierbar (`new SequenceValidator(maxInitialSequence, maxTolerableGap)`), `resetSequence`/`releaseReservation` am `JCustosEventSequenceStore` (JS-SEC-105, JS-SEC-108); Ablehnungen nicht authentifizierter Envelopes laufen unter dem System-Tenant und sind auf 20 pro Minute gedrosselt (`suppressedUnauthenticatedCount()`, `SelfObservabilityEvents.isUnauthenticatedRejection`, JS-SEC-104); Dead Letters werden über `storeOrMerge` zusammengeführt, `InMemoryDeadLetterStore` hält standardmäßig 1 000 offene Datensätze (JS-SEC-109).
- ⚠️ **V00.84.30 — Mandantentrennung der Audit-Brücke** (SB52, CWE-668): `AuditEventBusListener` übergibt jedes Ereignis dem Audit-Dienst des Mandanten, dem das Ereignis gehört. `AuditEventBusListener.resolving(AuditServiceResolver)` für alle Mandanten (Resolver `serviceFor(TenantId)` liefert den Dienst je Mandant), `forTenant(TenantId, JCustosAuditService)` für einen Listener je Mandant (fremde Mandanten werden still ignoriert). Die Einzeldienst-Konstruktoren zeichnen nur noch den Mandanten auf, an den der Dienst gebunden ist (`StoreBackedJCustosAuditService.tenant()`, sonst `TenantId.DEFAULT`) — **Verhaltensänderung**: Ereignisse anderer Mandanten werden verworfen, gezählt (`unresolvedTenantDrops()`) und je Mandant einmal als `events/audit-tenant-unresolved` (`WARN`) gemeldet, nie unter einem fremden Mandanten aufgezeichnet. Doku: `docs/dx/5-minute-setup-eventbus.md` §4.
- ⚠️ **V00.84.30 — Geordnete Veröffentlichung je Bereich** (SB53, CWE-362): `DefaultJCustosEventBus.publish` führt Sequenzreservierung, Signatur, Replay-Markierung, Anhängen an den Envelope-Store und die Übergabe an die Envelope-Taps als einen Abschnitt unter einer Sperre je Mandant aus (begrenzte Tabelle mit 64 gestreiften `ReentrantLock` in `PublishPipeline`); die sequenzunabhängige Vorbereitung und die Zustellung an typisierte Listener bleiben außerhalb. Je Bereich (Mandant, Produzent) erreichen die Envelopes Store und Taps damit auch bei nebenläufigen Veröffentlichungen und über `publishAsync` in aufsteigender Sequenz; ein strikter Konsument (`new SequenceValidator()`, `REJECT`) verliert den Strom nicht mehr. Die Rückgabe einer Reservierung (`abandon`, Fehler beim Signieren) ist unter der Sperre exakt. **Verhaltensänderung**: Ein blockierender Tap verzögert andere Veröffentlichungen desselben Mandanten; eine Produzenten-Id darf nur von einer `PublishPipeline`-Instanz bedient werden. Doku: `docs/dx/5-minute-setup-eventbus.md` §2.
- ⚠️ **V00.84.30 — Feldlänge beim Veröffentlichen und Kodieren** (SB54, CWE-754, CWE-1284): `PublishPipeline` prüft Event-ID, Event-Typ, Mandant und Subjekt gegen die Wire-Grenze (`EnvelopeFieldLimits.DEFAULT_MAX_FIELD_LENGTH`, 256 UTF-16-Einheiten) **vor** der Sequenzreservierung und lehnt einen längeren Wert mit `EventPublishException` (Grund `SelfObservabilityEvents.REASON_FIELD_TOO_LONG`, `field-too-long`) ab, gemeldet als `EnvelopeRejectedEvent`; die Producer-ID wird beim Bau geprüft. Neue Überladung `new PublishPipeline(…, clock, maxFieldLength)`. `EnvelopeWireCodec.encode`/`encodeMetadata` wenden dieselbe Grenze an (`EventWireException`), `maxFieldLength()` nennt sie; `decode(encode(e))` gelingt für jedes kodierbare Envelope. Auch die Felder der Verdrahtung (Schlüssel-ID, Signaturalgorithmus, Payload-Inhaltstyp, Hash-Algorithmus und Hash) werden vor der Reservierung geprüft; die Grenze muss mindestens 37 betragen. `EnvelopeFieldLimits.boundOrHash(value[, max])` bildet einen Wert aus nicht vertrauenswürdiger Eingabe auf eine Form innerhalb der Grenze ab (längere Werte werden zu `overlong-sha256:` + SHA-256) und ist **nach** `SubjectKeyCanonicalizer.defaults()` anzuwenden, weil NFKC einen Namen bis auf das Achtzehnfache verlängern kann; `EnvelopeFieldLimits.loggable(value[, max])` liefert die protokollierbare Form (bei Überlänge nur die Länge). Vorher signierte der Produzent ein Envelope, das kein Konsument dekodieren konnte, und hinterließ eine Sequenzlücke, hinter der ein strikter Konsument alles ablehnte. **Verhaltensänderung**: Ereignisse mit längeren Feldern werden beim Veröffentlichen abgelehnt; Installationen mit legitim längeren Kennungen setzen dieselbe größere Grenze an Produzent und allen Konsumenten. Doku: `docs/dx/5-minute-setup-eventbus.md` §2.
- ⚠️ **V00.84.30 — Drossel für Ablehnungen authentifizierter Envelopes** (SB55, CWE-770, CWE-779): `ConsumeFailureHandler` meldet Ablehnungen authentifizierter Envelopes (Replay, Ablauf, Akzeptanzfenster, Sequenz, Producer-Policy, Payload-Abweichung) je Bereich (Ergebnisart, Mandant, Producer) höchstens `DEFAULT_AUTHENTICATED_EVENT_LIMIT` (20) Mal je `DEFAULT_AUTHENTICATED_EVENT_WINDOW` (1 Minute); eine Wiederholung desselben Envelopes wird innerhalb des Fensters nicht erneut gemeldet. Unterdrückte Meldungen zählt `suppressedAuthenticatedCount()`; die Zeile `events/authenticated-rejections-throttled` kündigt die Drossel an und fasst am Fensterende zusammen. Die Bereichstabelle ist auf 1 024 Einträge begrenzt, weitere Bereiche teilen ein Überlauf-Budget. Neuer Konstruktor mit `authenticatedEventLimit`/`authenticatedEventWindow`. Vorher erzeugte eine mitgeschnittene Kopie eines signierten Envelopes ohne Schlüssel je Einreichung ein `CRITICAL`-Ereignis, einen Alarm, einen Audit-Eintrag und eine Logzeile. **Verhaltensänderung**: Bei einer Replay-Flut erscheinen je Bereich und Fenster höchstens 20 Meldungen plus eine Zusammenfassung.
- ⚠️ **V00.87 — Übernahme und Zusage als eine Einheit** (SC028, CWE-460): `ConsumePipeline.verifyAndAccept(envelope, now, sink)` prüft, sagt zu (Sequenz-CAS, Replay-Markierung) und übergibt das `Valid`-Ergebnis an einen `AcceptedEnvelopeSink`; meldet der Sink einen Fehler oder wirft er, nimmt die Pipeline die Zusage zurück (`JCustosEventReplayStore.forget`, danach `JCustosEventSequenceStore.compareAndClear` bzw. `compareAndAdvance` zurück auf den vorherigen Wert) und antwortet mit `ConsumeCommitFailure` (`ROLLED_BACK` = wiederholbar, `REPLAY_MARK_KEPT`, `SEQUENCE_MOVED_ON`). Ein frischer Bereich wird dabei geleert, nicht auf `0` gesetzt. Die beiden SPI-Methoden sind Default-Methoden ohne Schreibwirkung (`false`); die mitgelieferten Stores implementieren sie atomar, die Testkit-Verträge prüfen sie (`supportsForget()`, `supportsCompareAndClear()`).

### Guides

- `docs/dx/5-minute-setup-monitoring.md`
- `docs/dx/5-minute-setup-event-exporters.md`
- `docs/dx/5-minute-setup-audit-integrity.md`

---

## 19. V00.86.00 — WebAuthn/FIDO2 (in Arbeit, Delta zu §1–§18)

> 00.86.00 liefert Hardware-Schlüssel und Passkeys mit rollenabhängiger Pflicht
> (Architektur und Arbeitspakete im Umbrella-Repo unter `docs/v00.86.00/`). Dieser
> Abschnitt wächst mit den Arbeitspaketen; bis zum Release ist alles ⚠️.

### Neues Modul `jCustos-webauthn` (S1)

| Modul | Zweck |
|---|---|
| `jCustos-webauthn` | ⚠️ Zeremonien für Registrierung und Anmeldung mit WebAuthn/FIDO2 auf Basis von webauthn4j 0.32.0 (Jackson 3). Im Spike `WebAuthnCeremonies` mit `startRegistration`/`finishRegistration` und `startAuthentication`/`finishAuthentication` (zweiter Faktor, passwortlos; seit RF12 paketintern, siehe unten): Optionen als JSON für den Browser, Antwort des Browsers als JSON-`String`, Ergebnis als `Result<…, CeremonyError>` mit stabilen Codes `webauthn/…`. Challenge mit 32 Byte, einmalig, gebunden an Zeremonieart, Sitzung bzw. Transaktion (SHA-256), Konto und UV-Anforderung, Ablauf nach `challengeTtl` (Standard 2 Minuten), Kapazität je Bindung und gesamt (Überlauf wird abgelehnt, nicht verdrängt). Prüfung von Origin (exakte Menge, kein `crossOrigin`), RP-ID, User Presence, User Verification am Flag, Signatur und Signaturzähler (Rücksprung = `webauthn/counter-regressed`, Zähler 0 = nicht unterstützt). Schlüsselklassen `AnyAuthenticator`, `DeviceBound` (BE = 0) und `AttestedHardware` (Attestation `direct`, Kette bis zu einem konfigurierten Trust-Anchor, AAGUID auf der Allowlist, keine Selbst-Attestation; `fido-u2f` meldet keine AAGUID und wird hier abgelehnt). Das Format `android-safetynet` lässt sich nicht prüfen und wird in jeder Schlüsselklasse abgelehnt. `WebAuthnConfiguration` prüft RP-ID und Origins beim Bau (`webauthn/rp-id-origin-mismatch`, `webauthn/insecure-origin` über `EndpointSecurity`). Im Spike speicherte der Aufrufer die Schlüssel (`SecurityKeyCredential`, `CredentialLookup`); seit S4b liegen sie im `WebAuthnCredentialStore`. Seit S2b liegen die gemeinsamen Werttypen (`CredentialId`, `UserHandle`, `KeyTransport`, `UserVerification`, `CeremonyId`, `CeremonyKind`, `CeremonyOptions`, `CeremonyError`) in `jCustos-core`, Paket `eu.jsentinel.jcustos.credential.webauthn`; die Store-SPIs stehen dort bereit (Abschnitt S2b). Seit S4b implementiert `DefaultWebAuthnCeremonyService` die Core-SPI `WebAuthnCeremonyService` über diese Stores (Abschnitt S4b). Seit RF12 ist der Dienst der einzige öffentliche Weg, eine Zeremonie zu starten oder abzuschließen (siehe unten). Keine webauthn4j- oder Jackson-Klasse in der öffentlichen API. |

**RF12 (Exit-Review 14.12.2026):** `WebAuthnCeremonies` ist nur noch der paketinterne Prüfkern von `DefaultWebAuthnCeremonyService`, ohne eigene Zeremonietabelle und ohne `start…`/`finish…`-Methoden. Der öffentliche Abschlussweg des Spikes prüfte die Signatur gegen einen vom Aufrufer gelieferten Schlüssel, ließ aber den Schlüsselstatus (ein wegen Zählerrücksprung gesperrter Schlüssel meldete sich an), Zulassung und Sperre des Anmeldewegs `SECURITY_KEY`, das Gate der Credential-Prüfung, die Mengendrosselung, das Speichern des Zählers und die Sperre des Schlüssels nach `webauthn/counter-regressed` aus (Architektur 6.3, 6.6). `WebAuthnModuleBoundaryTest` stellt sicher, dass außer dem `WebAuthnCeremonyService` keine öffentliche Methode des Moduls eine Zeremonie startet oder abschließt; die Zeremonietests von S1 (`WebAuthnCeremoniesTest`) laufen über `DefaultWebAuthnCeremonyService` und die In-Memory-Stores des Kerns.

**Migration (RF12):** `WebAuthnCeremonies` ist nicht mehr öffentlich; `AuthenticationStart`, `CredentialLookup` und die Konstante `WebAuthnCeremonies.CHALLENGE_LENGTH` entfallen (die Länge der Challenge steht in `WebAuthnCeremonyStore.CHALLENGE_LENGTH`). Wer die Zeremonien des Spikes direkt nutzte, baut `DefaultWebAuthnCeremonyService.builder(configuration, credentialStore, accountStateStore, rules)` und ruft `startRegistration`/`finishRegistration` bzw. `startAuthentication`/`finishAuthentication` mit `RegistrationRequest`, `AuthenticationRequest` und `CeremonyBinding` des Kerns auf; die Schlüssel liegen dann im `WebAuthnCredentialStore` statt beim Aufrufer. Alle Typen sind `@ExperimentalJCustosApi` und unveröffentlicht.

### Abhängigkeits- und Build-Regeln (S1)

- `ban-json-libraries` in `jCustos-core`, `jCustos-rest` (neu), `jCustos-dx`, `jCustos-jwt`,
  `jCustos-oauth2`, `jCustos-events`, `jCustos-identity-oidc`: zusätzlich `tools.jackson.*`
  (Jackson 3) und `com.webauthn4j:*` außerhalb des Test-Scopes verboten.
- `ban-vulnerable-jackson` im Parent deckt auch `tools.jackson.dataformat:*` ab;
  `jackson-dataformat-cbor` ist in `<dependencyManagement>` auf `jackson3.version` gepinnt.
- Architekturtest `WebAuthnModuleBoundaryTest`: kein Hauptquelltext eines anderen Moduls
  importiert `com.webauthn4j` (Schutz für die Vaadin-Module, in denen Jackson 3 über Flow
  ohnehin vorhanden ist).
- Nitrokey 3: AAGUIDs, Zertifikate und empfohlene Trust-Anchors mit Quellen in
  `docs/security/webauthn/nitrokey-3.md`.

### Single-Use-Token-Kern (ER07-B.1)

Gemeinsamer Kern für Tokens, die genau einmal eingelöst werden (Paket
`eu.jsentinel.jcustos.credential.token.single` in `jCustos-core`, alles ⚠️
`@ExperimentalJCustosApi`). Die bestehenden Dienste (`credential.reset.PasswordResetService`,
`accountlifecycle.PasswordResetService`, `EmailVerificationService`) nutzen den Kern seit
ER07-B.2 (nächster Abschnitt); die Eclipse-Store-Implementierung liegt seit ER07-B.3 vor
(übernächster Abschnitt).

| Typ | Zweck |
|---|---|
| `SingleUseTokenStore<R>` | Zwei atomare Operationen ohne Default-Implementierung: `issueReplacingOpen(owner, fresh, now, siblingRule)` speichert neue Datensätze und entwertet die offenen Geschwister desselben Besitzers und Zwecks in einem Schritt; `claim(verified, now, siblingRule)` löst genau den Datensatz ein, gegen den der Aufrufer das Geheimnis geprüft hat, sofern er offen und nicht abgelaufen ist, und entwertet die Geschwister je Regel im selben Schritt; nennt der Lookup-Schlüssel inzwischen einen anderen Datensatz (der geprüfte wurde bereinigt und der Schlüssel neu vergeben), ändert der Claim nichts und meldet `Stale` (RF08, Vergleich über `SingleUseTokenRecords.isSameRecord`: Zweck, Besitzer, Schlüssel, Ausstellungs- und Ablaufzeit, Verifier-Digest, Version nicht älter). Ein Einlösen allein über den Lookup-Schlüssel gibt es nicht (RF08-D2, die Default-Methode `claim(purpose, lookupKey, now, siblingRule)` ist in V00.86 entfernt): Wer keinen geprüften Datensatz hat, liest ihn mit `find` und löst genau diesen ein. Dazu `find`, `openFor`, `retireOpen`, `purgeExpired`. Geschwister werden `RETIRED`, nicht gelöscht; ein später vorgelegter verdrängter Token wird als `Retired` erkannt. Kapazität (CWE-770): Ein voller Store entfernt zuerst eingelöste, entwertete und abgelaufene Datensätze und lehnt dann mit `TokenCapacityExceeded` (`STORE` oder `OWNER`) ab, ohne etwas zu ändern; die Geschwister, die der Aufruf entwertet, zählen als frei (NB04-1), ein offener fremder Datensatz wird nie verdrängt. Abweichung vom Konzept (Regel 3, „nur `purgeExpired` entfernt“): Wie beim `InMemoryResetTokenStore` (NB04-1) entfernt ein voller Store auch eingelöste und entwertete Datensätze anderer Besitzer; ein danach vorgelegter Replay oder verdrängter Token gilt dann als `Unknown` statt `AlreadyUsed` bzw. `Retired`. Ein Store mit freiem Platz behält diese Datensätze |
| `SiblingRule` | `RETIRE_ON_ISSUE_AND_CLAIM` (Reset, E-Mail, Einrichtungslink), `RETIRE_ON_ISSUE` (Generation von Wiederherstellungscodes), `NONE` (Zeremonie-Challenges, begrenzt je Besitzer) |
| `ClaimOutcome<R>` | `Claimed` (mit Zahl der entwerteten Geschwister), `Unknown`, `AlreadyUsed` (Replay), `Expired`, `Retired`, `Stale` (RF08: der Schlüssel nennt einen anderen als den geprüften Datensatz; nichts wird verbraucht, `SingleUseTokenService` meldet `RedeemRefusal.Unknown` und protokolliert `credential/single-use-token-claim-stale`) |
| `SingleUseTokenRecord<R>`, `BasicSingleUseToken`, `TokenPurpose`, `TokenOwner`, `SingleUseState` | Datensatz ohne Geheimnis: Zweck, Besitzer (Mandant + Schlüssel), Lookup-Schlüssel, optional Digest des Verifiers, Ausstellung, Ablauf (Ablauf gilt ab `expiresAt` einschließlich), Zustand `OPEN`/`CONSUMED`/`RETIRED`/`EXPIRED`, Version. `SingleUseTokenRecords.transition` prüft, dass ein Zustandswechsel nur Zustand und Version ändert |
| `InMemorySingleUseTokenStore<R>` | Eine Sperre je Store; Standardgrenze `CapacityBound.DEFAULT_MAX_ENTRIES`, optional Grenze offener Datensätze je Besitzer und Zweck. Die Bereinigung ist wie in den Reset-Token-Stores (JS-SEC-074) abgesichert: Der Store führt die Zahl der nicht mehr offenen Datensätze und eine untere Schranke des frühesten Ablaufs und durchsucht den Bestand nur, wenn dabei etwas frei werden kann. Ein voller Store aus offenen, gültigen Datensätzen lehnt deshalb ohne Durchlauf ab (CWE-400); ein Besitzer, der seinen Token ersetzt, entfernt nur die eigenen entwerteten Geschwister |
| `SingleUseTokenService<R>` | Ablauf je Zweck: `issue(owner, ttl, clientAddress, factory)` (Drossel über `withAbuseDetection` vor jedem Zugriff, Klartext genau einmal als `SecretValue`; scheitert die Ausstellung – Ablehnung, Fehler der Fabrik, Datensatz abweichend vom Material oder nicht in Version 0, Ausnahme des Stores –, wird der Klartext vernichtet; `issue` speichert genau einen Datensatz), seit S8 `issueGeneration(owner, count, ttl, clientAddress, factory)` (Entscheidung ER07-B.1-D1: eine Generation von bis zu `MAX_GENERATION_SIZE` = 100 Tokens in einem atomaren `issueReplacingOpen`-Aufruf, kollidierende Lookup-Schlüssel werden neu erzeugt, Audit einmal je Generation über `SingleUseAuditMapper.generationIssued`) und `redeemFor(owner, presented)` (Token eines anderen Besitzers gilt als `Unknown` und kostet wie ein unbekannter), `redeem(tenant, presented[, check])`, `validate` ohne Einlösen, `retireOpen`, `openFor`, `purgeExpired`. Ablehnungen als `IssueRefusal` bzw. `RedeemRefusal` (`Malformed`, `Unknown`, `Mismatch`, `CheckFailed`, `AlreadyUsed`, `Expired`, `Retired`) mit stabilen Codes `credential/single-use-token-…`; nach außen erhalten alle dieselbe Antwort (CWE-203). Ein Token eines fremden Mandanten ist `Unknown`. Audit über `SingleUseAuditMapper<R>` je Fachdienst |
| `TokenFormat` | `selectorVerifier()` (Selector als Lookup-Schlüssel, SHA-256 des Verifiers, Vergleich in konstanter Zeit) und `opaqueHash(TokenHasher)` (32 Byte, Hash als Lookup-Schlüssel); `absorbUnknown` als Haken für Formate mit teurer Prüfung (KDF); seit S8 `mint(owner)` und `read(owner, presented)` für Formate, deren Lookup-Schlüssel nur je Besitzer eindeutig ist (Standard: Delegation an `mint()`/`read(presented)`) |
| `SingleUseTokenStoreContract<R>` (persistence-testkit) | Generischer Vertrag: Geschwisterregeln beim Ausstellen und Einlösen, einmaliges Einlösen, verdrängter Token als `Retired`, 32 nebenläufige Ausstellungen lassen genau einen offenen Token, 32 nebenläufige Einlösungen gelingen genau einmal, nebenläufiges Einlösen von Geschwistern gelingt genau einmal, volle Kapazität lehnt ab und ändert nichts, nebenläufige Ausstellungen verschiedener Besitzer in den letzten freien Platz lassen genau eine zu, abgelaufene Geschwister werden beim Ausstellen `EXPIRED` und nicht als entwertet gezählt, ein Claim nach Bereinigung und Neuvergabe des Schlüssels ist `Stale` und lässt den neuen Datensatz offen (RF08, über `purgeExpired` und über die Bereinigung eines vollen Stores), ein Besitzer kann seinen offenen Token auch dann ersetzen, Grenze je Besitzer, Ablauf, `purgeExpired`, Neustart, Mandantentrennung. Bindungen erklären ihre Grenzen (`newBoundedStore`, `newOwnerBoundedStore`, SB89) und ihren Neustart (`reopen`/`processScoped`, SB90); ein Satztyp mit nur einem Zweck nennt ihn mit `purpose()` und erklärt `recordsOfOtherPurposes()` als `false` (RF05, z. B. `RecoveryCodeRecord`), dann entfallen nur die Schritte, die einen Satz eines anderen Zwecks bauen. Ein Store, der Ausstellen bzw. Einlösen in zwei Schritten ausführt oder die Kapazität getrennt vom Speichern prüft, fällt durch die Nebenläufigkeitstests; ein Store, der nur über den Lookup-Schlüssel einlöst, fällt durch die RF08-Fälle |

### Fachdienste auf dem Single-Use-Token-Kern (ER07-B.2)

Die drei Dienste mit einmal einlösbaren Links laufen seit **V00.86** über
`SingleUseTokenService` (⚠️ `@ExperimentalJCustosApi`). Ihre öffentlichen Antworten bleiben
gleich; geändert haben sich die Atomarität des Einlösens und das Audit der Ablehnungen.

| Typ | Zweck |
|---|---|
| `credential.reset.PasswordResetService` | Öffentliche API unverändert. Intern `SingleUseTokenService` über `ResetTokenStores.asSingleUse(resetTokenStore, clock)` (Zweck `password-reset`, Selector/Verifier). Das Einlösen ist **ein** Store-Schritt, der den Link verbraucht und alle anderen offenen Links des Kontos entwertet (`ResetTokenStore.consumeRetiringOpenTokens`); bis V00.85 entwertete der Dienst die Geschwister einzeln nach dem Schreiben des Passworts. Ein verdrängter oder entwerteter Link wird als `PasswordResetRejected.Reason.RETIRED` auditiert (bisher `NOT_ISSUED`). Der genaue Grund (abgelaufen, verbraucht, entwertet) steht erst nach passendem Verifier im Audit; ein falscher Verifier ist immer `VERIFIER_MISMATCH`. Wie ein abgelaufener Link löst auch ein vorgelegter Link mit falschem Verifier die Prüfung nach JS-SEC-121 aus: Ist kein offener Link mehr übrig, kehrt ein Konto auf dem Weg aus `COMPROMISED` dorthin zurück |
| `ResetTokenStore.consumeRetiringOpenTokens(selector)` + `ResetTokenClaim`, `ResetTokenStores` | Neue Default-Methode (nicht atomar: erst `markConsumedIfCurrent`, dann Entwertung der Geschwister); `InMemoryResetTokenStore` überschreibt sie unter seiner Sperre. `ResetTokenStores.isAtomic(store)` meldet, ob ein Store eine der nicht atomaren Default-Methoden (`replaceOpenTokens`, `consumeRetiringOpenTokens`) behält; der Adapter protokolliert das einmal als `credential/legacy-reset-store-not-atomic`. Der Adapter kennt einen Zweck, den Standardmandanten und einen Link je Ausstellung; `purgeExpired` entfernt nichts (der Store bereinigt selbst). `ResetTokenStoreContract` (`jCustos-persistence-testkit`) prüft `consumeRetiringOpenTokens` einschließlich nebenläufiger Einlösungen von Geschwister-Links und von Einlösungen neben neuen Anforderungen; ein Store mit der Default-Methode besteht diese Fälle nicht. `ResetTokenStore` ist in V00.86 **nicht** veraltet markiert: `credential.reset.PasswordResetService` hat noch keinen Konstruktor über `SingleUseTokenStore`, und der Status vor dem Reset (`statusBeforeReset`, JS-SEC-121) liegt weiterhin im `ResetTokenStore`. Eine Abkündigung ohne Ersatz würde jede Anwendung warnen, ohne ihr einen Weg zu bieten; sie folgt zusammen mit einem Ersatzkonstruktor |
| `accountlifecycle.PasswordResetService` | ⚠️ `@Deprecated(since = "00.86.00")` (Entscheidung ER07-B-1 a, ohne Entfernungstermin): Für „Passwort vergessen“ gilt `credential.reset.PasswordResetService`. Einziger Store ist `SingleUseTokenStore<BasicSingleUseToken>` (Zweck `password-reset-subject`); die Konstruktoren mit `PasswordResetTokenStore` und mit `PasswordHasher` sind in V00.86 entfernt (RF08-D3). Ablehnungen von Anforderung und Einlösung werden als `PasswordResetRejected` auditiert (`THROTTLED`, `CAPACITY_EXCEEDED`, `MALFORMED_TOKEN`, `UNKNOWN_SELECTOR`, `EXPIRED`, `NOT_ISSUED`, `RETIRED`), gebündelt wie beim Reset des Credential-Stores; `publishDueRefusalAudit()` und `flushRefusalAudit()` wie dort |
| `accountlifecycle.EmailVerificationService` + `EmailVerificationToken` | Einziger Store ist `SingleUseTokenStore<EmailVerificationToken>` (Zweck `email-verification`, Datensatz mit Adresse); die Konstruktoren mit `EmailVerificationTokenStore` und mit `PasswordHasher` sind in V00.86 entfernt (RF08-D3). Ablehnungen als neues Audit-Ereignis `EmailVerificationRejected` |
| ~~`AccountLifecycleTokenStores`~~, `LegacySubjectTokenStoreAdapter` | In V00.86 entfernt (RF08-D3): Die alten Schnittstellen ändern einen Link nur über seinen Hash und können ein Einlösen deshalb nicht an den geprüften Datensatz binden (RF08) |
| Vertragstests der Adapter | `SingleUseTokenStoreContract` läuft in `jCustos-persistence-testkit` gegen den Adapter `ResetTokenStores.asSingleUse` über `InMemoryResetTokenStore`. Fälle, die die Schnittstelle nicht abbilden kann (andere Zwecke oder Mandanten, Generationen), sind in der Testbindung mit Begründung angepasst oder übersprungen. Die Bindungen der beiden entfernten Adapter entfallen mit ihnen (RF08-D3) |
| ~~`PasswordResetTokenStore`, `EmailVerificationTokenStore`, `InMemoryPasswordResetTokenStore`, `InMemoryEmailVerificationTokenStore`~~ | In V00.86 entfernt (RF08-D3), ebenso `PasswordResetTokenStoreContract` und `EmailVerificationTokenStoreContract` im Testkit sowie `EclipseStoreJCustosStorage.passwordResetTokenStore()` und `emailVerificationTokenStore()`; Ersatz: `InMemorySingleUseTokenStore` bzw. `singleUseTokenStore(...)` |

**Migration:** Ein erschöpfendes `switch` über `AuditEvent` braucht einen Zweig für
`EmailVerificationRejected`, eines über `PasswordResetRejected.Reason` einen für `RETIRED`.
Wer Audit-Ereignisse der Dienste der Kontoverwaltung zählt, sieht zusätzlich die
Ablehnungsereignisse.

### Single-use tokens in Eclipse Store (ER07-B.3)

Persistent implementations of the single-use token core in `jCustos-persistence-eclipsestore`
(⚠️ accessors on the `@ExperimentalJCustosApi` facade `EclipseStoreJCustosStorage`, since
**V00.86**).

| Type | Purpose |
|---|---|
| `EclipseStoreJCustosStorage.singleUseTokenStore(Class<R>)`, `singleUseTokenStore(Class<R>, int maxOpenPerOwner)` | `SingleUseTokenStore<R>` over Eclipse Store. One table per `TokenPurpose` (`EclipseStoreJCustosRoot.Tables.singleUseTokens`), created by the first issue of the purpose (or the move of earlier tokens into it) and shared by every view of the storage. `issueReplacingOpen` and `claim` run under the storage's write lock and store what they changed in one transaction, so they are atomic as in the in-memory store. Bound per purpose: at most the bound of `openAt(Path, int)` records of every state; a full purpose drops consumed, retired and expired records (gated as in `InMemorySingleUseTokenStore`, so a purpose full of open records refuses without a scan, CWE-400) and then refuses with `TokenCapacityExceeded`; one purpose filling up never refuses another. Optional bound of open records per owner and purpose for the view. A table holds records of one final class; a view of another class is refused with `persistence/single-use-record-type-mismatch`. `purgeExpired` purges the tables of the view's record type. The account-lifecycle services use `BasicSingleUseToken` (`password-reset-subject`) and `EmailVerificationToken` (`email-verification`) |
| `EclipseStoreJCustosStorage.resetTokenStore()` | First persistent `ResetTokenStore` for `credential.reset.PasswordResetService` (family A, gap G16): the links live in the single-use table of the purpose `password-reset` and survive a restart, the status before a reset (JS-SEC-121) is kept next to them. `replaceOpenTokens`, `consumeRetiringOpenTokens` and `retireOpenTokens` are single write operations, so `ResetTokenStores.isAtomic` is `true`. Bounded like `InMemoryResetTokenStore`, with the same capacity code `credential/reset-token-store-capacity-exceeded` |
| Storages written before V00.86 | Opening adds only the empty containers of the new tables, which V00.85 can still read. Decision ER07-B-2 a, refined after the review of ER07-B.3: the open, unexpired tokens of the old password-reset and e-mail verification tables are **moved** into the table of their purpose when a view of `BasicSingleUseToken` or `EmailVerificationToken` first works on that purpose, in the transaction of that operation. Moved means removed from the old table, so a link is never open in both stores and cannot be redeemed once through each (CWE-613, CWE-640). Tokens the purpose table has no room for, cannot represent or already holds the key of are withdrawn and counted apart; the log line `persistence/single-use-tokens-adopted` names the numbers. Consumed and expired tokens stay in the old table. Since RF08-D3 the old tables have no store of their own (`passwordResetTokenStore()` and `emailVerificationTokenStore()` were removed in V00.86); they stay in the root, unchanged in layout, only so that an earlier storage opens and its open tokens move. The first purpose table stored - by a move, the first token issued through `singleUseTokenStore(...)` or the first reset link - is the point of no return: from then on V00.85 can no longer open the storage (`docs/security/credentials/playbooks/rollback-boundaries.md`). Back up before the update |
| Tests | `SingleUseTokenStoreContract` against the Eclipse-Store store with real restarts and 32-thread races; `ResetTokenStoreContract` and a reset across a restart through the real service for `resetTokenStore()`; `SingleUseTokenLayoutCompatibilityTest` writes a storage with the released 00.85.00 artefacts in a child JVM, opens it with this version, redeems the moved links through the services and checks with the released artefacts that opening alone keeps the storage readable for 00.85.00 and the first use of the single-use store does not; `EarlierTokenStoreBridgeTest` covers the move and the withdrawal counts |

**Migration:** none required. To move the account-lifecycle services onto the persistent
store, construct them over `storage.singleUseTokenStore(BasicSingleUseToken.class)` or
`storage.singleUseTokenStore(EmailVerificationToken.class)` instead of the deprecated stores;
the links still open when the new store first works on their purpose keep working, once. Upgrading
the jar alone does not cross the rollback boundary; the first use of the new stores does. For "forgot password" over a
credential store, pass `storage.resetTokenStore()` to `credential.reset.PasswordResetService`.

### Absicherungsstufen, `acr` und `amr` (B1)

Gemeinsame Sprache für „wie stark ist diese Sitzung angemeldet“ – Grundlage für Step-up,
TOTP und die acr/amr-Brücke (Paket `eu.jsentinel.jcustos.authentication.assurance` in
`jCustos-core`, alles ⚠️ `@ExperimentalJCustosApi`). In diesem Schritt nur Typen und
Standardabbildung; Sitzungsspeicher (S2b/S5a), RP-Übernahme (B3) und Token-Claims (B6) folgen.

| Typ | Zweck |
|---|---|
| `AssuranceLevel` | Geordnet, schwächste zuerst: `SINGLE_FACTOR`, `MULTI_FACTOR`, `PHISHING_RESISTANT`, `HARDWARE_BOUND`; `satisfies(minimum)` (höhere Stufe erfüllt niedrigere), `strongest(a, b)` |
| `ProofMethod`, `AuthenticationProof` | Ein abgeschlossener Nachweis: Methode (`PASSWORD`, `SECURITY_KEY`, `TOTP`, `RECOVERY_CODE`, `ENROLMENT_LINK`, `FEDERATED`), Zeitpunkt, bei WebAuthn UV und gerätegebunden (BE = 0), bei `FEDERATED` die `UpstreamAuthentication`. Unmögliche Kombinationen lehnt der Konstruktor ab; Fabriken `password`, `totp`, `recoveryCode`, `enrolmentLink`, `deviceBoundKey`, `syncedPasskey`, `federated` |
| `UpstreamAuthentication` | Was ein vorgelagerter OpenID Provider meldete (`iss`, `acr`, `amr` in seiner Reihenfolge) und die zugewiesene Stufe |
| `AuthenticationContext` | Unveränderliche Sicht aus den Nachweisen: `authTime` (frühester Nachweis), Methoden, `amr`, Stufe, ausgehendes `acr`, Aussteller einer föderierten Anmeldung. `from(proofs, vocabulary)` liefert ein `Result`; leere Liste, föderierte Anmeldungen zweier Aussteller oder ein Vokabular, das seinen Vertrag verletzt (leerer `amr`- oder `acr`-Wert, keine Stufe), → Fehler statt Ausnahme |
| `AssuranceVocabulary`, `DefaultAssuranceVocabulary` | `amrOf`, `levelOf`, `acrOf` (ausgehend), `levelOfAcr`, `levelOfAmr` (eingehend), `supportedAcrValues` (Quelle für `acr_values_supported`). Standard: Passwort `pwd`; TOTP und Wiederherstellungscode `otp`; synchronisierter Passkey `swk` (PHISHING_RESISTANT), gerätegebundener Schlüssel `hwk` (HARDWARE_BOUND), bei UV zusätzlich `user`; Einrichtungslink ohne `amr` und ohne Faktor; föderiert: `amr` des IdP unverändert, Stufe genau wie vom Mapper des Ausstellers zugewiesen – die `amr`-Angaben des IdP heben eine föderierte Anmeldung für sich nie an und ergänzen kein `mfa`. Zwei verschiedene Faktorarten (Wissen, Besitz, Inhärenz) ergeben zusätzlich `mfa` und mindestens `MULTI_FACTOR`, sofern mindestens ein lokaler Nachweis beteiligt ist, sonst gilt die höchste Einzelstufe. Eine föderierte Anmeldung unterhalb von `MULTI_FACTOR` steuert dazu höchstens eine Faktorart bei: die, die ihre bekannten `amr`-Werte einheitlich nennen, und keine, wenn sie mehrere nennen. `acr` gemäß Entscheidung BR-1 a: `urn:jcustos:acr:sf`, `urn:jcustos:acr:mfa`, `phr`, `phrh`, ersetzbar über `withAcrValues` (Werte eindeutig und nur aus RFC-6749-`NQCHAR`-Zeichen wie bei Scope-Token: druckbares ASCII ohne Leerzeichen, `"` und `\`). Eingehend: `levelOfAcr` des Standards prüft den Aussteller nicht – jeder vertrauenswürdige IdP, der einen konfigurierten Wert sendet, erhält dessen Stufe; welcher Aussteller welchen Wert behaupten darf, entscheidet der Mapper je Aussteller (B3). Unbekanntes `acr`/`amr` ergibt keine Stufe (der Aufrufer setzt `SINGLE_FACTOR`, BR-2); `amr` allein erreicht höchstens `MULTI_FACTOR` |
| `AmrValues` | Die Werte des RFC-8176-Registers mit Einteilung nach Faktorart |

### TOTP-Kern nach RFC 6238 (T1)

Zeitbasierte Einmalpasswörter als zweiter Faktor (Paket
`eu.jsentinel.jcustos.authentication.totp` in `jCustos-core`, alles ⚠️
`@ExperimentalJCustosApi`). HMAC aus der JCA (`javax.crypto.Mac`), keine Fremdbibliothek. In
diesem Schritt nur der zustandslose Algorithmus; die verschlüsselte Ablage mit Compare-and-set
folgt im nächsten Abschnitt (T2), Einrichtung und Anmeldung mit eigener Fehlergrenze (T3) sowie
Oberfläche (T4) folgen.

| Typ | Zweck |
|---|---|
| `TotpParameters` | Algorithmus, Stellen, Zeitschritt, Fenster; `DEFAULT` = SHA-1, 6 Stellen, 30 s, Fenster 1. Der Konstruktor lehnt alles außerhalb der Grenzen ab: Stellen nur 6 oder 8, Zeitschritt fest 30 s, Fenster nur 0 oder 1 – die Toleranz bleibt so bei höchstens ±30 s, ±2 oder ein längerer Zeitschritt lässt sich nicht konfigurieren. `T0` ist immer die Unix-Epoche |
| `TotpAlgorithm` | `SHA1` (Standard), `SHA256`, `SHA512` mit JCA-Namen, `otpauth`-Namen und Länge eines neuen Geheimnisses (20, 32, 64 Byte) |
| `TotpGenerator` | `stepAt(instant)`, `startOf(step)`, `codeAt(secret, instant)`, `codeFor(secret, step)`: HOTP nach RFC 4226 mit dem Zeitschritt als Zähler, führende Nullen bleiben erhalten. Geheimnis mindestens 16 Byte (128 Bit, RFC 4226 R6), wird nicht gehalten; die HMAC-Ausgabe wird überschrieben. Geprüft gegen alle Testvektoren aus RFC 6238 Anhang B und RFC 4226 Anhang D |
| `TotpVerifier` | `verify(secret, code, lastAcceptedStep)` bzw. `verifyAt(…, now)` liefert `Result<TotpMatch, TotpRejection>`. Berechnet und vergleicht alle Fensterpositionen mit `MessageDigest.isEqual` ohne vorzeitigen Abbruch. Akzeptiert nur einen Code, dessen Zeitschritt **größer** als `lastAcceptedStep` ist (`NO_ACCEPTED_STEP` = −1 für ein Konto ohne akzeptierten Code): derselbe Code ein zweites Mal und ein älterer Code nach einem neueren sind `Replay`. Eingabe streng: genau die konfigurierte Zahl ASCII-Ziffern |
| `TotpMatch` | Akzeptierter Zeitschritt (neuer `lastAcceptedStep`, vom Aufrufer per Compare-and-set auf dem Datensatz zu speichern – von zwei nebenläufigen Prüfungen desselben Codes gewinnt so genau eine) und Abweichung −1/0/+1 vom aktuellen Schritt |
| `TotpRejection` | `Malformed`, `Mismatch`, `Replay(step)` mit stabilen Codes `totp/…`; nach außen erhalten alle dieselbe Antwort (CWE-203), ein Replay zählt in T3 als Fehlversuch und wird gesondert auditiert |
| `TotpSecrets` | `generate(algorithm, secureRandom)` und `toBase32(bytes)` (RFC 4648, Großbuchstaben, ohne Auffüllung) für den `otpauth`-URI; beide liefern Arrays, die der Aufrufer nach Gebrauch überschreibt |

### TOTP secrets and credential store (T2)

Encrypted storage of the TOTP secret and the replay barrier (package
`eu.jsentinel.jcustos.authentication.totp` in `jCustos-core`, store in
`jCustos-persistence-eclipsestore`, contract in `jCustos-persistence-testkit`, all ⚠️
`@ExperimentalJCustosApi`). Enrolment, sign-in and the failure limit: T3, next section.

| Type | Purpose |
|---|---|
| `TotpSecretCipher`, `TotpCipherFailure` | SPI that seals and opens a TOTP secret with authenticated encryption bound to associated data: `seal(secret, aad)`, `open(sealed, aad)` (`Result`), `keyId()` of the active key, `needsReseal(sealed)` after a rotation. Failures `UNKNOWN_KEY`, `UNAUTHENTIC`, `UNAVAILABLE` with codes `totp/cipher-…`; every one fails the check closed. The opened secret belongs to the caller, who overwrites it |
| `AesGcmTotpSecretCipher` | AES-256-GCM from the JCA: random 96-bit nonce per seal, 128-bit tag; the associated data are a domain label, the key id and the caller's data. Keys of exactly 32 bytes, one active and any number of retired ones (rotation). Key sources as for the pepper (decision TOTP-3 a): `fromDirectory(path).activeKeyId(…).retiredKeyId(…).load()` reads one Base64 file per key id under the rules of `FilePepperService` (mode `0400`/`0600`, owned by the process user, no symbolic or hard link, directory not writable by others); `fromEnvironment(System::getenv).activeKey(keyId, variable)` reads Base64 from environment variables (weaker: the value cannot be wiped and the environment is readable by the same user); `builder()` takes keys directly. A load failure starts with `totp/cipher-key-rejected` and names the file or variable, never the content. `wipe()` zeroes the keys; `toString` shows key ids only. A PKCS#11 cipher is the planned next stage |
| `EncryptedSecret` | Key id, nonce, ciphertext with tag; arrays copied in and out, compared by content, `toString` with lengths only |
| `TotpCredentialRecord`, `TotpCredentialId` | The active credential of an account: tenant, subject, enrolment id (random 128 bits, new for every enrolment), algorithm, digits, period, sealed secret, `lastAcceptedStep`, `createdAt`, `lastUsedAt`, `version`. `associatedData()` = domain label plus tenant, subject and enrolment id, each length-prefixed: a sealed secret copied to another account, another tenant or another enrolment does not open (`UNAUTHENTIC`). `withAcceptedStep` only moves forward, `withSealed` re-seals; `toString` never shows the sealed bytes |
| `TotpCredentialStore`, `TotpStoreRefusal` | One credential per account: `activate` (version 0) replaces an older enrolment atomically and refuses the active enrolment a second time (`Duplicate`, so a replayed confirmation cannot set the step back); `advanceLastStep(expected, step, usedAt)` and `reseal(expected, sealed)` are compare-and-set on enrolment **and** version (`Stale`, `NotFound`), a step not greater than the stored one is `StepNotAdvanced`; `remove(tenant, subject)`; tenant separation on every operation. **Removal epoch (RF09):** every `remove` raises `removalEpoch()`, whether or not it found a credential, and `activateIfNotRemovedSince(record, epoch)` refuses with `Stale` in the same atomic step once a removal ran since the epoch was read - one epoch per store, working state that need not survive a restart. Refusals change nothing and carry codes `totp/store-…` |
| `InMemoryTotpCredentialStore` | One lock, bounded (default 100 000 accounts, `totp/credential-store-capacity-exceeded`; an account with a credential can always replace it); lives as long as the process |
| `EclipseStoreJCustosStorage.totpCredentialStore()` | Persistent store in `Tables.totpCredentials`, one slot per account, every write under the storage's write lock in one transaction, bound of `openAt(Path, int)` (`persistence/totp-credential-store-capacity-exceeded`). Stored as plain components (`StoredTotpCredential`), the plaintext secret never. The first call creates the empty table, which V00.85 can still open; the first stored credential is the rollback boundary (`rollback-boundaries.md`) |
| `SecretKeyFiles` (`credential.password.pepper`) | Public entry to the key-file rules of the pepper for other key sources: `readBase64Keys(directory, keyIds, code)`, `requireKeyId`, `decode` |
| `jCustos-persistence-testkit`: `TotpCredentialStoreContract` | Activation and replacement, duplicate activation, compare-and-set with 32 racing threads (same code: exactly one wins; different steps: exactly one wins), monotonic step, re-seal, tenant separation, removal, bound, restart, a sealed secret copied to another account or tenant does not open (also after a restart), no secret in `toString`. `TotpStoreContractCatchesBrokenStoresTest` proves the contract fails for a two-step compare-and-set, a compare-and-set blind to the enrolment, a step that goes back, a re-activation and a leaking `toString` |

### TOTP services: enrolment, sign-in, step-up and reset (T3)

The services on top of the TOTP core and store (TOTP concept A.1, A.4, A.5; decision TOTP-1 a).
All ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`, in `jCustos-core`, package
`eu.jsentinel.jcustos.authentication.totp.service`. The Vaadin panel (T4) and the REST handler
(T5) build on them.

| Type | Purpose |
|---|---|
| `TotpEnrolmentService` | `start(tenant, subject, freshSession, accountName)`: checks the rule and a fresh proof of the session, generates the secret, seals it for the credential it will become and keeps it as a **pending** enrolment - a single-use token of purpose `totp-enrolment` (opaque hash token, `RETIRE_ON_ISSUE_AND_CLAIM`, 10 minutes, at most 1 hour); a new start retires the earlier pending one. Returns `TotpEnrolment` once: the enrolment token, `otpauth://totp/{issuer}:{account}?secret=…&issuer=…&algorithm=…&digits=…&period=30` (issuer and account percent-encoded, no colon allowed) and the Base32 key for manual entry, all as `SecretValue` (`destroy()`, masked `toString`). `confirm(tenant, subject, attempt, enrolmentToken, code)` runs on `SignInPath.TOTP` like a sign-in: a wrong code (`CodeRejected`) keeps the enrolment pending and counts; a correct one consumes the token, then activates the credential (`TotpCredentialStore.activateIfNotRemovedSince` with the removal epoch read before the token was consumed, replacing an older one atomically) with the confirming code's step as last accepted step - that code never signs in. A reset by an administrator or a removal by the holder that runs after the token was consumed refuses the activation (`EnrolmentInvalid`, audited `REMOVED_DURING_CONFIRMATION`), so a confirmation in flight never leaves a credential behind a reset that reported success (RF09). `remove(tenant, subject, freshSession)` lets the holder remove TOTP (pending enrolments are retired first). Fresh proofs: only an account **without any second factor** - no TOTP credential and, by `OtherSecondFactors`, no security key and no recovery code - may start with any factor including the password (`DEFAULT_FIRST_ENROLMENT_PROOF`); every other start, and every removal, needs a security key, TOTP or recovery code (`DEFAULT_SECOND_FACTOR_PROOF`; a requirement that accepts the password is refused), so a hijacked session plus the password cannot add a phishable factor next to a security key. `withOtherSecondFactors(...)` decides which accounts hold another factor; the default `OtherSecondFactors.assumed()` treats every account as holding one (fail closed: out of the box the password alone never enrols TOTP) - configure `OtherSecondFactors.securityKeys(keyStore, rpId).or(OtherSecondFactors.recoveryCodes(recoveryCodeService))`, or `none()` without security keys and recovery codes. **Enrolment period (00.87.00, SC004, CWE-287, CWE-841):** with `withEnrolmentStatus(SecurityKeyAccountService)` an account without any second factor whose required rule is `EnrolmentOverdue` (period ended, or no deadline recorded) is refused the first enrolment (`NotAllowedForAccount`, audited `TotpEnrolmentRejected` reason `ENROLMENT_OVERDUE`); a failing status source refuses with `Unavailable`. Without a status source the first enrolment is not bound to the period - harmless only with the default `OtherSecondFactors.assumed()`; every installation that configures `securityKeys(...)`/`recoveryCodes(...)` should set `withEnrolmentStatus(...)` as well. **Revocation:** a holder removal and a replacement call the `CredentialChangeListener` with `Cause.TOTP_RESET`, but the default is `noop()` - sessions and tokens obtained with the old factor are revoked only with `withChangeListener(RevokingCredentialChangeListener…)` (`withUsernameResolver`); the listener receives the tenant of the account (SC002). Since 00.87.00 (SC009-D2) a listener that throws, or a subject without a user name, makes the holder's removal answer `Unavailable` with the credential removed (`totp/removal-incomplete`, ERROR) and a replacement log `totp/replacement-revocation-failed` (ERROR); the DX guides wire the listener. `credentialOf` returns a `TotpCredentialSummary` (no secret). Audit `TotpEnrolled`, `TotpEnrolmentRejected` (reason; also a refused removal: `REMOVAL_REFUSED`, `FRESH_PROOF_MISSING`), `TotpReset` with the holder as actor and reason `removed by the holder` on removal |
| `TotpVerificationService` | `verifySecondFactor(tenant, subject, attempt, code)` after the password and `stepUp(session, tenant, subject, attempt, code, requirement, route)`. Own failure limit: `SignInPathPolicies.admit` on `SignInPath.TOTP` (five failures per account in 15 minutes by default), the path's `CredentialCheckGate`, exactly one report; TOTP failures lock neither password nor security key and vice versa, the administrative lock refuses. The check opens the sealed secret, compares in constant time over the window (default 1, `withWindow(0)`), and accepts only when `advanceLastStep` wins the compare-and-set - of concurrent checks of the same code exactly one succeeds, the others are replays; a lost compare-and-set reads again (at most 3 rounds). Replays count as failures and are audited as `REPLAY`. Blanks in the code are ignored. Every refusal concerning the code or the account answers `Rejected` (CWE-203); no credential, a rule that excludes TOTP and a refused account cost the same dummy HMAC work (CWE-208). A failing store, cipher or rule gives the attempt back (`Unavailable`). A secret sealed with a retired key is sealed again after a successful check. The sign-in returns the `ProofMethod.TOTP` proof (`amr` `otp`, `MULTI_FACTOR` with the password); a step-up records it with `StepUpService.completeStepUp`. `acceptsTotp(requirement)`: a requirement without TOTP, or with a minimum level above `MULTI_FACTOR`, is `NotAccepted` before the code is checked. `offers(tenant, subject)` tells the adapters whether to show TOTP. Since T4 `lockout(attempt)` (`Result<Optional<Duration>, TotpVerificationError>`): whether the TOTP path is locked for the attempt's counter key now - a look at the counter (`LoginAttemptPolicy.peek`) that reserves and counts nothing, the TOTP counterpart of `securityKeyLockout`; a step-up adapter asks it after a refused code or a `Throttled` answer and ends the session only on a lockout. Audit `TotpVerified` (`SECOND_FACTOR`/`STEP_UP`), `TotpRejected` |
| `TotpAdministration` | `reset(tenant, subject, TotpAdminAction(actorTenant, actor, reason, actorSession))`: permission `admin:second-factors` (`PERMISSION`, checked by the adapter), a fresh second factor of the administrator (`StepUpRequirement.secondFactor(5 min)`, `withFreshProofRequirement`), never the administrator's own credential (`SelfResetRefused`), reason mandatory. Retires pending enrolments, removes the credential (raising the store's removal epoch, so that a confirmation already past its token claim is not activated afterwards - RF09), audits `TotpReset`, then calls the `CredentialChangeListener` with `Cause.TOTP_RESET` and the tenant of the account (SC002: one administration may serve every tenant) and removes the step-up assurances of all the account's sessions (`StepUpService.removeAllFor`). **The change listener is required (SC009, 00.87.00): without `withChangeListener(...)` - a `RevokingCredentialChangeListener` with `versionStore(...)` and `failClosed()` - or without a user name (`withUsernameResolver`) every reset is refused as `Unavailable` before anything changes** (`revokesSessions()`; `TotpRestHandler.Builder.build()` and `TotpAdministrationView` log `totp/admin-reset-unavailable`). A listener that throws or assurances that cannot be removed answer `Unavailable` as well, with the credential removed (`totp/admin-reset-incomplete`, ERROR); repeating the reset completes the revocation - an account without credential or pending enrolment is revoked and audited all the same, then answered `NotEnrolled` (SC009-D1). A refused reset is audited as `TotpEnrolmentRejected` (`RESET_SELF_REFUSED`, `RESET_FRESH_PROOF_MISSING`) for the account concerned and the administrator's session. Recovery codes stay |
| `TotpEligibility` | Policy: `allows(tenant, subject)` - the effective rule accepts TOTP after the password and is no hardware requirement; `mayRemove(tenant, subject)` - the default keeps the credential. `byRoles(evaluator, roles, hierarchy)` merges the assigned roles and every role they imply (`AccountSecurityKeyRules`); removal is free without a requirement. `byRoles(…, SecondFactorInventorySource)` also allows removal under a requirement while enough compliant keys remain. `always()` for applications without a policy. An undecidable rule refuses (fail closed); the services ask on every operation, so a hardware role granted after the enrolment makes the credential unusable at once (`TotpRejected` reason `NOT_ALLOWED`) |
| `OtherSecondFactors` | Whether an account holds a second factor other than TOTP, for the fresh-proof choice of `TotpEnrolmentService.start`: `assumed()` (default, fail closed), `none()`, `securityKeys(store, rpId)` (any active key), `recoveryCodes(service)` (unused codes), `or(...)`; an undecidable answer refuses the start (`Unavailable`) |
| `TotpProofMethods.including(base, credentials, eligibility)` | `AvailableProofMethods` for `StoreBackedStepUpService`: TOTP is offered exactly when the rule accepts it and the account has a credential - never under a hardware requirement |
| `TotpEnrolmentRecord` | The pending enrolment as a `SingleUseTokenRecord`: owner, hash of the enrolment token, lifetime, state, the credential id to be, parameters and the sealed secret; `toString` without hash and secret. Eclipse Store keeps it through `singleUseTokenStore(TotpEnrolmentRecord.class)` (tested across restarts) |
| `TotpEnrolment`, `TotpActivation`, `TotpVerification`, `TotpResetOutcome`, `TotpCredentialSummary`, `TotpAdminAction` | Results and inputs; validated, no secret in `toString` |
| `TotpEnrolmentError`, `TotpVerificationError`, `TotpAdministrationError` | Sealed errors with stable `totp/…` codes: `NotAllowedForAccount`, `FreshProofRequired(requirement)`, `CodeRejected`, `EnrolmentInvalid`, `NotEnrolled`, `RemovalRefused`, `Throttled(retryAfter)`, `Unavailable`; `Rejected`, `Throttled`, `NotAccepted(requirement)`, `Unavailable`; `SelfResetRefused`, `FreshProofRequired`, `NotEnrolled`, `Unavailable` |

Adapted working names: the services live in their own package `authentication.totp.service`
(the concept left the package open; it keeps `authentication.totp` free of a dependency on the
security-key policy). The sign-in and step-up check is `TotpVerificationService`; the
administrative action is `TotpAdminAction` (the generic `AdminAction` of Architecture 4.5 does
not exist yet).

Notifications to the holder (concept A.4 step 5, open point 16 "if configured") are not sent by
the TOTP services yet; `JCustosNotification.Kind` has no second-factor kinds - a follow-up.

**Migration:** none for existing code. `TotpRejected.Reason` gains `NOT_ALLOWED` and
`TotpEnrolmentRejected.Reason` gains `ACCOUNT_REFUSED`, `REMOVAL_REFUSED`, `RESET_SELF_REFUSED`,
`RESET_FRESH_PROOF_MISSING` and `REMOVED_DURING_CONFIRMATION` (both enums new in 00.86.00); an exhaustive `switch` over them
needs a branch for the new values. `CredentialChangeListener.Cause.TOTP_RESET` now also stands
for a removal by the holder and a replacement. `TotpCredentialStore` (new in 00.86.00) gains
`removalEpoch()` and `activateIfNotRemovedSince(record, epoch)` (RF09); an application's own
store implements both and raises the epoch in `remove`.

### Security-key policy, audit records and events (S2a)

The core model of 00.86.00 for security keys, passkeys and second factors (all ⚠️
`@ExperimentalJCustosApi`). Only types and the pure policy evaluation; the stores (S2b), the
sign-in paths (S3), the services and the adapters follow.

| Type | Purpose |
|---|---|
| `CredentialType.WEBAUTHN`, `CredentialType.RECOVERY_CODE` | New discriminators. `RECOVERY_CODE` labels the KDF hashes of recovery codes in a `PasswordHashEnvelope` (recovery-code store only, never the credential store); `WEBAUTHN` labels records only. The password hash validator still refuses every envelope that is not `PASSWORD`, so a recovery-code hash never verifies as a password. A reader older than 00.86.00 refuses an envelope with an unknown type: rolling back makes recovery codes unreadable, passwords are unaffected. |
| `credential.webauthn.AttestationTrust`, `EnrolmentLinkPurpose` | Moved from the `jCustos-webauthn` spike to the core (`AttestationTrust`) or new (`ADMIN_RESET`, `EMERGENCY`); shared by stores and audit records. |
| `credential.webauthn.policy.SecurityKeyRequirement`, `SecurityKeyMode`, `SecondFactorKind`, `AcceptedKeyClass` | `REQUIRED` > `OPTIONAL` > `DISABLED`; `SECOND_FACTOR`, `PASSWORDLESS`, `EITHER`; `SECURITY_KEY`, `TOTP` (decision TOTP-1 a); `AnyAuthenticator` < `DeviceBound` < `AttestedHardware(aaguidAllowList, consultMetadataService)`. `AcceptedKeyClass` moved from the `jCustos-webauthn` spike to the core; the ceremonies use the core type and refuse a key class that asks for the FIDO Metadata Service (`webauthn/mds-not-available`) until that check exists. |
| `RoleSecurityKeyRule` | Rule of one role with `acceptedSecondFactors`. Factories: `required(role, aaguids)` (second factor, attested hardware, two keys, UV, no recovery codes, keys only — decisions WebAuthn-2 to -5), `requiredSecondFactor(role)` (key or TOTP, one key, recovery codes), `optional(role)` (either mode, any authenticator, one key, recovery codes, key and TOTP — open point 3), `disabled(role)`; withers. |
| `SecurityKeyPolicy` | Rules (one per role), fallback for unlisted roles and accounts without roles (default `optional`), enrolment period (7 days), step-up maximum age (5 minutes), recovery codes per generation (10, 1–100). |
| `SecurityKeyPolicyEvaluator`, `EffectiveSecurityKeyRule`, `PolicyConflict` | `effectiveRule(roles)` merges the rules of an account's roles, the strictest winning: requirement by rank, mode and second factors by intersection, key class by rank with intersected allow lists, minimum by maximum, UV when one rule demands it and always for passwordless only, recovery codes only when all allow them. A requirement with a device-bound key class (hardware requirement) never accepts TOTP or recovery codes and needs two keys; a single rule that says otherwise, or demands a factor without one, is a conflict. Conflicts are `Result` failures with the codes `webauthn/policy-conflict` or `totp/policy-conflict`; the sign-in fails closed. `conflicts()` is the start-up check over every combination of the configured rules and the fallback (exhaustive up to 16 rules, beyond that combinations of up to three), reduced to the smallest combinations. `requiringRoles()` names the roles to withhold. |
| `AccountKeyStatus`, `SecondFactorInventory` | `statusOf(rule, inventory, deadline, now)`: `NotRequired`, `Satisfied`, `EnrolmentPending(deadline)`, `UnderProvisioned(active, minimum, deadline)`, `EnrolmentOverdue(active, minimum)` (also without a recorded deadline: fail closed; since 00.87.00 with the compliant keys counted and the minimum, `nothingEnrolled()` when `active == 0` - SC004; the no-argument constructor is deprecated and means `(0, 1)`). `AccountKeys.mayAddKeys()` is `false` for an overdue account with nothing enrolled (only an enrolment link registers its first key) and `overdueWithKeys()` names the replacement case of Architecture 5.6. |
| `audit.MultiFactorAuditEvent` + 26 records | Sealed sub-group of `AuditEvent` with every audit record of 00.86.00 in one step: security keys (`SecurityKeyRegistered`, `SecurityKeyRegistrationRejected`, `SecurityKeyRemoved`, `SecurityKeySignInSucceeded`, `SecurityKeySignInFailed`, `SecondFactorFailedAfterPassword`, `SecurityKeySignCountRegressed`, `SecurityKeyRequirementAdded`, `SecurityKeyRequirementUnmet`, `SecurityKeysReset`), step-up (`StepUpSatisfied`), recovery codes (`RecoveryCodesGenerated`, `RecoveryCodeUsed`, `RecoveryCodeRejected`), enrolment links (`EnrolmentLinkIssued`, `EnrolmentLinkRedeemed`, `EnrolmentLinkRejected`), emergency access (`EmergencyAccessIssued`, `EmergencyAccessRedeemed`, `EmergencyAccessRejected`), TOTP (`TotpEnrolled`, `TotpEnrolmentRejected`, `TotpVerified`, `TotpRejected`, `TotpReset`) and the OIDC bridge (`FederatedStepUpSubjectMismatch`). Every record offers `subjectId()` and `auditFields()` (ordered, absent values left out); keys appear only as `SecurityKeyRef` (`kref-` + 64 bits of the SHA-256 of the credential id, a raw id is refused), sessions only as `SessionRef`, failures only as stable codes (`webauthn/...`); refusals carry a `refusals` count for bounded audit. Every record but `EmergencyAccessIssued` (raised by the host command, outside any session) has an optional `sessionRef` component (Architecture 6.9); the three emergency access records have an optional last component `tenant`, written as the last audit field, after the former ones (since 00.87.00, SC011); the correlation id comes, as for every audit record, from `AuditCorrelation` via the `AuditEnvelope` and the `corr=` field. Every component is a type the tamper-evident audit chain of the Enterprise Edition can canonicalise; the AAGUID is therefore canonical UUID text (lower case, strictly 8-4-4-4-12 hex digits; `uuid.toString()`), not a `java.util.UUID`. `LoggingAuditSink`, `AuditQuery` and the demos handle the group with one case. `EmailVerificationRejected` (ER07-B) arrived with ER07-B.2. |
| `jCustos-events`: 26 `…Event` types, `MultiFactorEvents` | One bus event per record (`EventType` = record name), built with `XxxEvent.from(metadata, audit, correlationId)` or `MultiFactorEvents.from(audit, tenant[, correlationId])`, which also sets the severity of Architecture 6.9 (`INFO`, `WARNING`, `CRITICAL` for counter regression, emergency access and the federated subject mismatch). Every event carries the `sessionRef` of its record (where it has one, reduced again in the constructor) and the `correlationId` of the request (without an explicit id the one `AuditCorrelation` holds for the calling thread), so SIEM and webhook receivers can join it with the audit trail. Link selectors stay in the audit trail and are not forwarded to the bus, as with the password-reset events (Architecture 6.8). |
| `jCustos-events`: `MultiFactorAuditBusBridge` (RF04) | Audit-to-bus bridge for the 26 records. The security flows audit through `JCustosServiceResolver.securityAuditService()` only; the bridge decorates that service, records every event in the wrapped service first and then publishes the bus event of every `MultiFactorAuditEvent` (`MultiFactorEvents.from(record, tenant)`: severity, `sessionRef`, correlation id of the request). `install(bus)` / `install(bus, tenant)` / `install(context, bus, tenant)` wrap the registered audit service after it is set (after the DX bootstrap) and refuse without one (`IllegalStateException`, `events/mfa-bridge-no-audit`; the Noop fallback is never wrapped, so `audit/noop-fallback` stays visible); installing again replaces the earlier bridge, so every record reaches the bus exactly once. The producers resolve the audit service per record (since RF04 also the security-key wiring of the DX bootstrap), so they reach the bridge whenever they were built; a component with a fixed audit service needs the bridge passed explicitly. A single-service `AuditEventBusListener` built from `securityAuditService()` after the install keeps the tenant of the wrapped service. `wrap(delegate, bus[, tenant[, enabled]])` for hand wiring. Tenant: the one given, otherwise the tenant the wrapped service is bound to (`StoreBackedJCustosAuditService.tenant()`, else `TenantId.DEFAULT`). Gated by `jcustos.events.bus.enabled` like every emission from existing services (default off; `events/mfa-bridge-disabled` once at `INFO`). Failure-isolated: a bus that refuses the type (the producer policy must allow `MultiFactorEvents.eventTypes()`) or a critical listener that throws is counted (`forwardFailures()`) and logged as `events/mfa-bridge-failed` (`WARN`, exception class and record type only), never thrown into the security flow. A record audited from inside a bus listener on the forwarding thread is recorded but not forwarded again (no loop with `AuditEventBusListener`). Until RF04 nothing in either repository applied the mapping: `FederatedStepUpSubjectMismatch` and the emergency access records reached the audit sinks and the integrity chain but no SIEM or webhook subscriber of the bus. |
| `jCustos-events`: multi-tenant `MultiFactorAuditBusBridge` ⚠️ (SC022, 00.87.00) | `installResolving(bus, MultiFactorTenantResolver.auditTenant())` / `installResolving(context, bus, resolver)` / `wrapResolving(delegate, bus, resolver[, enabled])`: every record is published under the tenant the resolver names for it; `MultiFactorTenantResolver.auditTenant()` reads the `AuditTenant` scope (`jCustos-core`, ⚠️) that every producer of the 26 records opens for the tenant of the account (security keys, recovery codes, enrolment links, TOTP, step-up, role withholding, WebAuthn ceremonies, REST and Vaadin second factor, emergency access; in the enterprise edition also the second factor and the consent step-up of the OAuth 2.1 authorisation server). A record whose tenant cannot be resolved is dropped from the bus, never published under another tenant: counted (`unresolvedTenantDrops()`), `WARN events/mfa-bridge-tenant-unresolved` once per record type, kept in the audit trail. The federated step-up callbacks open no scope; a host opens `AuditTenant.open(tenant)` around the request. The single-tenant forms refuse a record raised in the scope of another tenant (`tenantMismatchDrops()`, `WARN events/mfa-bridge-tenant-mismatch` once per record type); a record raised outside any scope - the federated step-up callbacks, or a producer of your own that opens none - still goes out under the bridge's tenant without a count or a WARN, so the mismatch guard cannot detect it; the single-service `AuditEventBusListener` refuses a multi-tenant bridge (`events/audit-listener-multi-tenant`). Up to 00.86.00 every record went out under the one tenant of the bridge, so the MFA alarms of one tenant reached the SSE, webhook and SIEM subscribers of another. The audit path itself is unchanged: one audit service per tenant (SC022-D4). |
| `CredentialChangeListener.Cause` | `SECURITY_KEYS_RESET`, `SECURITY_KEY_REMOVED`, `TOTP_RESET`; `RevokingCredentialChangeListener` treats them like every other cause (version bump, remember-me and refresh tokens revoked). |
| `RevokingCredentialChangeListener.Builder.failClosed()`, `failsClosed()`, `endsSessions()` | RF01: by default the listener logs a failed step (`credential/change-revocation-failed`) and returns normally. Built with `failClosed()` it still runs every step and then throws an `IllegalStateException` naming the failed ones (`credential/change-revocation-incomplete`), so that the flows depending on the revocation - the administrative reset of security keys and the redemption of an emergency link - report the failure; every other flow logs it and keeps its result. `failClosed()` needs the `versionStore` (`build()` refuses otherwise); `endsSessions()` tells whether a version store is configured. |
| `CredentialChangeListener.credentialChanged(TenantId, username, cause, at)`, `composite(...)`; `RevokingCredentialChangeListener.Builder.refreshTokens(TenantId, TokenService)`, `rememberMe(TenantId, StoreBackedRememberMeService)`, `subjectResolver(BiFunction)`; `TokenService.revokeAll(TenantId, SubjectId)`, `StoreBackedRememberMeService.revokeAll(TenantId, SubjectId)`, `tenant()` | SC002 (00.87.00, CWE-613, CWE-668): the services that take the tenant per call - `TotpAdministration.reset`, `TotpEnrolmentService.remove` and the replacement, `DefaultSecurityKeyAdministration.resetKeys`/`removeKey`, the owner's key removal and `EnrolmentLinkRedemption.redeem` - report the change with the tenant of the account, so one instance may serve every tenant. `RevokingCredentialChangeListener` raises the version of `(tenant of the change, subject)` and revokes the tokens of that tenant: with the service registered for it, otherwise with the general service through its store; services registered per tenant, none for the tenant of the change and no general one is a failed step (`failClosed()` throws, `resetKeys` and the emergency redemption answer `Unavailable`). The builder tenant applies only to the calls without a tenant (password and account-lifecycle services), which are unchanged. A listener that implements only the three-argument method still receives the change; for a tenant other than `DEFAULT` it is warned about once per class (`credential/change-tenant-ignored`). `withUsernameResolver(BiFunction<TenantId, SubjectId, String>)` on the four services. |
| `RevokingCredentialChangeListener.Builder.pendingSignIns(PendingSignInRetirer)`, `PendingSignInRetirer` (new, experimental) | SC016 (00.87.00, CWE-613, CWE-367): after every change - every `Cause` - the listener ends the subject's sign-ins that still wait for their second factor, as the step `pending-sign-in`, in the tenant of the change or, for a change without one, in the retirer's own tenant. `RestSecondFactorTokens` implements the SPI; a failure (an answered `Result.failure` or an exception) counts as a failed step for `failClosed()`. Both methods of the SPI are abstract, so an implementation cannot fall back to retiring nothing. |

**Migration:** an exhaustive `switch` over `AuditEvent` needs one more case — either
`case MultiFactorAuditEvent e -> …` for the whole group or one case per record; records a
later version adds to the group break only the second form. An exhaustive `switch` over
`CredentialType` needs `WEBAUTHN` and `RECOVERY_CODE`, one over
`CredentialChangeListener.Cause` the three new causes. `jCustos-webauthn` (S1 spike): import
`AcceptedKeyClass` from `eu.jsentinel.jcustos.credential.webauthn.policy` and
`AttestationTrust` from `eu.jsentinel.jcustos.credential.webauthn`; a record pattern on
`AttestedHardware` has two components now.

### Store SPIs, ceremony SPI and testkit contracts (S2b)

The storage of 00.86.00 for security keys, passkeys and session assurance, and the ceremony
SPI the adapters will call (all ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`). Fallible
writes answer with `Result<…, refusal>`; a refusal changes nothing. The in-memory stores live as
long as the process; the Eclipse Store adapters came with S7 (next section), the
ceremony service implementation in `jCustos-webauthn` with the adapters (S4b, S10a).

| Type | Purpose |
|---|---|
| `credential.webauthn.CredentialId`, `UserHandle`, `KeyTransport`, `UserVerification`, `CeremonyId`, `CeremonyKind`, `CeremonyOptions`, `CeremonyError` | Moved from the `jCustos-webauthn` spike to the core, so that the store and ceremony SPIs can name them. `CeremonyKind` gains `STEP_UP` and `ENROLMENT` (`isRegistration()`, `namesAccount()`); `CeremonyError` gains `CredentialNotUsable(KeyStatus)` (`webauthn/credential-not-usable`), `FreshProofRequired(maxAge)` (`webauthn/fresh-proof-required`) and `AccountRefused` (`webauthn/account-refused`) and `EnrolmentLinkRejected` (`webauthn/enrolment-link-rejected`). `countsAsFailedFactor()` (RF07) tells whether a refusal is a failed second factor - a key that was checked and refused - and is the one predicate of REST (`WebAuthnRestHandler`), Vaadin (`SecurityKeyMessages.countsAsFailedFactor`) and the OAuth2 server: a throttle, an unavailable store, a challenge that expired, is unknown or used, or belongs to another sign-in, and an account the sign-in gate refused are neither counted against the pending sign-in nor audited as `SecondFactorFailedAfterPassword`. `CeremonyId.toString()` is masked (JS-SEC-127); `CeremonyOptions.toString()` shows only the masked id, the expiry and the length of the options JSON (the JSON holds the challenge, the user's name and display name and full credential ids, CWE-532); `CredentialId.toString()` shows only its `SecurityKeyRef` (`reference()`), never a prefix of the id (Architecture 6.8). |
| `KeyStatus` | `ACTIVE`, `SUSPENDED_COUNTER_REGRESSION`, `REVOKED` (final). |
| `WebAuthnCeremonyService` + `CeremonyBinding`, `RegistrationRequest`, `AuthenticationRequest` (`SecondFactor`, `Passwordless`, `StepUp`), `VerifiedAssertion` | The ceremony SPI of Architecture 4.1 without any WebAuthn library: `startRegistration`/`finishRegistration` (returns the stored `WebAuthnCredentialRecord`), `startAuthentication`/`finishAuthentication`. `CeremonyBinding` holds the session or transaction key, the reported origin and the client address; stores keep only its domain-separated SHA-256 (`digest()`), `toString()` shows a `SessionRef`. `VerifiedAssertion.toProof()` gives the `AuthenticationProof` (device-bound key or synchronised passkey). A `REGISTRATION` needs a fresh proof in the session (`FreshProofRequired`); an `ENROLMENT` is never admitted on the caller's word: `RegistrationRequest.throughEnrolmentLink(redeemed, …)` carries the consumed `EnrolmentLinkRecord` of the same tenant and account, and the service refuses with `EnrolmentLinkRejected` unless `EnrolmentLinkStore.confirmsRedemption(redeemed, rpId)` confirms it (stored unchanged as consumed, same RP ID, not expired). |
| `credential.webauthn.store.WebAuthnCredentialStore`, `InMemoryWebAuthnCredentialStore`, `WebAuthnCredentialRecord` | Registered keys (Architecture 3.1). One credential id per RP ID across tenants (`Duplicate`), reads scoped to the tenant, compare-and-set `update` under `WebAuthnCredentialRecord.requireSuccessor` (same identity, version + 1, counter never lower, `REVOKED` final), `remove(…, keepActive)` counts the active keys and removes in one step (`BelowMinimum`), `removeAllFor` for the administrative reset. Bounded per account (default 32) and in total. `toString()` shows the `SecurityKeyRef`, never the credential id, the public key or the label. |
| `SecurityKeyAccountStateStore`, `InMemorySecurityKeyAccountStateStore`, `SecurityKeyAccountState` | Per account and RP ID (Architecture 3.3): fixed user handle, preferred mode, password sign-in disabled, requirement since and enrolment deadline, recovery generation. `createIfAbsent` returns the stored state, so concurrent first registrations agree on one user handle; a user handle is unique per RP ID across tenants; `findByUserHandle` for the passwordless sign-in; compare-and-set `update`. |
| `SecurityKeyStoreRefusal` | `Duplicate`, `CapacityExceeded(code, scope)`, `Stale`, `NotFound`, `BelowMinimum(active, keepActive)`, codes `webauthn/store-…`. |
| `WebAuthnCeremonyStore`, `CeremonyRecord`, `CeremonySpec`, `OpenedCeremony` | The challenge store on `SingleUseTokenStore<CeremonyRecord>` (ER07-B, purpose `webauthn-ceremony`, `SiblingRule.NONE`): 32-byte challenge and 128-bit id from `SecureRandom`, owner = tenant and binding digest, lookup key = domain-separated SHA-256 of the id, lifetime 2 minutes, at most 8 pending per binding in `inMemory(clock)`. `consume` succeeds once, only in the tenant, binding and kind of the ceremony and before its expiry; another binding (`BindingMismatch`), tenant or kind (`ChallengeUnknownOrUsed`) leaves the ceremony usable for its holder. A full binding is `Throttled(retryAfter)`, a failing store `Unavailable` (fail closed). |
| `EnrolmentLinkStore`, `EnrolmentLinkRecord` | One-time enrolment links on `SingleUseTokenStore<EnrolmentLinkRecord>` (purpose `enrolment-link`, selector/verifier, `RETIRE_ON_ISSUE_AND_CLAIM`): a new link retires the open one, a redemption consumes it once, a link of another tenant or RP ID is refused, by `redeem` and by `validate(tenant, rpId, presented)` alike. `confirmsRedemption(redeemed, rpId)` confirms a redeemed record (via `SingleUseTokenService.confirmsRedeemed`): a record the caller built or moved to `CONSUMED` itself confirms nothing, and a redeemed link admits registrations only until its own expiry. `ADMIN_RESET` names its administrator, `EMERGENCY` none; defaults 24 hours and 30 minutes. The record keeps the SHA-256 of the 256-bit verifier (selector/verifier format of ER07-B), not a KDF hash. Audit and throttle come with the `SingleUseTokenService` handed in (S6). |
| `authentication.assurance.AuthenticationAssuranceStore`, `InMemoryAuthenticationAssuranceStore`, `AuthenticationAssurance`, `AssuranceStoreRefusal` | Assurance per session id (Architecture 3.5, 4.3): one proof per `ProofMethod`, the newest winning; `withheldRoles`; `recordProof` refuses a proof of another tenant, subject or federated issuer (`SubjectMismatch`, CWE-384); `rekey` moves to the rotated id and never merges (`TargetOccupied`); `removeAllFor`, `purgeUpdatedBefore`. `toString()` shows a `SessionRef`. The store is volatile, so an absent assurance fails closed: an authenticated session without one counts as having no proof and every role with a security-key requirement withheld. Session activity does not refresh `updatedAt`; the cutoff of `purgeUpdatedBefore` must lie further back than the longest session lifetime. **Age bound (RF02):** a full store drops the assurances not changed within its maximum session lifetime (`DEFAULT_MAX_SESSION_LIFETIME` = 12 h, or `new InMemoryAuthenticationAssuranceStore(maxEntries, lifetime)`) before it refuses a new session; one within the lifetime is never displaced. |
| `jCustos-persistence-testkit`: `WebAuthnCredentialStoreContract`, `SecurityKeyAccountStateStoreContract`, `AuthenticationAssuranceStoreContract`, `WebAuthnCeremonyStoreContract`, `EnrolmentLinkStoreContract` | Contracts for applications that implement the SPIs themselves, with race tests (32 threads) for duplicate registration, compare-and-set, the last active key, the bound per account and in total, first registrations, concurrent proofs, the pending ceremonies per binding and single use of ceremonies and links. `SingleUseTokenStoreContract` additionally runs with `CeremonyRecord` and `EnrolmentLinkRecord`; `WebAuthnStoreContractsCatchBrokenStoresTest` proves that the contracts fail for stores that check and act in two steps (duplicate check, active-key count before a removal, account bound, binding bound, first registration, proof read-modify-write) or overwrite without comparing the version. |

Adapted working names of the architecture: `finishRegistration` returns the stored
`WebAuthnCredentialRecord` instead of a `RegisteredKey`; `VerifiedAssertion` names the key by
`CredentialId` instead of a `CredentialRef` and adds `deviceBound`; `AuthenticationRequest.StepUp`
carries a `UserVerification` instead of a `StepUpRequirement` (S5a introduces that type);
`WebAuthnCeremonyStore` and `EnrolmentLinkStore` are final façades over the `SingleUseTokenStore`
SPI (open point 15); the enrolment link keeps the SHA-256 of its verifier, not the "KDF hash" of
Architecture 3.5 (ER07-B concept 3.1, selector/verifier); `RegistrationRequest` of kind
`ENROLMENT` carries the redeemed `EnrolmentLinkRecord`.

**Migration:** `jCustos-webauthn` (S1 spike, unreleased): import `CredentialId`, `UserHandle`,
`KeyTransport`, `UserVerification`, `CeremonyId`, `CeremonyKind`, `CeremonyOptions` and
`CeremonyError` from `eu.jsentinel.jcustos.credential.webauthn`. An exhaustive `switch` over
`CeremonyKind` or `CeremonyError` needs the new constants and variants. `CredentialId.toString()`
now prints `CredentialId[kref-…]` instead of a prefix of the id. The spike's
`AuthenticationStart` refused `STEP_UP` and `ENROLMENT`; since RF12 it is gone together with the
spike's public start and finish methods (section S1).

### Eclipse Store adapters for the security-key and assurance stores (S7)

Persistent implementations of the S2b store SPIs in `jCustos-persistence-eclipsestore` (⚠️
accessors on the `@ExperimentalJCustosApi` facade `EclipseStoreJCustosStorage`, `@since
00.86.00`), each run against its contract from `jCustos-persistence-testkit` with real threads
and a real restart (the storage is closed and opened again at the same directory). All writes
run under the storage's write lock and are stored in one transaction; a full store refuses and
displaces nothing (CWE-770). Entries are stored as plain components (`StoredWebAuthnCredential`,
`StoredSecurityKeyAccountState`, `StoredAuthenticationAssurance`: enums by name, absent values as
`null`), one slot per entry, so a change writes a constant amount (JS-SEC-125).

| Accessor | Store |
|---|---|
| `webAuthnCredentialStore()`, `webAuthnCredentialStore(int maxKeysPerAccount)` | `WebAuthnCredentialStore` in `Tables.webAuthnCredentials`, keyed by RP ID and credential id (unique across tenants). The keys of an account are found through an index that is rebuilt from the table when the storage is opened and never stored; it keeps the registration order. Bound of `openAt(Path, int)` in total (`persistence/webauthn-credential-store-capacity-exceeded`) and 32 per account unless the view says otherwise (`persistence/webauthn-credential-store-account-capacity-exceeded`); every view shares one table, the bound per account belongs to the view. 2 000 sign-ins with one key among 2 000 write well under 3 MB |
| `securityKeyAccountStateStore()` | `SecurityKeyAccountStateStore` in `Tables.securityKeyAccountStates`; the user-handle index is rebuilt when the storage is opened, so a user handle stays unique per RP ID across a restart (`persistence/security-key-account-state-store-capacity-exceeded`) |
| `authenticationAssuranceStore()` | `AuthenticationAssuranceStore` in `Tables.authenticationAssurances`, for deployments whose sessions survive a restart (`sessionStore()`); the default of jCustos stays in memory (open point 14). Keyed by a domain-separated SHA-256 of the session id, the value holds no session id either, so the storage files carry none (checked by a test that scans them). `persistence/assurance-store-capacity-exceeded` |
| `webAuthnCeremonyStore(Clock)` | `WebAuthnCeremonyStore` over `singleUseTokenStore(CeremonyRecord.class, 8)`: for ceremonies that have to survive a restart; the default stays `WebAuthnCeremonyStore.inMemory(clock)` |
| `enrolmentLinkStore(Clock)` | `EnrolmentLinkStore` over `singleUseTokenStore(EnrolmentLinkRecord.class)`, without audit and throttle like `EnrolmentLinkStore.inMemory(clock)`; a link of 24 hours survives a restart |
| `recoveryCodeStore()`, `recoveryCodeStore(int codesPerGeneration)` (RF05) | `SingleUseTokenStore<RecoveryCodeRecord>` for `DefaultRecoveryCodeService`: the codes survive a restart. The purpose holds the bound of `openAt(Path, int)` times `codesPerGeneration` records (default 10, at most 100; capped at `Integer.MAX_VALUE`) and one account at most 100 open codes, so the bound counts accounts with a full generation rather than codes - with `singleUseTokenStore(RecoveryCodeRecord.class)` and the defaults, account 10 001 got no generation for as long as the ten-year codes of the others stayed open. A full purpose drops used, retired and expired codes first and never displaces an open one (`credential/single-use-token-store-capacity-exceeded`). An account that holds codes can replace them as long as no more accounts hold codes than the storage's bound and `codesPerGeneration` is at least the service's number of codes (not checked at start-up). About 1.5 to 1.8 KB of heap per code with the default envelope, so about 1.5 to 1.8 GB at the default bound; sizing in `docs/operations/second-factors.md`. Checked by `SingleUseTokenStoreContract` |

Contracts run against Eclipse Store: `WebAuthnCredentialStoreContract`,
`SecurityKeyAccountStateStoreContract`, `AuthenticationAssuranceStoreContract`,
`WebAuthnCeremonyStoreContract`, `EnrolmentLinkStoreContract` and `SingleUseTokenStoreContract`
with `CeremonyRecord`, `EnrolmentLinkRecord` and, over `recoveryCodeStore(...)`, `RecoveryCodeRecord` (RF05). `AuthenticationAssuranceStoreContract` gains the
restart hooks `reopen(store)` and `processScoped()` and the case "proofs, withheld roles and the
version survive a restart"; a binding of a volatile store declares `processScoped()`
(`InMemoryAuthenticationAssuranceStore` does).

**Storage written by 00.85.00 (gap G12):** opening it creates none of the new tables; the first
call of each accessor creates its empty table, which V00.85.00 can still open. The first stored
key, account state or assurance adds a type V00.85.00 does not know, after which it refuses the
storage ("Missing runtime type", `rollback-boundaries.md`). Tested with a storage written by the
released 00.85.00 artefacts in a child JVM and read back with them. The role decorator of G12
(`VersionBumpingRoleAssignmentStore` around `EclipseStoreRoleAssignmentStore`) came with S5c.

**Migration:** none for existing code, all additive. A binding of
`AuthenticationAssuranceStoreContract` for a store that lives as long as its process overrides
`processScoped()` to return `true`; a durable one overrides `reopen(store)`.

### Assurance and step-up (S5a)

The missing half of step-up (Architecture 4.3, 5.4, 6.10): a service that tells whether a
session holds a fresh enough proof, a policy that asks for one, and the assurance following the
session id when Vaadin rotates it after a login (all ⚠️ `@ExperimentalJCustosApi`,
`@since 00.86.00`). The dialog in Vaadin and the REST endpoints follow in S5b and S10a.

| Type | Purpose |
|---|---|
| `authentication.assurance.StepUpRequirement` | Maximum age (default 5 minutes, `DEFAULT_MAX_AGE`), accepted `ProofMethod`s (never `ENROLMENT_LINK`), user verification for a security key, optional `minimumLevel`, reason. A proof is fresh when it is at most `maxAge` old and not dated more than `MAX_FUTURE_SKEW` (1 minute) ahead; `satisfiedBy(assurance, now, vocabulary)` answers the newest fresh proof of an accepted method, and with a `minimumLevel` only when the fresh proofs together reach it - a password from the start of the session does not lift a fresh TOTP code to `MULTI_FACTOR`, and under user verification a security-key proof without the UV flag is left out of that rating, so it cannot lift a TOTP code to `PHISHING_RESISTANT`. `securityKey(maxAge)` (key only, UV, token `HARDWARE`), `secondFactor(maxAge)` (key or TOTP, token `MFA`), `withMinimumLevel(level)`, `stepUpMethod()`. |
| `StepUpCheck` (`Satisfied(proof)`, `Required(requirement, available)`) | The answer of the service; `available` are the accepted methods the account can use, empty (`satisfiable() == false`) when it has none. |
| `StepUpService`, `StoreBackedStepUpService` | `check(session, tenant, subject, requirement)`, `recordProof(...)`, `completeStepUp(..., requirement, route)` (records the verified proof, checks again and audits `StepUpSatisfied` with the method token), `removeAllFor(tenant, subject)` (removes the assurances of every session of the subject - used by the administrative reset of security keys; a failing store propagates). Fail closed: no assurance, an assurance of another tenant or subject (CWE-384), a failing store or a failing `AvailableProofMethods` answer `Required`. |
| `AvailableProofMethods` | What an account can use for a step-up; `accepted()` (default) offers every factor the requirement accepts. Steers the challenge only, never the decision. |
| `AuthenticationAssuranceLookup`, `AuthenticationAssuranceLookups` | The hook in the `PolicyContext`: `PolicyContext.authenticationAssurance()` answers an assurance handed over in the access attributes (`ATTRIBUTE_KEY`), otherwise the first non-empty answer of the registered lookups (in registration order), otherwise empty; a failing lookup reads as empty. Several lookups may be registered (RF03): `add`/`remove` by identity, `addReplacing(predicate, lookup)`, `registered()`; the Vaadin and the REST adapter each add their own, so an application with a Vaadin UI and a REST API finds the assurance of each request's session. `use(lookup)` replaces every registered lookup and warns when it displaces a different one. Either way the assurance counts only for the subject of the request (CWE-384, CWE-863): another subject id - or, while that subject is bound in the `SubjectStore`, another tenant than `SubjectIdResolver.tenantFor` reports - reads as empty, as does a request without a subject. `RestAccessContextFactory` drops `ATTRIBUTE_KEY` from the attributes a caller hands in, as it drops the `oidc.*` keys (SB82). `JCustosServiceResolver.resetAll()` clears the lookups. |
| `JCustosPolicies.requireFreshProof(name, requirement[, clock, vocabulary])`, `PolicyBuilder.requireFreshProof(...)` | Allowed when the session meets the requirement, otherwise `PolicyDecision.StepUpRequired` with `StepUpMethod.MFA` and the requirement attached. The builder step runs after the deny rules and before the allow rules, so a role check and a fresh proof go into one policy (`denyIf(hasRole("ADMIN").negate()).requireFreshProof(...).allowIf(ctx -> true)`); since 00.87.00 (ER39) `allOf` passes a child's `StepUpRequired` on unchanged as well, unless another child denies. A check that throws asks for the step-up. |
| `PolicyDecision.StepUpRequired` | Gains the component `Optional<StepUpRequirement> requirement` and `methodToken()`: the requirement's token (`HARDWARE` when only a security key is accepted, otherwise `MFA`), or the name of `method()`. The bridge `PolicyDecisions.toAuthorizationDecision` and the `PolicyEvaluated` reason of `RequiresPolicyEvaluator` use it, so REST answers `WWW-Authenticate: StepUp method="HARDWARE"` for a key-only requirement; `@SecureRoute(policy = ...)` in `jCustos-vaadin-starter` bridges with the same token. `StepUpMethod` keeps its two constants. `PolicyDecision.freshProofRequired(requirement)`. |
| `jCustos-vaadin`: `authentication.assurance.vaadin.VaadinAuthenticationAssurance` | `useStore(store)` publishes the store and adds the lookup next to a REST adapter's (RF03), `reset()` removes only its own; `recordProof(proof)` for the current session and subject; `current()` only with an assurance of the bound subject; `forgetCurrent()`; `forgetAtLogout()` (RF02) removes it at logout and marks the session, so the next rotation discards what a failing store left (`DISCARDED_AFTER_LOGOUT`) instead of moving it; `install(service)` removes the assurance of a destroyed session. Keys are `SessionId.of(SessionRef.of(httpSessionId))`, never the cookie (JS-SEC-117). `LoginSessionRotation.afterLogin(...)` calls `afterRotation(...)` right after the id changed and before the hook: the assurance moves to the new id when it belongs to the subject now bound, and is removed when it belongs to anybody else, when the new id is already taken (nothing merged), when the id did not rotate (the login is undone), or when the store refuses the move for another reason or fails (`FAILED`). Without a store nothing changes. |

Adapted working names of the architecture: `StepUpService.check` and `recordProof` take tenant
and subject besides the session id, and the time comes from the service's clock;
`completeStepUp` is added for the step-up ceremonies; `StepUpRequirement` carries
`minimumLevel` as a fifth component (bridge concept 0.1) and keeps the four-component
constructor of the sketch.

**Migration:** a record pattern on `PolicyDecision.StepUpRequired` has three components now;
the two-argument constructor, the accessors and `PolicyDecision.stepUpRequired(...)` are
unchanged. An `AuthorizationDecision.StepUpRequired` bridged from a fresh-proof policy - through
`@RequiresPolicy`, REST or `@SecureRoute(policy = ...)` - carries `HARDWARE` or `MFA` as its
method. An adapter that hands an assurance over under `AuthenticationAssuranceLookups.ATTRIBUTE_KEY`
must put the subject of that assurance into the `AccessContext`; REST callers cannot hand one over
through the attribute map any more and register an `AuthenticationAssuranceLookup` instead.

### Role assignment with a requirement: version raise, enrolment deadline, withheld roles (S5c)

A role that requires a security key or a second factor must not reach a session that never
proved one (Architecture-WebAuthn 3.3, 3.5, 5.1, 5.5, 5.6; open point 5). All ⚠️
`@ExperimentalJCustosApi`, `@since 00.86.00`. The adapters wire the parts in (S4a/S4b); the DX
bootstrap `.securityKeys(...)` wires the decorator, the tracker and the withholding (S9).

| Type | Purpose |
|---|---|
| `authorization.api.roles.VersionBumpingRoleAssignmentStore` | Decorator around any `RoleAssignmentStore` (`InMemoryRoleAssignmentStore`, `EclipseStoreRoleAssignmentStore`, an application's own). `assignRole`/`revokeRole` raise the subject's `JCustosVersion` when they change something; `setRoles`/`clearRoles` raise it every time (a before/after comparison cannot be made atomic over the SPI). The raise comes after the stored change, so a role grant ends the subject's sessions - at once through `VaadinJCustosVersionChangeBridge` with an `ObservableJCustosVersionStore`, otherwise on the next request (`SessionStale`). A failing raise revokes the roles the operation added and rethrows (fail closed); a revocation is kept. Every role change must go through the decorator. |
| `RoleAssignmentChange`, `RoleAssignmentChangeListener` | What the decorator reports after the raise: operation, added and removed roles, roles afterwards, new version. A throwing listener is logged and skipped; the change stands. |
| `credential.webauthn.requirement.SecurityKeyRequirementTracker` | Listener on the decorator, one per RP ID. A newly reached requiring role (assigned, or implied through the `RoleHierarchy`) on an account that does not meet the rule records `requirementSince` (kept when already recorded) and `enrolmentDeadline = now + enrolmentGracePeriod` (7 days) in the `SecurityKeyAccountState` (created with a random user handle when missing) and audits `SecurityKeyRequirementAdded` with the deadline; an account that meets the rule gets `requirementSince` without a deadline and the audit record without one. A running deadline is never extended. The replacement period after a lost key (Architecture 5.6) is left to the key-removal path; until then such an account reads as overdue. Losing the last requiring role removes the requirement. A conflict audits `SecurityKeyRequirementUnmet` (`POLICY_CONFLICT`); a deadline that cannot be stored audits `ENROLMENT_OVERDUE` (the evaluator reads a missing deadline as overdue). |
| `RoleWithholdingService`, `RoleWithholding` | `evaluate(tenant, subject, roles, assurance)` and `apply(session, tenant, subject, roles)`: the roles are expanded through the `RoleHierarchy` as the admission checks expand them; the requiring roles - and every assigned role that implies one - are withheld unless the account meets the rule (`ENROLMENT_PENDING`, `UNDER_PROVISIONED`, `ENROLMENT_OVERDUE` otherwise - also during the enrolment period) **and** the session proved an accepted factor (`PROOF_MISSING`). `apply` stores the result as the session's `withheldRoles` and audits one `SecurityKeyRequirementUnmet` per withheld role with the session reference; it checks again after each write and writes once more when the account changed meanwhile (at most three rounds, then the union of every decision). Unmergeable roles, or an unreadable hierarchy, withhold every role. `provesRule(rule, assurance)`: a key proof (device-bound and UV as the rule demands) after the password, or passwordless with UV where allowed, or TOTP after the password where accepted; recovery codes, enrolment links and federated proofs never release a role. The adapters call `apply` after each recorded proof. |
| `WithholdingAuthorizationService` | Since 00.87.00 (SC014) also `restrict(JCustosSubject, TenantId, Optional<AuthenticationAssurance>)` and `restrict(JCustosSubject, TenantId)` (own assurance source): the same decision for a subject an adapter built itself, roles and permissions of withheld roles removed. Decorator around an `AuthorizationService`, built on a `RoleWithholdingService`: for a subject that holds a requiring role it evaluates the account and the session's proofs at each lookup and removes what that decision withholds, plus the session's stored `withheldRoles` as a further restriction - a stored set that is missing (apply not run or failed), stale (a later grant, a removed key) or never written grants nothing. A missing, foreign or failing assurance withholds every requiring role; an unknown tenant or subject withholds them without reading the account. Each such lookup reads the account state and the inventory; an expensive store caches behind its own `SecondFactorInventorySource`. With a `RolePermissionMapping` only the permissions of the remaining roles are kept; without one no permission is answered while a role is withheld. Subjects without a requiring role are answered unchanged and without store access. |
| `SecondFactorInventorySource`, `StoreSecondFactorInventorySource` | Counts the active keys of the rule's key class (`accepts(keyClass, key)`: attested hardware needs BE = 0, an allow-listed AAGUID and `TRUSTED_ANCHOR`/`METADATA_VERIFIED`) and an active TOTP credential where the rule accepts TOTP. A failing source reads as an account that holds nothing. |
| `SecurityKeyRequirementUnmet.Reason.PROOF_MISSING` | New reason: the account meets the rule, the session has not proved it. |

Adapted working names of the architecture: the role-change hook is a listener on the decorator
(`RoleAssignmentChangeListener`, Architecture 2.2 names both options); the withheld roles are
enforced by `WithholdingAuthorizationService` rather than in each evaluator.

**Migration:** none for existing code; the decorators are opt-in. An exhaustive `switch` over
`SecurityKeyRequirementUnmet.Reason` (unreleased, S2a) needs `PROOF_MISSING`.

### Second factor at the Vaadin sign-in: neutral hook, pending login, second-factor view (S4a)

The Vaadin sign-in gains the step between the password and the binding (Architecture-WebAuthn
5.2, 6.10, 7.1; TOTP concept A.5). All ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`, in
`jCustos-vaadin`, package `eu.jsentinel.jcustos.authorization`. The factor adapters - the
security key (S4b), TOTP (T4), recovery codes (S8) - plug into it.

| Type | Purpose |
|---|---|
| `LoginView.afterCredentialsVerified()` | Neutral hook, called after `checkCredentials()` returned `true` and the `LoginAttemptPolicy` confirmed the attempt, before the rotation; the subject the check bound is still bound. Default `LoginContinuation.complete()`: a view that does not override it behaves exactly as before. `SecondFactorRequired`: the subject leaves the session again, the login waits as a `PendingSecondFactor`, and `navigateToSecondFactor(required)` (default: `UI.navigate(required.view())`) shows the second-factor view - no session id rotation, no `SessionPolicy.onLogin`, no rotation audit, no version snapshot, no `navigateToApp()`. `Refused(code)`, a throwing hook, a `null` answer and a pending login that cannot be set up (no subject bound, a timeout out of range, a subject or token credential that cannot be removed) and a second-factor view that cannot be shown (`navigateToSecondFactor` throws; code `second-factor/view-failed`) undo the login like a lockout found after the check: `LoginFailed` with reason `Login refused after the credential check: <code>`, session ended (`LoginNotConfirmed`), `reactOnFailedLogin()` (a reaction that throws is logged, not rethrown). An `Error` of the hook, of `begin` or of the navigation undoes the login the same way before it propagates. `secondFactorTimeout()` (default 2 minutes, at most 10). After a completed login the view records the `PASSWORD` proof with `VaadinAuthenticationAssurance` - without an assurance store nothing changes. |
| `LoginContinuation` (`Complete`, `SecondFactorRequired(view, factors)`, `Refused(code)`) | The answer of the hook. Factors are a non-empty subset of `SECURITY_KEY`, `TOTP`, `RECOVERY_CODE`. `forAccount(rule, inventory, view)` and `forAccount(evaluator, inventorySource, tenant, subject, roles, view)` translate the security-key policy: a `DISABLED` rule completes; otherwise the factors the rule accepts after the password **and** the account holds (a compliant active key, an active TOTP credential), plus `RECOVERY_CODE` where the rule allows recovery codes. An account that holds no second factor at all completes with the password - it must be able to sign in and enrol during the enrolment period; the requiring roles stay withheld (`WithholdingAuthorizationService`, S5c). **00.87.00 (SC004, decision SC004-D1):** `forAccount(evaluator, inventorySource, accountStateStore, rpId, clock, tenant, subject, roles, view)` reads the enrolment deadline and refuses such an account under a required rule once the period has ended or when no deadline is recorded (`webauthn/enrolment-overdue`); an account that holds an accepted factor is asked for it as before. The variants without the account states cannot tell and still complete. **00.87.00 (SC001, decision SC001-D1):** an account that holds a second factor the rule does not accept - TOTP or a synced passkey under a hardware requirement, a key outside the key class or allow list, any factor under a passwordless rule - is refused with `second-factor/held-factor-not-accepted` instead of completing with the password alone; `forAccount(evaluator, inventorySource, ...)` reads the held factors with `SecondFactorInventorySource.heldFactors(tenant, subject)` (`HeldSecondFactors`; the `default` answers `assumedHeld()`, fail closed), the new `forAccount(rule, inventory, held, view)` takes them directly, and the deprecated `forAccount(rule, inventory, view)` fails closed. An `OPTIONAL` rule asks for a factor the account enrolled, too. A policy conflict refuses with `webauthn/policy-conflict` or `totp/policy-conflict`; a throwing evaluator or inventory source, or one that answers `null`, refuses with `second-factor/undecidable` (fail closed).**00.87.00 (SC024):** the variants with the evaluator merge the rule over the assigned roles and every role they imply under `JCustosServiceResolver.roleHierarchy()`, as the requirement tracker and the role withholding do; a hierarchy that fails refuses with `second-factor/undecidable`. |
| `AccountSecurityKeyRules.impliedRoles(assigned, hierarchy)` ⚠️ (SC024, 00.87.00) | The assigned roles and every role they imply, as `Result<Set<RoleName>, String>`; a failing, `null`-answering or `null`-containing hierarchy is a failure (fail closed). For role checks outside the requirement package, such as a consent step-up rule of the enterprise authorisation server. |
| `SecondFactorLogin`, `PendingSecondFactor` | The pending login in the `VaadinSession` (attribute `SecondFactorLogin.SESSION_ATTRIBUTE`). `begin(username, factors, timeout)` moves the bound subject and a bound token credential out of their stores; `pending()`; `complete(expected, proof, hook)` takes the state (single use), checks that it is the login `expected` names - the state the factor was verified for, matched by its random `loginId`, tenant and account (CWE-287, CWE-367: a login started in another tab of the same session replaces the pending one, and a factor proved for the first account then refuses with `second-factor/pending-mismatch`, drops the pending login and binds nothing) - and that the proof's method is offered, binds subject and token credential again, runs `LoginSessionRotation.afterLogin(hook)` - a session id that does not rotate ends the session (XR09-2) - and records `PASSWORD` (dated when the password was verified) and the second factor with `VaadinAuthenticationAssurance`; `recordFailure(expected, factor, failureCode)` counts the failure for the same pending login only, publishes `SecondFactorFailedAfterPassword` (the adapters do not publish it themselves) and drops the login at the fifth failure - a count per pending login that starts again with every correct password, so the bound across logins is the `SignInPathPolicies` policy of the factor's path, which each adapter consults before and informs after every attempt; `abandon()`, `clear(...)`; `stillPending(expected)` (RF06) answers, without counting or auditing anything, whether `expected` is still the session's live pending login (`/not-pending` when it expired or is gone; `/pending-mismatch` when another login replaced it, which is then dropped as by `complete`); adapters whose check uses the factor up ask it first. `begin` refuses (`/subject-not-cleared`, `/credential-not-cleared`) when the subject or the token credential cannot be removed from its store, and `LoginView` undoes the login. The state is valid until it expires and only under the session id it was created with (stored as `SessionRef`, CWE-384). It is removed by every login that runs `LoginSessionRotation.afterLogin(...)` (form login, OAuth2 callback) and by every teardown of the identity (`SessionTermination.clearIdentity`: undone login, logout, idle timeout, revocation, version drift). `PendingSecondFactor` (login id, tenant, subject id, user name as entered, factors, password time, expiry, failures) is the read-only view for the factor adapters, with `isSameLoginAs(other)`; its `toString()` names neither account, user name nor login id. Since 00.87.00 (SC020, CWE-367, CWE-613) `begin` reads the security version of the account when its password was verified and keeps it with the pending login (`second-factor/version-unavailable` when the store fails); `complete` reads it again and refuses with `second-factor/credential-changed` - nothing bound, no rotation, `SecondFactorFailedAfterPassword` audited - when a password reset, a lockout or a revoked role raised it meanwhile, and with `/version-unavailable` when it cannot be read or a pending login without a version meets a configured store. The snapshot of the completed login is the version of the password step, so a change after it is drift. Codes: `second-factor/no-session`, `/no-subject`, `/subject-not-cleared`, `/credential-not-cleared`, `/not-pending`, `/pending-mismatch`, `/factor-not-offered`, `/binding-failed`, `/rotation-failed`, `/too-many-failures`, `/credential-changed`, `/version-unavailable`. |
| `SecondFactorView` | Abstract scaffold; applications subclass it with `@Route` (with deny-by-default also `@PublicRoute`, like the login view - it grants nothing). Without a valid pending login it forwards to `loginNavigationTarget()`. Shows title, prompt, the choice of the offered factors (hidden for a single factor) and the component of the chosen factor from `factorComponent(factor, pending)` - none by default, then the text `…not-available`; a cancel button drops the pending login. The view keeps the pending login it read on entering and hands exactly that state to `factorComponent` and on to `SecondFactorLogin`: `completeLogin(proof)` (then `navigateToApp()`) and `reportFailedFactor(factor, failureCode)` (counts and audits), `reactOnSecondFactorRefused(code)` (default: back to the login view), `onSessionRotated(old, new)`; `confirmStillPending()` (RF06) checks before a factor is checked that the shown login is still the live one, and otherwise drops it and calls `reactOnSecondFactorRefused` with `second-factor/not-pending` (or `/pending-mismatch` for a replaced login) - the recovery-code and the TOTP components call it, so an expired or replaced login uses up no recovery code and no TOTP time step. Texts through `VaadinTranslations` under `jcustos.webauthn.second-factor.title`, `.prompt`, `.choice`, `.security-key`, `.totp`, `.use-recovery-code`, `.not-available`, `.cancel` (constants `SecondFactorView.KEY_*`); the table with English and German texts is in `docs/dx/5-minute-setup-vaadin.md`. Since 00.87.00 (SC020) the hook `refreshBoundSubject()` runs after a completed login (default `true`); when it answers `false` or throws, the session is ended (`SessionInvalidated` with `SubjectRefreshRefused`) and `reactOnSecondFactorRefused` receives `second-factor/subject-refresh-refused`, instead of entering the application with a subject the application could not refresh. |

Adapted working names of the architecture: the pending state is kept by `SecondFactorLogin`
(begin, complete, failures, expiry), and `PendingSecondFactor` is its read-only view; the
continuation has a third answer `Refused` for the fail-closed cases of Architecture 4.2.

**Migration:** none. A `LoginView` subclass that does not override the new methods behaves as
in 00.85.00, except that a configured assurance store (new in 00.86.00) now receives the
`PASSWORD` proof of each completed login. A subclass that already declares a method named
`afterCredentialsVerified`, `secondFactorTimeout` or `navigateToSecondFactor` must rename it.

### Security key as second factor and passwordless sign-in in Vaadin (S4b)

The ceremonies of `jCustos-webauthn` are wired to the core SPI, and the new module
`jCustos-webauthn-vaadin` brings them to the Vaadin sign-in (Architecture-WebAuthn 2.3, 2.5,
5.2, 5.3, 6.1-6.10, 7.1). All ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`.

| Type | Purpose |
|---|---|
| `DefaultWebAuthnCeremonyService` (`jCustos-webauthn`) | The implementation of `WebAuthnCeremonyService` - the operational entry point (working name of the architecture). Built with `builder(configuration, credentialStore, accountStateStore, rules)`; optional `tenant`, `ceremonyStore` (default in memory with the lifetime of the configuration and, since 00.87.00, two capacity budgets: `maxPendingPasswordlessCeremonies` for the passwordless ceremonies, default 4 000, and `maxPendingAccountCeremonies` for those of a known account, default 6 000; a full budget refuses new ceremonies of its kind only - WA-CAP), `signInPaths` (default `SignInPathPolicies.of(JCustosServiceResolver.loginAttemptPolicy())`, which asks **no account gate**: without `.signInPaths(...)` an administratively locked account still signs in with its key, unless the application refuses it itself - gap G07), `abuseDetection` (default an `InMemoryAbuseDetectionService` with `AbuseLimitsPolicy.defaults()` per instance), `freshProof(check, maxAge)`, `enrolmentLinks`, `audit`, `clock`, `random`. Every ceremony start is admitted per client address and globally before a challenge is stored, and reported back once (Architecture 5.3 step 1, 6.6): registration, second factor and step-up as `AbuseAttemptType.WEBAUTHN_CEREMONY_START`, and since 00.87.00 the unauthenticated passwordless start as `WEBAUTHN_PASSWORDLESS_START`, counted apart, when the throttle names a limit for it per client address and globally (`AbuseDetectionService.limitWindow`) - otherwise, as with an own `AbuseLimitsPolicy` written before 00.87.00, it stays `WEBAUTHN_CEREMONY_START` (WA-CAP); throttled starts answer `Throttled`. Challenges come from the `WebAuthnCeremonyStore` (single use; bound to tenant, binding and kind); the binding's origin must name one of the configured origins (`WebAuthnConfiguration.allowsOrigin`: scheme, host and port compared after the canonicalisation the configured origins went through, so `https://Example.org:443/` names `https://example.org`; RF10). The account's rule decides the offered keys (active and of the rule's key class), the user verification, the discoverable key at registration (when passwordless is allowed) and whether a passwordless sign-in is allowed at all (otherwise `KeyClassRejected` and `SecurityKeyRequirementUnmet(MODE_NOT_ALLOWED)`). Every assertion of a known account runs the path `SignInPath.SECURITY_KEY`: admission (counter and account gate) before the signature check, the credential-check gate around it, exactly one report afterwards; the counters are keyed on the account id and the binding's client address. A passwordless finish names no account before its key is found: it is admitted as `WEBAUTHN_ASSERTION` on the client address, a refusal before the signature check (unreadable answer, unknown or unusable key, key class, rule) counts there as a failure, and an assertion that reaches the security-key path of its account gives the admission back. Every assertion that reaches the security-key path is admitted as `WEBAUTHN_ASSERTION` on its account as well (a failure counter per user name without the client address: a failed signature check counts, a verified sign-in clears it), and every registration finish as `WEBAUTHN_REGISTRATION` per account and client address before its attestation is verified (a volume counter, accepted keys included; an outage of the key store gives the admission back); a refusal is `Throttled`: a block with its block length, a refusal at the step-up threshold with the window of the limit (`AbuseDetectionService.limitWindow`, one hour when the throttle names none), as a refused attempt counts nothing and the refusal lasts until the counted events leave the window - with the defaults an account is refused from its tenth failed signature check within 15 minutes for at most 15 minutes, and the block threshold of 15 is not reached on this path (RF11). An unknown credential id of a passwordless sign-in is checked against a dummy key (same signature check, inside the credential-check gate; Architecture 6.7). The new counter is stored by compare-and-set (a lost race fails closed with `Unavailable`); a counter regression suspends the key (`SUSPENDED_COUNTER_REGRESSION`; a suspension that loses its compare-and-set is re-read and retried up to three times, and one that still fails is logged as an error) and publishes `SecurityKeySignCountRegressed`. Registration from a session needs a fresh proof (`FreshProofCheck`, default `refuseAll()`), an `ENROLMENT` the link confirmed by the `EnrolmentLinkStore`; a new key is stored active with the label `Security key`. A rule that cannot be decided refuses with `AccountRefused` and `SecurityKeyRequirementUnmet(POLICY_CONFLICT)`. Audit: `SecurityKeyRegistered`, `SecurityKeyRegistrationRejected`, `SecurityKeySignInSucceeded`, `SecurityKeySignInFailed`, `SecurityKeySignCountRegressed` and `SecurityKeyRequirementUnmet`, with `CeremonyBinding.sessionRef()` - in the Vaadin adapter the `SessionRef` of the HTTP session id, the reference of the login, rotation, logout and session assurance of the same session (Architecture 6.9). One tenant per instance: the finishing calls of the SPI carry no tenant. |
| `SecurityKeyRules`, `FreshProofCheck` (`jCustos-webauthn`) | The account's effective rule (`of(evaluator, roleAssignmentStore, hierarchy)`: assigned and implied roles, as the requirement tracker merges them); the fresh-proof check of a registration (`fromAssuranceStore(store, sessionOf)`: a proof of any method but `ENROLMENT_LINK`, at most `maxAge` old). Since 00.87.00 (SC004) `hasFreshProof(..., Set<ProofMethod> accepted)` asks for a proof of the named methods; `fromAssuranceStore` implements it, the `default` of an own implementation answers `false` (fail closed). **Enrolment period:** under a required rule a `REGISTRATION` of an account whose status is `EnrolmentOverdue` (period ended, or no deadline recorded) opens only with a fresh `SECURITY_KEY` proof (or `TOTP` where the rule accepts it) - otherwise `CeremonyError.EnrolmentPeriodEnded` (`webauthn/enrolment-period-ended`) and `SecurityKeyRequirementUnmet(ENROLMENT_OVERDUE)`; an `ENROLMENT` through a link is not affected. The status comes from `Builder.enrolmentStatus(evaluator)`, otherwise from the evaluator of `SecurityKeyRules.of(...)`, otherwise from an empty policy (every required account without a deadline is overdue: fail closed). |
| `WebAuthnBridge`, `WebAuthnClientOutcome` | Invisible component with `@JsModule("./jcustos/webauthn.js")`; `create(optionsJson, callback)` and `get(optionsJson, callback)` call `navigator.credentials` through `Element.executeJs` - over Vaadin's UIDL channel and its CSRF token, no endpoint of its own. The module uses `parseCreationOptionsFromJSON`, `parseRequestOptionsFromJSON` and `toJSON()` where present and its own base64url conversion otherwise, drops `null` members, and answers with one string: `ok:<json>` or `error:cancelled|invalid-state|unsupported|insecure-context|failed`. `WebAuthnClientOutcome.parse` turns it into `Credential`, `Cancelled`, `AlreadyRegistered`, `Unsupported`, `InsecureContext` or `Failed`; answers over 64 KiB are refused unread. |
| `SecurityKeySecondFactor`, `SecurityKeySecondFactorView` | The key as second factor on the `SecondFactorView` of S4a: a button starts a `SecondFactor` ceremony for the account of the shown `PendingSecondFactor`, bound to HTTP session id, UI id and login id (the session id is the binding key, UI id and login id its scope); a verified key completes the login with its proof (`completeLogin`), a refused key shows one message and is reported with its precise code (`reportFailedFactor`, which audits `SecondFactorFailedAfterPassword`); a lock, an outage, an expired challenge or a cancelled dialog count nothing. `SecurityKeySecondFactorView` wires it for `SECURITY_KEY` and asks `otherFactorComponent(...)` for the other factors. |
| `SecurityKeyLoginSupport` | The passwordless button for `LoginView.setCustomElements(...)`: a `Passwordless` ceremony; after the verified assertion the application's `SubjectLookup` supplies the subject object, which is bound and must be the account the key proved (CWE-287); then `LoginSessionRotation.afterLogin(hook)` (a session id that does not rotate ends the session) and the key proof is recorded with `VaadinAuthenticationAssurance`; a pending password login of the session is dropped. A verified sign-in that cannot be completed is audited as `LoginFailed` and the session assurance removed; once a subject was handed to the subject store (binding failed, or the bound subject is another account) the whole session is ended (`LoginView.REASON_LOGIN_NOT_CONFIRMED`), as `LoginView` undoes a login. `lastRefusal()` names the code of the last refusal. Conditional mediation (autofill) is not part of 00.86.00. |
| `SecurityKeyCeremonies`, `SecurityKeyMessages` | Service, tenant and configured origin (never from request headers), and `binding(scope)` (binding key: the HTTP session id; scope: UI id and `scope`); the texts as key and English fallback, `of(CeremonyError)` reduces every refused assertion to `jcustos.webauthn.error.rejected` (Architecture 6.7). The table with English and German texts is in `docs/dx/5-minute-setup-vaadin.md`. |

`LoginView` now removes the assurance of the session when it undoes a login (S5a hand-over,
Architecture 6.10): a proof recorded by an earlier login of the same session no longer stays in
the store after a refused login.

`CeremonyBinding` (core, S2b) gains a fourth component `scope` - what narrows the binding within
the session, part of the digest but not of the session reference - with `withScope(...)` and
`sessionRef()` (the `SessionRef` of the binding key). The three-component constructor and
`of(bindingKey, origin)` remain and keep the digest unchanged.

Adapted working names: the ceremony service keeps the architecture's name
`DefaultWebAuthnCeremonyService`; its builder takes the place of `JCustosWebAuthn.builder()`
until the DX bootstrap of S9 wires it. The second-factor component is
`SecurityKeySecondFactor`, and `SecurityKeyCeremonies` bundles what the components need.

**Migration:** none. `jCustos-webauthn-vaadin` is new; `WebAuthnCeremonies` (S1) was unchanged
in its public API at the time (since RF12 it is package-private, see section S1). `CeremonyBinding` is new in 00.86.00 and not yet released; code that
deconstructs it with a record pattern needs the fourth component.

### Security keys on the account page (S4c)

The holder manages the own keys (Architecture-WebAuthn 4.5, 5.1, 5.6, 7.1). All ⚠️
`@ExperimentalJCustosApi`, `@since 00.86.00`.

| Type | Purpose |
|---|---|
| `SecurityKeyAccountService`, `DefaultSecurityKeyAccountService` (`jCustos-core`, package `eu.jsentinel.jcustos.credential.webauthn.account`) | Self-service for the tenant and subject bound to the session. `myKeys` lists the keys at the RP ID (every status, oldest first) with the account's effective rule (assigned and implied roles) and its `AccountKeyStatus`; `AccountKeys.keysStillNeeded()` drives the two-key guidance. `rename` stores the normalised label by compare-and-set (no fresh proof). `remove` checks, in this order, that the key belongs to the account (a foreign key is `KeyNotFound`, CWE-639), that the rule can be decided (otherwise `Unavailable`, fail closed), that the key is not the last one meeting a requirement (`LastRequiredKey`, `webauthn/last-required-key` - also when a non-compliant key such as a synced passkey next to the last Nitrokey remains) and not the last active key of an account whose password sign-in is switched off (`LastPasswordlessKey`), and then that the session holds a fresh proof (`DEFAULT_REMOVAL_PROOF`: security key, TOTP or recovery code of the last five minutes - never the password alone; `withRemovalProof` refuses a requirement that accepts the password or a federated sign-in). The store counts and removes in one atomic step, so two parallel removals never take the last required key. A removal that leaves an account which met its requirement short of it starts the replacement period: `withRequirement(since, now + enrolmentGracePeriod)` on the account state (`KeyRemoved.replacementDeadline`); an account already short keeps its running deadline. Audit `SecurityKeyRemoved` (holder as actor, session reference); `CredentialChangeListener.Cause.SECURITY_KEY_REMOVED` to the configured listener (default none; `hasChangeListener()` - the administrative reset requires one). `confirmFreshProof` records a verified proof through `StepUpService.completeStepUp` (audit `StepUpSatisfied`). |
| `SecurityKeyManagementPanel` (`jCustos-webauthn-vaadin`) | The account page: list (label, device-bound key or synchronised passkey, optional model name, registration, last use, status, whether the key meets the role's requirement), the account's standing (`EnrolmentPending`, `UnderProvisioned`, `EnrolmentOverdue`), add with an optional name and the guidance to register the next, different key at once, rename, remove with confirmation, the refusal of the last required key, the end of the replacement period after a removal. After the enrolment period (00.87.00, SC004) **Add** is disabled for an account with nothing enrolled (text `jcustos.webauthn.keys.overdue`); an account with some keys sees `jcustos.webauthn.keys.overdue-with-keys` and is asked to confirm with one of its keys before the replacement opens. Without a fresh proof it offers to confirm with one of the account's keys (a `StepUp` ceremony) and repeats a pending removal; a registration waits for the holder's next click. Element ids carry the key reference, never the credential id. Texts `jcustos.webauthn.keys.*` through `VaadinTranslations` (table in `docs/dx/5-minute-setup-vaadin.md`). |

Adapted working names: `myKeys` answers `Result<AccountKeys, KeyChangeError>` instead of a bare
list, and keys are addressed by `CredentialId` instead of a `CredentialRef`. Switching the
password sign-in off (`disablePasswordSignIn` of the sketch) is not part of S4c: the password
path does not yet honour `passwordSignInDisabled`.

**Migration:** none; the types are new.

### Administration of security keys and the enrolment link (S6)

An administrator removes a key of another account, resets all keys with a one-time enrolment
link, or issues a link on its own; the holder redeems the link once and registers new keys
(Architecture-WebAuthn 4.5, 5.6, 5.8, 7.1, open point 10). All ⚠️ `@ExperimentalJCustosApi`,
`@since 00.86.00`.

| Type | Purpose |
|---|---|
| `SecurityKeyAdministration`, `DefaultSecurityKeyAdministration` (`jCustos-core`, package `eu.jsentinel.jcustos.credential.webauthn.account`) | Over a `DefaultSecurityKeyAccountService` (its stores, RP ID, rules, clock, audit sink and change listener). `PERMISSION` = `admin:security-keys` (checked by the adapter). Every change runs the **four-eyes rule** first (`SecurityKeyAdminAction.concernsOwnAccount`: same tenant and the same subject id, exactly or in the canonical form of `SubjectKeyCanonicalizer.defaults()`; `SelfActionRefused`, logged as `webauthn/admin-self-action-refused`), then the administrator's **fresh proof** (`DEFAULT_FRESH_PROOF`: a security key with user verification of the last five minutes; `withFreshProofRequirement` refuses a requirement accepting the password, a federated sign-in or an enrolment link) and needs a **reason** (`SecurityKeyAdminAction`: non-blank, at most 500 characters, no control characters). `overview` (keys, standing, expiry of an open link; no proof needed). `removeKey` applies the self-service rules - the last required key and the last key of a passwordless account are refused (`LastRequiredKey`, `LastPasswordlessKey`: only the reset takes them), a removal that leaves the account short starts the replacement period - and audits `SecurityKeyRemoved` with the administrator and the reason. `resetKeys` checks that the change listener can be told, issues the link (a full link store refuses before anything is removed), retires the open recovery codes, removes every key (`WebAuthnCredentialStore.removeAllFor`), audits `SecurityKeysReset` and then **ends the account's sessions** - `CredentialChangeListener.Cause.SECURITY_KEYS_RESET` to the account service's listener (a `RevokingCredentialChangeListener` raises the `JCustosVersion` and revokes remember-me and refresh tokens) and `StepUpService.removeAllFor`, so that no earlier key proof satisfies a step-up any more. The revocation follows the removal on purpose, as for an emergency link: a sign-in, a token or a key proof completed with a key during the reset is revoked as well. A completed reset audits `EnrolmentLinkIssued` (selector, administrator, session reference; never the token). **The revocation is not optional (RF01):** an account service without `withChangeListener` (`revokesSessions()` / `DefaultSecurityKeyAccountService.hasChangeListener()` is `false`; logged at construction as `webauthn/admin-reset-unavailable`, and `webauthn/admin-reset-not-fail-closed` for a revoking listener without `failClosed()`) or a subject without a user name refuses every reset with `Unavailable` before anything changes, as `EnrolmentLinkRedemption` refuses emergency links without a listener. When retiring or removing fails, the listener throws or the assurances cannot be removed, the link is withdrawn and the reset reports `Unavailable` - no rollback: codes already retired, keys already removed (a key store failing half-way may have removed some) and sessions already revoked stay so (`webauthn/admin-reset-incomplete` once the keys are gone); repeating the reset completes it. The reset sees a failed revocation only as an exception of the listener: build the `RevokingCredentialChangeListener` with `failClosed()`. `issueEnrolmentLink` issues a link without removing a key. **Recovery codes** are an explicit choice: the constructor takes the `RecoveryCodeService`, and `withoutRecoveryCodes(accounts, stepUp, links)` is the named opt-out for an application that issues none - no silent default leaves the codes of a reset account valid. Optional `withAccountExistence(AccountExistence)`: a reset or a link for a subject the application does not know is refused (`UnknownAccount`, `webauthn/admin-unknown-account`), checked after the four-eyes rule and the fresh proof; without it any subject id receives a link (first enrolment). Links: `EnrolmentLinkPurpose.ADMIN_RESET`, 24 hours (`withEnrolmentLinkLifetime`, at most 7 days), the newest link retires the older one. `confirmFreshProof` records the administrator's verified key. |
| `EnrolmentLink`, `KeysReset`, `AccountKeyOverview`, `KeyAdministrationError`, `AccountExistence` | The plain token once (`destroy()`, masked `toString()`), the selector and the expiry; the reset's counts and link; the overview; the refusals with codes `webauthn/admin-…`; the application's answer whether an account exists. |
| `EnrolmentLinkRedemption` (package `eu.jsentinel.jcustos.credential.webauthn.enrolment`) | `inspect` checks a link without consuming it (account, purpose, expiry, whether a password is needed). `redeem`: the link is checked (unknown, malformed, expired, used, displaced or for another RP ID: `Rejected`, audited `EnrolmentLinkRejected` with the precise reason); the attempt runs on `SignInPath.ENROLMENT_LINK` with its own counter and the sign-in gate (a locked account: `ACCOUNT_REFUSED`, new reason); an account with a usable password - a password exists and `passwordSignInDisabled` is off - must present it (`PasswordRequired` counts nothing; a wrong one counts, `PASSWORD_MISMATCH`, the link stays open); then the link is consumed atomically (of concurrent redemptions exactly one succeeds; a second presentation is `ALREADY_USED`). Success: `EnrolmentLinkRedeemed` and `Cause.SECURITY_KEYS_RESET` to the listener (open point 10: the redemption revokes sessions and tokens). `RedeemedEnrolment.registrationRequest(...)` is the `ENROLMENT` registration the ceremony service admits until the link's expiry. `withAbuseDetection(service, AbuseAttemptType.RESET_CONSUME)` limits the presented links per client address before they are checked (`inspect(tenant, token, clientAddress, session)` and `redeem`): a blocked attempt is `Throttled` and touches neither the store nor the audit trail, so an anonymous flood of invalid links cannot fill the audit trail. |
| `EnrolmentPasswordCheck` | The password of open point 10: `over(credentialStore, hashing, usernameOf)` (constant-cost check through `ConstantCostCredentialCheck`) or `noPasswords()`; no default. |
| `SecurityKeyAdministrationView` (`jCustos-webauthn-vaadin`) | Look up an account (or pick one of `listedAccounts()` with its key count and standing), see keys and standing, remove a key, reset all keys, issue a link - each with the reason field and a confirmation. Every read of an account and every change re-checks a `Requirement` (default: the permission `admin:security-keys`; a refusal is audited as `AccessDenied`), so a subclass without the route annotation shows nothing of other accounts. A pending change is bound to the account (and key) it was confirmed for: showing another account drops it, and a change that no longer matches the shown account is dropped instead of carried out (CWE-367). Without a fresh proof the view offers a `StepUp` ceremony with the administrator's own key and repeats the pending change. The link is shown once (as `enrolmentUrlOf(token)` or the bare token), its destroyable secret destroyed at once; "Hide link" or detaching the view removes the text. Limitation, as for the recovery codes: until then the link stays as text in the session's server-side state tree (the view keeps no copy in a serialisable field). Texts `jcustos.webauthn.admin.*`. |
| `EnrolmentLinkView` (`jCustos-webauthn-vaadin`) | The page behind the link: query parameter `token` (removed from the address and the history at once with `history.replaceState`) or a pasted code; inspection, password field only when needed, redemption on "Continue", then `ENROLMENT` registrations through the `WebAuthnBridge` with the two-key guidance, then a button to the sign-in page. The page binds no session and grants nothing else. Texts `jcustos.webauthn.enrolment.*`. |

Adapted working names: `keysOf` and `accounts(limit)` of the sketch became `overview(tenant,
subject)` - no store SPI can list all accounts - and the view lists the accounts the application
names (`listedAccounts()`); `AdminAction` is `SecurityKeyAdminAction`. The reset removes the keys
(`removeAllFor`, as the store SPI of S2b defines it) instead of setting them to `REVOKED`; the
audit record `SecurityKeysReset` keeps the count. The administration lives in the package of the
self-service because it shares the removal rules.

**Migration:** none; the types are new. `EnrolmentLinkRejected.Reason` gains `ACCOUNT_REFUSED`
(the record is new in 00.86.00). `DefaultSecurityKeyAccountService.remove` is unchanged in
behaviour.

### Step-up in Vaadin: dialog instead of refusal (S5b)

The Vaadin half of step-up (Architecture-WebAuthn 5.4, 7.1): a `@SecureRoute` whose fresh-proof
policy lacks the proof opens a dialog instead of refusing the navigation, and the navigation is
repeated after the proof. All ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`. The REST mapping
(`HttpStatusDecisionMapper`, `401` with `WWW-Authenticate: StepUp method="…"`) is unchanged.

| Type | Purpose |
|---|---|
| `StepUpGuard` (`jCustos-vaadin-starter`, package `eu.jsentinel.jcustos.starter.stepup`) | Per UI (`install(ui, challenger)`, `installForEveryUi(service, challenger)`). Before a view is left it evaluates the target and its layouts with the context the `AuthorizationListener` uses; when every restriction is a `@SecureRoute` and only the fresh proof of a `requireFreshProof` policy is missing, the navigation is postponed, `StepUpChallenged` audited and the challenger opened; after the proof it evaluates again (a layout and its view may ask for two proofs, at most `MAX_ROUNDS` = 3 dialogs) and continues the navigation, which the `AuthorizationListener` decides as always. A cancelled dialog leaves the user on the current view. A first navigation has no view to stay on: it is rerouted to the step-up route as before, the guard remembers the target (`pending()`, at most `PENDING_TTL` = 5 minutes) and opens the challenger when the step-up route's view is shown (`challengePending()`), then navigates to the target. A missing role, another restriction annotation, a step-up policy without a requirement or a failing evaluation is left to the `AuthorizationListener` unchanged; a failing challenger as well (fail closed). A newer navigation or challenge makes the callbacks of an open dialog void. Each step-up is audited once as `StepUpChallenged`: for a first navigation the `AuthorizationListener`'s reroute audits it, and `challengePending()` does not audit it again. Session serialisation: the challenger is written only when its class is `Serializable`; otherwise the guard takes the challenger that `installForEveryUi` registered with the service after deserialisation, and a guard without one opens nothing (the step-up goes to the step-up route as without a guard). |
| `StepUpChallenger` (same package) | The dialog the application plugs in: `challenge(requirement, route, onSatisfied, onCancelled)`. `StepUpDialog` fits it as a lambda, so neither module depends on the other. Not `Serializable`: the usual lambda captures the ceremony and step-up services. |
| `SecureRouteEvaluator.assess(context, annotation)` → `Assessment(decision, requirement)` | The hook in the evaluator: the decision of `evaluate(...)` plus the `StepUpRequirement` of a fresh-proof policy behind a `StepUpRequired`; `evaluate(...)` is unchanged. |
| `PolicyVisibility` (package-private) and `SecuredUi.action(...).requiresPolicy(...)` | The hook in the component binding: with a guard on the UI an action whose policy lacks only the fresh proof stays usable; the click opens the dialog and, after the proof, runs `onClick` only when the policy allows it now. `button`, `link`, `menuItem` and `component` bindings treat the step-up as a denial, as before. |
| `StepUpDialog` (`jCustos-webauthn-vaadin`) | The security-key dialog: a `StepUp` ceremony for the subject bound to the session (allowed keys of the account, user verification as required), the proof recorded through `StepUpService.completeStepUp` (audit `StepUpSatisfied`) and `onSatisfied` only when the session now meets the requirement; a key of another account, a refused key, a key without the required user verification or a requirement that does not accept a key confirm nothing. Failures count on the account's security-key path. After every refused key the dialog asks `WebAuthnCeremonyService.securityKeyLockout`: when the failure just counted reached the limit, or the path was locked already, the dialog ends the session at once (`REASON_LOCKED_OUT` = `StepUpLockedOut`) and reports `onCancelled` (Architecture 5.4 step 5). A `Throttled` of a credential-check gate that deferred the check under load (JS-SEC-063) is no lockout: the dialog shows the "try again later" message and the session stays. Texts `jcustos.webauthn.step-up.*` (table in `docs/dx/5-minute-setup-vaadin.md`). Since T4 `withTotp(TotpVerificationService)` adds a TOTP code next to the key (see the T4 section). |
| `WebAuthnCeremonyService.securityKeyLockout(subject, binding)` (core; `DefaultWebAuthnCeremonyService`) | Whether the security-key path refuses the account's next assertion from the binding's client because a lockout is in force - a look at the counters (`LoginAttemptPolicy.peek`) that reserves and counts nothing. `finishAuthentication` cannot tell: its `Throttled` also stands for a deferring credential-check gate, and the failure that reaches the threshold carries its own reason. Default method: no lockout known; `Unavailable` when the counter does not answer. |
| `VaadinAccessContextFactory.create(BeforeEvent)` (`jCustos-vaadin`) | The access context of a navigation from the leave phase as well; `create(BeforeEnterEvent)` delegates to it. |

Adapted working names: the architecture's `StepUpGuard` as a `BeforeEnterObserver` became a
UI-level `BeforeLeaveListener` (plus a `BeforeEnterListener` for first navigations), because
Vaadin can postpone a navigation only while the current view is left; the hook in
`SecureRouteEvaluator` is `assess(...)`.

**Migration:** none; the types and methods are new, and without a `StepUpGuard` every navigation
and binding behaves as before.

### Recovery codes (S8)

Single-use codes that replace a lost security key or authenticator app once (decision
WebAuthn-5; Architecture-WebAuthn 3.2, 4.4, 5.7, 6.7; ER07-B 3.1 rule 2). Shared by security
keys and TOTP. All ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`; core types in
`jCustos-core`, package `eu.jsentinel.jcustos.credential.webauthn.recovery`, Vaadin components
in `jCustos-vaadin`, package `eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin`.

| Type | Purpose |
|---|---|
| `RecoveryCodeService`, `DefaultRecoveryCodeService` | `regenerate(tenant, subject, freshSession)` issues a new generation (default 10 codes, `withCodeCount` up to `SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT`) through `SingleUseTokenService.issueGeneration` with `SiblingRule.RETIRE_ON_ISSUE`: one atomic store call stores the generation and retires every open code of the account. It requires an account whose rule allows codes and a fresh proof of the session (`withFreshProofRequirement`; default `StepUpRequirement.secondFactor(5 min)` - a security key or a TOTP code; neither a password nor a recovery code issues new codes). `redeem(tenant, subject, attempt, code)` runs on `SignInPath.RECOVERY_CODE` with its own counter (`SignInPathPolicies.admit`, the path's `CredentialCheckGate`, exactly one report), checks the eligibility again (a hardware requirement granted after the codes were issued makes them unusable at once), runs exactly one KDF and claims the code; the other codes of the generation stay valid. An account the sign-in gate refuses (unknown, or locked, disabled or compromised) passes the same `CredentialCheckGate` and the same single dummy KDF run and gets the same `Rejected`, so that neither answer nor timing reveals whether the account exists or is locked (CWE-204, CWE-208). `remaining`, `retireAll` (administrative reset). The generation number is one more than that of the open codes, or 1 when none is open, so it starts again at 1 after a generation was used up or retired; it serves audit and display only, and the audit trail tells generations apart by the time of `RecoveryCodesGenerated` (open decision: a counter that only rises needs a per-account store that covers TOTP-only accounts too). Audit: `RecoveryCodesGenerated`, `RecoveryCodeUsed` (with the remaining count), `RecoveryCodeRejected` (`MALFORMED`, `UNKNOWN_CODE`, `ALREADY_USED`, `RETIRED`, `NOT_ALLOWED`, `THROTTLED`, `ACCOUNT_REFUSED` - new in S8). |
| `RecoveryCodeFormat` | 16 characters of Crockford Base32 (about 80 bits), shown as `K7QF-3MXA-PZ9R-TW2H`; reading ignores case, spaces and hyphens and maps `O`→`0`, `I`/`L`→`1`. The first four characters are the selector; the lookup key is the SHA-256 of tenant, subject and selector (length-prefixed, base64url), so the store sees neither user name nor code. The code is hashed by the `PasswordHashingService` (PBKDF2, Argon2id with `jCustos-crypto-bc`, pepper, KDF limiter, cost floor) and the envelope relabelled `CredentialType.RECOVERY_CODE` - the password pipeline refuses it, and the format refuses every envelope not labelled `RECOVERY_CODE`. An unknown selector costs one dummy KDF run (`verifyAgainstNothing`, CWE-208); a KDF the limiter sheds throws `CredentialVerificationUnavailableException` and the attempt is given back instead of counted. Since 00.87.00 (SC006) the dummy run asks an active pepper source for a tag as well, so during an outage of the source an unknown selector also throws `CredentialVerificationUnavailableException`, like a known one. |
| `RecoveryCodeRecord` | The stored half: owner, lookup key, encoded envelope (as the verifier digest of the single-use core), issue and expiry time (`DefaultRecoveryCodeService.DEFAULT_VALIDITY`, 3660 days), state, version, generation. `toString()` hides the hash. Persistent store: `EclipseStoreJCustosStorage.recoveryCodeStore(codesPerGeneration)` (RF05), bounded by accounts rather than codes; `InMemorySingleUseTokenStore` loses the codes with the process and holds codes for a tenth of its bound (tests only; reported as `webauthn/in-memory-store` when named in the bundle). |
| `RecoveryCodeEligibility` | Whether an account may use codes: `byRoles(evaluator, roles, hierarchy)` / `byRoles(evaluator, roleAssignmentStore)` merge the rule of the assigned roles **and** every role they imply (`AccountSecurityKeyRules.effectiveRule`, new in `credential.webauthn.requirement`) and refuse a hardware requirement; roles that cannot be read are undecidable (fail closed). |
| `IssuedRecoveryCodes`, `RecoveryRedemption`, `RecoveryCodeError` | The codes for the one display (`destroy()`, masked `toString()`); the redemption with the `RECOVERY_CODE` proof, the generation and the remaining count (`runningLow()` below 3); the errors `NotAllowedForAccount`, `Rejected`, `FreshProofRequired(requirement)`, `Throttled(retryAfter)`, `Unavailable` with codes `recovery-code/...`. A redemption answers `Rejected` for every reason concerning the code or the account (CWE-203). |
| `RecoveryCodesPanel` (Vaadin) | Account page: remaining count, "Create new recovery codes", the new codes shown once with a note, "Done" removes them from the page (also on detach and on the next generation); the `SecretValue` copies are destroyed right after rendering. Limitation: until then each code stays as a `String` in the text of its `Span` in the session's server-side state tree, and is serialised with the session where sessions are persisted or replicated. Hook `onFreshProofRequired(...)` for the step-up dialog. |
| `RecoveryCodeSecondFactor`, `SecondFactorView.recoveryCodeComponent(service, pending)` (Vaadin) | The recovery-code factor of the second-factor view: redeems for the pending login's account only, completes the login with the `RECOVERY_CODE` proof, reports a refused code through `reportFailedFactor`; before the code is redeemed it checks that the pending login is still the live one (RF06) - an expired or replaced login consumes no code and shows `jcustos.webauthn.recovery.login-expired`; `SecondFactorView.onRecoveryCodeRedeemed(redemption)` runs before the login completes (default: notification when fewer than three codes are left). |

Texts through `VaadinTranslations` under `jcustos.webauthn.recovery.*`; the table with English
and German texts is in `docs/dx/5-minute-setup-vaadin.md`.

Adapted working names of the architecture: `redeem` takes the resolved subject and a
`LoginAttemptContext` instead of a user name and a `CeremonyBinding`; `FreshProofRequired`
carries the whole `StepUpRequirement`; the generation is a `long`.

**Migration:** none. `RecoveryCodeRejected.Reason` (new in 00.86.00) gains `ACCOUNT_REFUSED`; an
exhaustive `switch` over it needs a branch for the new value. `TokenFormat` and
`SingleUseAuditMapper` gain default methods, and
`SecondFactorView` gains `recoveryCodeComponent` (final) and `onRecoveryCodeRedeemed`: a
subclass that already declares a method with one of these names must rename it. Rolling back
to 00.85.00 makes the stored recovery codes unreadable (envelope type `RECOVERY_CODE`);
passwords are unaffected.

### TOTP in Vaadin: set-up with QR code, second factor, step-up, administrative reset (T4)

The Vaadin side of TOTP (TOTP concept A.4 to A.6; decisions TOTP-1 a, TOTP-2 a). All ⚠️
`@ExperimentalJCustosApi`, `@since 00.86.00`, in `jCustos-vaadin`, package
`eu.jsentinel.jcustos.totp.vaadin`, without a third-party dependency; texts through
`VaadinTranslations` under `jcustos.totp.*` (table with English and German texts in
`docs/dx/5-minute-setup-vaadin.md`).

| Type | Purpose |
|---|---|
| `QrCode` | Own QR encoder (decision TOTP-2 a): byte mode (UTF-8), versions 1 to 40, error correction `LOW`, `MEDIUM`, `QUARTILE`, `HIGH`, smallest version that holds the text, Reed-Solomon blocks interleaved, mask chosen by the penalty rules N1 to N4. `encode(text, ecc)` returns `Result<QrCode, String>` (`qr/data-too-long` beyond version 40); `encode(char[], ecc)` does the same for a secret without making a `String` of it and overwrites its UTF-8 bytes and data codewords afterwards; `toSvg(border)` renders one black path of horizontal runs on a white background with a `viewBox` and no fixed size (quiet zone `DEFAULT_BORDER` = 4). `toString` shows version, level and mask, never the content. Tested by a decoder written in the test from ISO/IEC 18004: reference matrix of the function patterns, both format and version copies with their BCH codes, every mask, Reed-Solomon syndromes, capacity and alignment tables, all 40 versions at all four levels |
| `TotpEnrolmentPanel` | The entry of the account page next to `SecurityKeyManagementPanel` and `RecoveryCodesPanel`: state (set up since …), **Set up** → `TotpEnrolmentService.start` → QR code of the `otpauth` URI (level M, as inline SVG via Vaadin's `Svg`) plus the key for manual entry in groups of four and the end of the set-up's validity; the first code from the app confirms it (`confirm`, blanks ignored), a wrong code keeps the set-up open, an expired one asks to start again. **Set up again** replaces the credential on confirmation; **Remove** asks once more. A missing fresh proof shows a message and calls `onFreshProofRequired(requirement)` (the place for `TotpStepUpDialog` or `StepUpDialog`); `retryPending()` repeats the start or removal. The service's `SecretValue` copies of URI and key are destroyed once rendered, and the URI is QR-encoded from its characters (`QrCode.encode(char[], ecc)`) without becoming a `String`; limitation: the SVG markup and the grouped key stay as Java strings in the session's component state until the set-up closes. QR code, key and enrolment token leave the page on activation, cancel and detach; the record of the open set-up masks the key in `toString` (JS-SEC-127, guarded by `SecretBearingRecordToStringGuardTest`, new in `jCustos-vaadin`); a set-up is bound to the account it was started for (a session that meanwhile belongs to another subject confirms nothing). The account name the app shows is mandatory: the constructor takes `SerializableFunction<BoundSubject, String>` - the user name or e-mail address, never the internal subject id (TOTP concept A.4), with no default; a name that is blank or contains a colon or a control character starts nothing (`totp/account-name-invalid`, message `…unavailable`). Hooks `accountNameOf(bound)` (default: that function), `onActivated(activation)`, `displayZone()` |
| `TotpSecondFactor` and `SecondFactorView.totpComponent(service, pending)` | The TOTP factor of the second-factor view: code field (digits and blanks, `autocomplete=one-time-code`) and confirm button; the code is checked with `TotpVerificationService.verifySecondFactor` for the pending login's account only. Accepted → `completeLogin` with the `TOTP` proof (`{PASSWORD, TOTP}`, multi-factor). `Rejected` - wrong code, **replay** of a used code, no credential, hardware requirement - one generic message and `reportFailedFactor` (counts against the pending login, audits `SecondFactorFailedAfterPassword`); `Throttled` and `Unavailable` show a message and count nothing against the pending login. Before the code is checked, the component confirms that the pending login is still the live one (RF06): an expired or replaced login advances no time step, audits no `TotpVerified` and shows `jcustos.totp.second-factor.login-expired`. When the pending login offers `RECOVERY_CODE`, the button "Lost your app? Use a recovery code" switches the view to it |
| `TotpStepUpForm`, `TotpStepUpDialog` | Step-up with a code (`TotpVerificationService.stepUp`) for the subject bound to the session; the dialog fits `StepUpChallenger` as a lambda like `StepUpDialog`. A requirement without `TOTP` or with a minimum level above `MULTI_FACTOR`, and an account without an active credential its rule accepts, are never asked for a code (`isOffered()`; message instead of the field). After a refused code or a `Throttled` answer the form asks `TotpVerificationService.lockout`: a lockout ends the session (`REASON_LOCKED_OUT` = `StepUpLockedOut`) and the dialog reports `onCancelled` (Architecture 5.4 step 5); a check the credential-check gate deferred under load only asks to try again later |
| `StepUpDialog.withTotp(TotpVerificationService)` (`jCustos-webauthn-vaadin`) | Adds the `TotpStepUpForm` below the key button when it can confirm the step for the signed-in account; a requirement that accepts only TOTP then shows no "cannot be confirmed with a security key" message, and the prompt asks for the code instead of the key. Keys `jcustos.webauthn.step-up.or-totp`, `jcustos.webauthn.step-up.prompt-totp` |
| `TotpAdministrationView` | The administrative reset (`TotpAdministration.reset`): look an account of the administrator's tenant up by subject id, see whether TOTP is set up, reset with a mandatory reason after a confirmation question. Every lookup and reset re-checks a `SecuredVisibility.Requirement` - by default the permission `admin:second-factors` - and audits a refusal as `AccessDenied` (route `totp-administration`). The reset is bound to the shown account (CWE-367: showing another account drops it). Four-eyes refusal, a missing fresh second factor (`onFreshProofRequired(requirement)`, then `retryPending()`) and an account without TOTP are reported |

The TOTP path's attempt counter is keyed on the account's **subject id** in all three Vaadin
uses - sign-in, step-up and confirmation of a set-up - so that its five failures count per
account; the client address comes from `VaadinClientAddress`.

Adapted working names: the TOTP part of the step-up dialog is the reusable `TotpStepUpForm`
(embedded by `TotpStepUpDialog` and by `StepUpDialog.withTotp`); the administration is the view
`TotpAdministrationView` instead of an entry in `SecurityKeyAdministrationView`.

**Migration:** none; the types and methods are new. `SecondFactorView` gains the protected
final method `totpComponent(...)` - a subclass that already declares a method of that name must
rename it. `TotpVerificationService` gains `lockout(...)`. With RF06, `SecondFactorView` also
gains the protected final method `confirmStillPending()`, `SecondFactorLogin` the static
`stillPending(expected)`, and `TotpSecondFactor` and `RecoveryCodeSecondFactor` a constructor
with a trailing `BooleanSupplier stillPending`; the earlier constructors remain and check
`SecondFactorLogin.stillPending` themselves.

### DX bootstrap: `.securityKeys(...)`, diagnostics, STRICT and configuration keys (S9)

The fluent bootstrap takes the security-key services as one bundle, checks them and wires them
(Architecture-WebAuthn 2.4; decision S5c-D2, recommendation b). Unlike `.oauth2(...)` and
`.oidc(...)` the sub-builder wires instead of recording. All new types ⚠️
`@ExperimentalJCustosApi`, `@since 00.86.00`.

| Type | Purpose |
|---|---|
| `credential.webauthn.WebAuthnServices` (core) | The bundle of core SPIs: RP ID and origins as configured, number of attestation trust anchors, the `SecurityKeyPolicyEvaluator` the ceremony service decides with, the `WebAuthnCeremonyService`, key store, account-state store, role store, `SignInPathPolicies`; optionally assurance store, TOTP store, the recovery-code store (`recoveryCodes(store)`, RF05: only checked for persistence), `JCustosNotificationSender` (open point 16) and the `nextUpdate` of a loaded FIDO MDS BLOB. `register` / `registered()` / `clearRegistration()` (also cleared by `JCustosServiceResolver.resetAll()`). `DefaultWebAuthnCeremonyService.services()` (`jCustos-webauthn`) pre-fills a builder from the ceremony service and takes the evaluator and role store of its `SecurityKeyRules.of(...)`, so the bootstrap checks the policy the ceremonies enforce; `services(evaluator, roleStore)` is for rules of the application and refuses an evaluator or role store that differs from those of `SecurityKeyRules.of(...)`. |
| `credential.webauthn.WebAuthnConfigurationKeys` (core) | The keys `jcustos.webauthn.rp-id`, `.origins`, `.enrolment-grace-period`, `.step-up-max-age`, `.recovery-code-count` (system property, else `JCUSTOS_WEBAUTHN_…` environment variable); `rpId()`, `origins()`, `applyTo(policy)` as `Result` that names an invalid key, never its value. |
| `RoleHierarchy.declaredRoles()` (core) | Default method, empty; `StaticRoleHierarchy` answers the roles declared with `role(...)`. The implied-role check takes its candidates from it. |
| `CommonJCustosBootstrap.securityKeys(services[, config])`, `dx.bootstrap.SecurityKeyBootstrap` | All three facades. The sub-builder takes `currentAssurance(...)`, `permissionMapping(...)`, `knownRoles(...)` (a supplement for a hierarchy that cannot enumerate its roles), `configurationKeys(...)`, `clock(...)`. `install()` reports the findings below, puts a `VersionBumpingRoleAssignmentStore` over the registered `JCustosVersionStore` in front of the role store (or keeps a decorated one) with a `SecurityKeyRequirementTracker`, wraps the `AuthorizationService` in a `WithholdingAuthorizationService` when the policy has a role with a requirement (subjects and tenants identified through the registered `SubjectIdResolver`, looked up at each call; no resolver or a resolver answering no tenant withholds every requiring role), and registers the bundle with the decorated role store. Vaadin additionally publishes the assurance store to `VaadinAuthenticationAssurance` (bundle's, already published, or a new in-memory one) and uses `VaadinAuthenticationAssurance::current` for the withholding. Since 00.87.00 (SC014, CWE-863) REST uses `RestAuthenticationAssurance::ofCurrentRequest` (the assurance the installed `RestAuthenticationAssurance` finds for the request in scope), and `install()` no longer reports `webauthn/withholding-without-assurance` - the diagnostics report it while no `RestAuthenticationAssurance` is installed; `RestAuthorizationFilter` restricts the subject of every `RestSubjectResolver` with `WithholdingAuthorizationService.restrict(subject, tenant, assurance)` before it decides, so the withholding holds whatever source the resolver reads the roles from (until 00.86.00 it decided on the resolver's roles unchanged). |
| `dx.diagnostics.SecurityKeyDiagnosticCodes`, `dx.diagnostics.WebAuthnDiagnosticContributor` | The codes and their severity; the contributor (`ServiceLoader`, id `webauthn`) runs the same checks on the registered bundle, with the known roles, configuration-key source and clock of the bootstrap, whenever `JCustosDiagnostics` runs, and reports `webauthn/withholding-not-in-effect` when the registered authorization service no longer withholds (replaced after `install()`). |

Findings and severities - `STRICT` refuses to start on every ERROR:

| Code | STRICT | PRODUCTION | DEVELOPMENT, COMMUNITY_DEFAULTS |
|---|---|---|---|
| `webauthn/rp-id-origin-mismatch`, `webauthn/invalid-origin`, `webauthn/invalid-rp-id`, `webauthn/policy-conflict` (`totp/policy-conflict`), `webauthn/attested-hardware-without-trust-anchor` | ERROR | ERROR | WARNING |
| `webauthn/insecure-origin` (plain HTTP; loopback with `-Djcustos.dev=true` is INFO in development) | ERROR | ERROR | WARNING (INFO) |
| `webauthn/sign-in-gate-allow-all` (G07), `webauthn/required-role-without-allowlist`, `webauthn/no-version-store`, `webauthn/config-key-invalid`, `webauthn/config-keys-ignored` (inert configuration, like `dx/*-recorded-not-wired`, JS-SEC-055) | ERROR | WARNING | WARNING |
| `webauthn/in-memory-store` (keys, account states, TOTP credentials, recovery codes named with `recoveryCodes(...)` - RF05) | ERROR | WARNING | INFO |
| `webauthn/mds-stale`, `webauthn/requiring-role-implied` (S5c-D2 b), `webauthn/withholding-without-assurance`, `webauthn/assurance-cleanup-not-installed` (Vaadin, no current `VaadinService`; INFO until RF02) | WARNING | WARNING | WARNING |
| `webauthn/requiring-role-without-notification-sender` (open point 16) | INFO | INFO | INFO |
| `webauthn/withholding-not-in-effect` | diagnostics only | | |

Adapted working names: the architecture's sketch recorded the role rules, the step-up age, the
enrolment period and the recovery-code count in `SecurityKeyBootstrap`; they live in the
bundle's `SecurityKeyPolicy`, because the ceremony service is built before the bootstrap and
decides with it. `JCustosWebAuthn.builder()` is `DefaultWebAuthnCeremonyService.services()`.
No security-key flow sends account notifications yet; the bundle carries the sender, and the
hint names its absence.
The bootstrap does not create `SignInPathPolicies`: the bundle carries the instance the ceremony
service uses, so the account-gate check judges what the ceremonies really ask. jCustos does not
read an MDS BLOB itself yet (open point 13); `webauthn/mds-stale` judges the date the bundle
names.

**Migration:** none. `CommonJCustosBootstrap` gains two default methods; a class implementing it
without `AbstractJCustosBootstrap` throws `UnsupportedOperationException` from
`.securityKeys(...)`. `RoleHierarchy` gains the default method `declaredRoles()`.
`JCustosServiceResolver.resetAll()` now also clears the registered bundle.
The diagnostics list one more contributor (`webauthn`), silent without a registered bundle.

### OIDC relying party: `acr_values`, `max_age` and `prompt` of the request enforced (B2)

Closes gap G17: up to 00.85.00 the recommended `IdTokenExpectations.of(iss, aud, nonce)` left the
`acr` and `max_age` checks of `DefaultIdTokenValidator` empty, so a requested authentication
context was never enforced. The request now carries typed parameters, the flow records them with
the state, and the callbacks build the ID-token expectations from that state (all new members ⚠️
`@ExperimentalJCustosApi`).

| Type / member | Purpose |
|---|---|
| `AuthorizationCodeFlow.StartRequestParams` `acrValues`, `maxAge`, `prompt`; `withAcrValues(...)`, `withMaxAge(...)`, `withPrompt(...)` | Typed `acr_values` (order of preference, no blank, no white space, no duplicate), `max_age` (not negative, whole seconds - a fraction is cut off, which only makes the check stricter) and `prompt` (`AuthorizationCodeFlow.Prompt`: `NONE`, `LOGIN`, `CONSENT`, `SELECT_ACCOUNT`; `NONE` only alone). The four-argument constructor and `empty()` stay. A typed parameter next to the raw parameter of the same name in `additionalParams` is refused. |
| `RequestedAuthentication` (core, `oauth2/api`) | What a request asked for: `acrValues`, `maxAge`, `issuedAt`; wire values, round trip through the state extras. |
| `StateEntry.requestedAuthentication()`, `EXTRA_REQUESTED_ACR_VALUES`, `EXTRA_REQUESTED_MAX_AGE` | The request is kept in `extra()` (like the issuer binding), so a persistent `StateStore` that keeps `extra` needs no new format. A malformed entry is refused at construction - never read as a request without requirements. |
| `CallbackResult.requestedAuthentication()`, `CallbackResult.of(tokens, state)` | The callback outcome carries the request of its state; the three-argument constructor stays. |
| `IdTokenExpectations.forRequest(iss, aud, callbackResult)` (and with nonce + request) | The recommended factory: nonce, `acr` set and `max_age` from the request actually sent. `of(...)` stays for callers that requested neither. |
| `HttpAuthorizationCodeFlow` | Sends `acr_values`, `max_age`, `prompt`; records `acr_values`/`max_age` with the state and returns them in the `CallbackResult`. |
| `DefaultIdTokenValidator` `auth_time` vs `max_age` (RF15) | The oldest accepted `auth_time` (now minus `max_age` minus the clock skew) saturates at `Instant.MIN` when it lies outside the range of an `Instant`, as in `OidcAuthenticatedEvaluator`: a `max_age` such as the `Long.MAX_VALUE` seconds of `@OidcAuthenticated(maxAge = Long.MAX_VALUE)` accepts any present `auth_time` and still refuses a missing one with `oidc/auth-time-stale` - no longer a `DateTimeException` out of the callback (an error page in Vaadin, a `500` instead of `403` over REST). Every deadline inside the range is computed exactly as before. |
| `AbstractOAuth2CallbackView.validateIdToken(result, validator, iss, aud)`, `REASON_ID_TOKEN_REFUSED` (Vaadin) | Validates against `forRequest`, hands the facts to `recordFederatedLogin`; a missing or refused token (`oidc/id-token-missing`, `oidc/acr-unsatisfied`, `oidc/auth-time-stale`, ...) fails closed like a failed rotation: once `onTokens` returns, the session is ended (subject, snapshot and token credential cleared, `SessionInvalidated` audited with `IdTokenRefused`, session closed and invalidated) and the view forwards to `errorTarget()` - no rotation, no facts, no success target, even when `onTokens` bound a subject before validating or ignored the refusal. Since **V00.87.00** (SL214, CWE-384) `onTokens` may throw to abandon a login: a `RuntimeException` from it ends the session the same way, also after a subject was bound (`SessionInvalidated` with `REASON_ON_TOKENS_FAILED` = `OnTokensFailed`, `LoginFailed` with `oauth2/on-tokens-failed`, only the exception class logged), and the view forwards to `errorTarget()`; this covers `validateIdToken(...).getOrThrow()` as well. Up to 00.86.00 the exception reached Vaadin's error view and left the subject on the pre-login session id. |
| `IdTokenValidationError.ID_TOKEN_MISSING` | The shared refusal code `oidc/id-token-missing` of both callbacks for a token response without an ID token. |
| `OAuth2CallbackHandler.validatingIdToken(flow, validator, iss, aud, sink[, binding])`, `ValidatedTokenSink` (REST) | Validates against `forRequest` before the sink runs; a refused token is answered with `403` and the body `Login refused` (no reason, the code is logged). |
| `StubIdentityProvider.authorizationEndpoint()`, `lastAuthorizationRequest()`, `AUTHORIZATION_CODE`, `withIdTokenOmitted(boolean)` (test-oidc) | A loopback authorisation endpoint that redirects with code, state and `iss` and records the query it received; a token response without an ID token on demand. |

A raw `acr_values`/`max_age`/`prompt` in `additionalParams` is still sent as before but not
recorded and therefore not enforced; use the typed parameters.

**Migration:** none for code that uses the constructors and accessors. `StartRequestParams`
(4 → 7 components) and `CallbackResult` (3 → 4 components) are records with new components: a
record pattern that deconstructs them (`case CallbackResult(var t, var n, var r)`) needs the
added components. A persistent `StateStore` that drops `extra` loses the request (and already
lost the issuer binding of 00.84.00). Callbacks should switch from `IdTokenExpectations.of(...)`
to `forRequest(...)`, or to `validateIdToken` / `validatingIdToken`.

### OIDC relying party: `acr`/`amr` of the provider as assurance level, freshness (B3)

TOTP/bridge concept B.1, items 2, 3 and 5; decisions BR-1 a, BR-2 a, B1-D1 a, B1-D2 a. All new
types and members ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`.

| Type / member | Purpose |
|---|---|
| `UpstreamAssuranceMapper` (core, `oidc/api`) | Rates the `acr`/`amr` of a provider's login as an `AssuranceLevel`; empty when it knows no value (the caller applies `SINGLE_FACTOR`). `recognizesAcr`/`recognizesAmr` decide what is logged as unknown. `acrOf(issuer, level)` (RF17) is the way back: the `acr` a step-up requests from the issuer for a level (default none). Factories `none()`, `standard(issuer, vocabulary)` (issuer-bound, `levelOfAcr` + RFC 8176 `amr` up to `MULTI_FACTOR`), `byIssuer(Map)` (exact `iss` dispatch). |
| `UpstreamAssuranceTable` (core) | An issuer-bound table: level per `acr`, level per `amr`, optionally the values of an `AssuranceVocabulary`. Precedence: a known `acr` decides; otherwise the strongest known `amr` value (and the vocabulary's rating of the set). Another issuer's claims are never rated (B1-D2). `build()` returns a `Result`. RF17: `Builder.acrForLevel(level, value)` names the `acr` a step-up requests for a level (`acrOf`); `build()` refuses a value the table does not rate at exactly that level, an unsafe value (`isRequestableAcr`: visible ASCII without space, quote or backslash) and two values for one level. Without an entry, a table with `acrValuesOf(vocabulary)` names the vocabulary's value when it rates it at that level (so `standard(issuer, vocabulary)` keeps requesting `urn:jcustos:acr:mfa`, `phr`, `phrh`); otherwise no `acr`. |
| `UpstreamAssuranceMappers` (core) | The process-wide mapper (`use`, `current`, `isConfigured`, `reset`; cleared by `JCustosServiceResolver.resetAll()`), and the one place where a mapper is applied: `assess(facts)` never throws - unknown values, a missing mapper, a failing or `null`-answering mapper give `SINGLE_FACTOR`; each unknown value is logged once per issuer (at most 256 values, cut to 64 printable ASCII characters, CWE-117). `acrOf(issuer, level)` (RF17, with `current()`) and `acrOf(mapper, issuer, level)` name the `acr` a step-up requests, never throw (a failing, `null`- or blank-answering mapper gives none, logged with the exception class) and answer empty without a registered mapper. `federatedProof(facts)` (with `current()`) and `federatedProof(mapper, facts)` build the `FEDERATED` proof, dated with `auth_time`; without one with `UNKNOWN_AUTH_TIME` (`Instant.EPOCH`), so a login of unknown age is never fresh for a step-up requirement and never lifts a fresh local proof. The adapters and the evaluator all rate with `current()`, so the step-up policies and `@OidcAuthenticated` rate a login alike; several providers are combined with `byIssuer(Map)`. |
| `VendorProfile.assuranceMapper(issuer)` | Vendor preset, bound to the issuer of the tenant/realm. Entra: `mfa`, `ngcmfa` and `fido` → `MULTI_FACTOR` (conservative), `pwd`/`rsa`/`otp`/`fed`/`wia`/`wiaormfa`/`none` → `SINGLE_FACTOR`, `acr` not rated. Keycloak: no `acr` without the realm's LoA mapping (`KeycloakProfile.assuranceTable(issuer, Map)`, which refuses the SSO-session `acr` `"0"` above `SINGLE_FACTOR`), RFC 8176 `amr`. Okta: `urn:okta:loa:1fa:*` → `SINGLE_FACTOR`, `2fa:any` → `MULTI_FACTOR`, `2fa:any:ifpossible` → `SINGLE_FACTOR`, `phr`/`phrh`, then RFC 8176 `amr`. Auth0: PAPE multi-factor `acr` and `amr` `mfa` → `MULTI_FACTOR`. Google: rates nothing (every login `SINGLE_FACTOR`). GitHub: no ID token, no preset. The way back for a step-up (`acrOf`, RF17): Okta `MULTI_FACTOR` → `urn:okta:loa:2fa:any` (never `2fa:any:ifpossible`), `PHISHING_RESISTANT` → `phr`, `HARDWARE_BOUND` → `phrh`; Auth0 `MULTI_FACTOR` → the PAPE multi-factor `acr`; Keycloak from the LoA mapping, for each level above `SINGLE_FACTOR` that exactly one value is rated at (an ambiguous level requests none: a step-up that requires it sends `prompt=login` only, even when a stronger level has a value); Entra and Google none (`prompt=login`). |
| `@OidcAuthenticated.minimumLevel()`, `maxAge()` (identity-oidc) | `minimumLevel` (default `SINGLE_FACTOR` = no requirement) is met by the level of the login or a stronger one. The level is the mapper's rating of the session's `acr`/`amr`, combined with the local proofs of the session's assurance by the standard vocabulary (a federated password login plus a local TOTP code is `MULTI_FACTOR`; an assurance of another issuer or subject counts for nothing; the stored `FEDERATED` proof is not read, the facts are re-rated with the same process-wide mapper the adapters record it with). `maxAge` (seconds, negative = none) compares `auth_time`; no `auth_time` or one more than a minute ahead is not fresh; a value reaching back beyond `Instant.MIN` (such as `Long.MAX_VALUE`) accepts any `auth_time`. Every unmet requirement goes into one `StepUpRequired`, method the strongest of `HARDWARE` (`PHISHING_RESISTANT`, `HARDWARE_BOUND`), `MFA` (`MULTI_FACTOR`), `STRONG` (only too old; `OidcAuthenticatedEvaluator.METHOD_STRONG`). `acrValues` keeps its exact comparison. New constructor `OidcAuthenticatedEvaluator(Clock)`. |
| `VaadinCallbackBinding`, `AbstractOAuth2CallbackView.userAgentBindingRequired()` (oauth2-vaadin) | Since **V00.87.00** (SL220, CWE-352, CWE-565) ⚠️ **behaviour change**: the callback `state` is bound to the browser by the cookie `__Host-JCustosOAuth2State` (base64url SHA-256 of `state`; `Secure; HttpOnly; SameSite=Lax; Path=/`, no `Domain`, `Max-Age` = state TTL), as on REST. `VaadinSessionStateStore.bind(..)` writes it to the current response (decision SL220-D1); the view refuses a callback without exactly one matching cookie before the step-up is taken and before the flow consumes the state (WARN `oauth2/state-unbound`, `LoginFailed` with `oauth2/binding-mismatch`, forward to `errorTarget()`), and deletes the cookie once the flow accepted the callback. A `StateStore` of one's own calls `VaadinCallbackBinding.bind(state, ttl)`; without an HTTP response (pure WebSocket transport) the binding is logged as `oauth2/state-binding-unavailable` and the callback fails closed. `userAgentBindingRequired()` = `false` switches the check off for a binding of one's own and logs `oauth2/state-unbound` once a minute. Up to 00.86.00 the session cookie alone carried the state, and a cookie planted from a sibling subdomain completed the attacker's login in the victim's browser. |
| `AbstractOAuth2CallbackView.assuranceClock()` (oauth2-vaadin) | After the facts, the view records the `FEDERATED` proof in the session's assurance (`VaadinAuthenticationAssurance`, when a store is configured), rated by the process-wide mapper; there is deliberately no per-view mapper. The clock dates the record (`updatedAt`), not the login. A proof that cannot be recorded is logged with its code and never undoes the login. |
| `RestAuthenticationAssurance.recordFederatedLogin(sessionId, subject, facts, now)` (rest) | Records the `FEDERATED` proof of a REST session under its `SessionRef` key, rated by the process-wide mapper; `now` dates the record. The store's refusal (another subject, another issuer) is returned. |

Adapted working names: the mapper SPI, the table and the registry live in `jCustos-core`
(`oidc/api`) and not in `jCustos-identity-oidc`, because `jCustos-oauth2-vaadin` and
`jCustos-rest` record the proof and do not depend on `jCustos-identity-oidc`. The presets are
reached through the existing `VendorProfile` SPI.

**Migration:** none for code that only reads annotations. `OidcAuthenticated` has two new members
with defaults; an application that implements the annotation interface itself (rare) must add
them. `VendorProfile` gains a default method. Without a registered mapper every federated login
is `SINGLE_FACTOR`, so an annotation that asks for more than that is a step-up until the
application registers a mapper for its provider.

### OIDC relying party: step-up at the identity provider, same subject or no session (B4)

TOTP/bridge concept B.1, item 4. A federated session that does not meet
`@OidcAuthenticated(acrValues, minimumLevel, maxAge)` is sent back to its identity provider with
`acr_values`, `max_age` and `prompt`; the facts of the session are replaced only when the new ID
token names the same `iss` **and** `sub`, any other subject ends the session (audit
`FederatedStepUpSubjectMismatch`). All new types and members ⚠️ `@ExperimentalJCustosApi`,
`@since 00.86.00`.

| Type / member | Purpose |
|---|---|
| `FederatedSubject` (core, `oidc/api`) | `iss` + `sub` of a validated ID token (`from(token)` returns a `Result`); `sameAs(other)` compares both exactly. The same `sub` at another provider is another person. |
| `FederatedStepUpRequest` (identity-oidc) | What a step-up asks for, derived from the annotation: its `acrValues` exactly and in order; otherwise for a `minimumLevel` the `acr` of that level and every stronger one, weakest first (`acrForLevel`, default the BR-1 vocabulary: `urn:jcustos:acr:mfa`, `phr`, `phrh`), so a stronger answer is not refused by the `acr` check of the callback; a stronger level without an `acr` is left out, and when `acrForLevel` names none for the required level itself no `acr_values` are requested at all (RF17: a stronger level alone would over-demand); `max_age` for `maxAge >= 0`; `prompt=login` for freshness, and for a level without a nameable `acr`. `applyTo(StartRequestParams)` and `challengeHints()` (`acr_values`, `max_age`, `prompt`). `acr` values must be visible ASCII without space, quote or backslash; unsafe values of the annotation or of `acrForLevel` are left out, never thrown. |
| `FederatedStepUp` (oauth2-vaadin) | Starts the step-up for the current Vaadin session: `begin(params, returnLocation)` / `redirect(ui, params, returnLocation)` build the request with a fresh `nonce` of its own, marked as a step-up's (a `nonce` in `params` is replaced), and remember, under its `state`, the session's `iss`/`sub`, the account and the route to return to (`SESSION_ATTRIBUTE`, serialisable; at most `MAX_PENDING` = 4 per session, `PENDING_TTL` = 10 minutes). `PENDING_TTL` and `RETRY_INTERVAL` are judged with the clock of the `FederatedStepUp` on the callback side as well (the session's waiting step-ups carry it; a clock that is not serialisable falls back to the UTC system clock after a session serialisation). Refused - the caller leaves the step-up to the `AuthorizationListener` - without a federated login recorded with its subject, for `prompt=none`, for a return location that is not a relative route (no scheme, authority, leading slash, backslash, control character or `..`), for a session of another provider (`forIssuer(issuer)`), and within `RETRY_INTERVAL` (1 minute) after a completed step-up for the same route (no redirect loop with a provider that cannot deliver). RF16: also within `RETRY_INTERVAL` after a failed step-up of the session (error answer of the provider, e.g. `access_denied` after the user cancelled), for every route - a guarded error target leads to the step-up route, not back to the provider. `begin(params, returnLocation, Challenge)` / `redirect(ui, params, returnLocation, Challenge)` remember the route and method of the audited `StepUpChallenged` (`FederatedStepUp.Challenge(route, method)`) for the `StepUpSatisfied` of the return; without one the record names the path of the return location (never its query) and `FEDERATED_METHOD` (`"FEDERATED"`). |
| `AbstractOAuth2CallbackView` (oauth2-vaadin) | Recognises the callback of a step-up by its `state`. Same `iss`/`sub`: rotation, facts and `FEDERATED` proof replaced, forward to the remembered route (with its query string) instead of `successTarget()`. Another subject: `FederatedStepUpSubjectMismatch` (account, issuer, `presentedIssuer` when it differs, expected and presented `sub`, `SessionRef`), then the session is ended with `REASON_STEP_UP_SUBJECT_MISMATCH` (`"FederatedStepUpSubjectMismatch"`), `errorTarget()`. No validated token handed over (`onTokens` without `validateIdToken`/`recordFederatedLogin`): session ended with `REASON_STEP_UP_UNVERIFIED`. RF16: a step-up that came back for the same subject is audited as `StepUpSatisfied` once the id has rotated and the facts are recorded - proof `FEDERATED`, `SessionRef` of the rotated session, route and method of the challenge - failure-isolated (a failing sink never undoes the step-up); before RF16 the `StepUpChallenged` of a completed federated step-up had no counterpart and looked like an abandoned one. A refused ID token ends the session as for every callback; an error answer of the provider (`access_denied`) leaves the session as it was and, since RF16, blocks new step-ups of the session at the provider for `RETRY_INTERVAL`. The callback of a step-up that no longer waits in the session (older than `PENDING_TTL`, dropped beyond `MAX_PENDING`, begun in another session) while the flow still accepts its `state` (`OAuth2ClientConfig.stateTtl` may be longer) is recognised by the step-up nonce the flow returns and refused before `onTokens`: nothing reaches the session, which stays as it was, and the view forwards to `errorTarget()` - never an ordinary login. `recordFederatedLogin(token)` now keeps the token's `iss`/`sub` with the facts. |
| `VaadinFederatedLogin.record(facts, FederatedSubject)`, `currentSubject()` (vaadin) | The session keeps the `iss`/`sub` next to the facts, under the same subject binding and life cycle. Facts recorded with `record(facts)` alone, or a session serialised by 00.85.00, carry no subject: no step-up at the provider is offered (fail closed). |
| `FederatedStepUpGuard` (identity-oidc-vaadin) | `install(ui, stepUp[, acrForLevel])`, `installForEveryUi(service, stepUp[, acrForLevel])`, `of(ui)`, `remove()`. The two-argument forms use the BR-1 vocabulary and log `step-up/federated-standard-vocabulary` once as a warning, because with a provider that does not know it every step-up ends the session. Navigation within the application: when the first restriction of the target and its layouts that does not grant is an `@OidcAuthenticated` step-up (all before it grant), the navigation is postponed (the user stays on the view), `StepUpChallenged` audited and the browser sent to the provider. First navigation: the browser is sent to the provider while the `AuthorizationListener` reroutes to the step-up route and audits as before. Everything else is left to the listener unchanged; the guard never grants. RF16: the guard hands the route (simple name of the target, as the audit names routes) and method of the challenge to `FederatedStepUp`, so the `StepUpSatisfied` of the return pairs with the `StepUpChallenged` of the guard or of the listener. |
| `StepUpChallengeHints` (core, `authorization/api`) | Optional companion of an `AuthorizationEvaluator`: the auth-params of the step-up challenge for a `StepUpRequired` it returned. `OidcAuthenticatedEvaluator` implements it with `FederatedStepUpRequest.forAnnotation(annotation, acrForLevel)`, where `acrForLevel` is the registered mapper's way back for the session's issuer (`UpstreamAssuranceMappers.acrOf(issuer, level)`, RF17): with the Okta preset registered, `minimumLevel = MULTI_FACTOR` names `acr_values="urn:okta:loa:2fa:any phr phrh"`; an issuer the mapper names no value for, and every issuer while no mapper is registered, gets `prompt="login"` without `acr_values`. Until RF17 the hints always named the jCustos vocabulary, which a provider that does not know it answers with an `acr` the callback refuses (`403`). |
| `RestDecisionMapping.apply(decision, response, stepUpHints)` (rest), `HttpStatusDecisionMapper.stepUpChallenge(method, hints)` | `RestAuthorizationFilter` passes the evaluator's hints; `HttpStatusDecisionMapper` (and the DX `DefaultRestDecisionMapper`) write them after the method: `WWW-Authenticate: StepUp method="MFA", acr_values="urn:okta:loa:2fa:any phr phrh", max_age="600", prompt="login"` (Okta preset registered). A hint whose name is no token or is `method`, or whose value has a quote, a backslash or a control character, is left out (CWE-113). The default method ignores the hints, so a mapper written before 00.86.00 renders as before. The REST client runs the authorisation request itself. |
| `OAuth2CallbackHandler.validatingStepUp(flow, validator, iss, aud, session, sink[, binding])`, `OAuth2CallbackHandler.FederatedSession` (oauth2-rest) | As `validatingIdToken`; a callback that belongs to a session with a federated login (`FederatedSession.federatedSubject(request)`) must name the same `iss`/`sub`, otherwise `FederatedStepUpSubjectMismatch` is audited, `FederatedSession.end(request)` called, `403 "Login refused"` answered and the sink not called. A validated token without `iss` or `sub` cannot be compared: the same, but logged as `oauth2/step-up-unverified` instead of the audit event (which names a presented subject). A callback without such a session is an ordinary login; a session view that throws refuses the callback (`403`) and ends nothing. RF16: once the sink took the token of a same-subject step-up, `StepUpSatisfied` is audited (proof `FEDERATED`, method `FEDERATED_METHOD`, route = raw path of the request's `resumeTarget` without its query, scrubbed and cut to 128 characters (`LogFieldScrubber.scrubAndBound`), account and session from `FederatedSession.subjectId`/`sessionId`, asked after the sink); failure-isolated, and skipped with `oauth2/step-up-unaudited` when the session view names no account. The handler cannot tell a step-up from a renewed sign-in of the same subject, so such a sign-in is audited too, without a preceding `StepUpChallenged`. |

Adapted working names: the concept's `FederatedStepUp` is split into the mechanism
`FederatedStepUp` (oauth2-vaadin, knows the flow and the session) and the navigation guard
`FederatedStepUpGuard` (identity-oidc-vaadin, knows `@OidcAuthenticated`). The REST hint is
rendered by `jCustos-rest` (`HttpStatusDecisionMapper`) from hints of the evaluator
(`identity-oidc`) through the new core interface `StepUpChallengeHints`, because
`AuthorizationDecision.StepUpRequired` carries only the method token; `jCustos-oauth2-rest`
carries the same-subject check of the callback. `jCustos-vaadin` (`VaadinFederatedLogin`) and
`jCustos-dx-rest` (`DefaultRestDecisionMapper`) were touched as well.

**Migration:** none for existing code. `RestDecisionMapping` gains a default method; a mapper that
wraps `HttpStatusDecisionMapper` should override it and pass the hints on, otherwise its challenge
carries none. To offer the step-up, install `FederatedStepUpGuard` and let the callback call
`validateIdToken` (or `recordFederatedLogin`), which now keeps the subject; facts recorded
otherwise offer no step-up. For a provider that does not know the BR-1 `acr` values, pass an
`acrForLevel` that names its values or answers empty - the callback enforces the requested
`acr_values`, and an unknown value makes every step-up end with a refused ID token (and the
session); the guard warns about it once at start-up. A `FederatedStepUp` replaces a `nonce` named
in its `params` by its own; a custom `AuthorizationCodeFlow` must hand the request's nonce back in
`CallbackResult.nonce()`, as `HttpAuthorizationCodeFlow` does.

### Security keys over REST: ceremony endpoints and interim token (S10a)

The REST half of the security-key ceremonies (Architecture-WebAuthn 5.1-5.4, 6.7, 6.10, 7.2).
All ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`. New module `jCustos-webauthn-rest`
(package `eu.jsentinel.jcustos.webauthn.rest`, depends on `jCustos-rest` and `jCustos-webauthn`;
its main code uses the core ceremony SPI only); the interim token and the assurance lookup live
in `jCustos-rest`, so that the TOTP endpoints (T5) use them without WebAuthn.

| Type | Purpose |
|---|---|
| `WebAuthnRestHandler` (`jCustos-webauthn-rest`) | `POST` endpoints below the mount path (default `/auth/webauthn`), JSON in and out, `Cache-Control: no-store`: `/registration/options` and `/registration` (signed in, fresh proof; `201` with `credentialId`, `keyRef`, `label`), `/authentication/options` and `/authentication` (with `interimToken`: key as second factor; without: passwordless; answer: `subjectId`, `accessToken`, `accessExpiresAt`, `refreshToken`, `refreshExpiresAt` of `TokenService`), `/step-up/options` and `/step-up` (signed in; `{"satisfied": true, "method": ..., "proof": "SECURITY_KEY"}`). Options are `{"ceremonyId", "publicKey", "expiresAt"}`; the client sends `ceremonyId` back unchanged with the `PublicKeyCredential` (`toJSON()`) as `credential`. The signed-in endpoints run behind `RestAuthenticationFilter` (session revocation and lifetime apply) and bind their ceremonies to the session id of the `RestSubjectResolver`. Every sign-in runs the application's `SignInHook` (`onSignIn(...)`, required with `signIn(tokens)`; `build()` throws `IllegalStateException` without it) after the pair is issued and before it is written - `TokenService` keeps no record of access tokens, so the hook makes the access token known to the resolver, saves the session record and answers the session id; the sign-in then records `PASSWORD` (dated when the password was verified) and `SECURITY_KEY`, or the key alone, in the assurance of that session. A hook that refuses, throws or answers no id, and a proof that cannot be recorded, revoke the refresh token and answer `503` (the hook's `abandoned(...)` is told in the second case); the pair is never written. A passwordless start binds its ceremony to a random transaction of its own (part of the opaque `ceremonyId`), so no two clients share a binding. |
| `WebAuthnRestHandler.SignInHook`, `WebAuthnRestHandler.SignIn` | The application's part of a sign-in: `Result<SessionId, String> opened(SignIn)` (tenant, the masked `TokenPair`, the proof methods) and `default abandoned(SignIn, SessionId)`. **Token rotation:** the proofs are stored under `sessionKey(...)` of the id the hook answers. An id that stays the same when the application's refresh endpoint rotates the pair (the session record's id) keeps them across every rotation; a hook that answers the access token itself must move them in the refresh endpoint with `RestAuthenticationAssurance.rekey(store, oldId, newId)` - otherwise they are lost with the first rotation (default access lifetime 15 minutes) and the session holds every key-requiring role withheld, and `requireFreshProof` and registration fail, until the next sign-in (fail closed). |
| Origin and CSRF | Every endpoint runs a `RestOriginGuard` first (`originGuard(...)` replaces the default). The default, `RestOriginGuard.sameOrigin().withAllowedOrigins(Set.of(origin))`, compares an `Origin` header with the configured WebAuthn origin only; like every `RestOriginGuard` it also passes `Sec-Fetch-Site: same-origin` or `none`, and a request with neither `Origin` nor `Sec-Fetch-Site` (a client that is not a browser) unless configured with `MissingHeaders.REFUSE`. That suffices against CSRF; the origin the browser signed into the credential is compared with the configured origins by the ceremony service regardless; `415` for a body not declared as `application/json`, `413` above 64 KiB, `400 webauthn/invalid-request` for a body that is no JSON object (`BoundedJson`: duplicate keys refused). The origin of every ceremony is the configured one, never a request header. |
| Answers | Every refused sign-in or step-up assertion and every refused start of one: `401 webauthn/assertion-rejected` (second factor with `WWW-Authenticate: StepUp method="MFA"`, step-up with the requirement's method, passwordless with `Bearer`); only `429 webauthn/throttled` with `Retry-After` and `503 webauthn/unavailable` are told apart. A refused registration carries the code of its `CeremonyError` (`registrationStatus(...)`: `400` malformed, `401` fresh proof required with `WWW-Authenticate: StepUp method="REAUTH"` - an account registering its first key has no factor the REST endpoints could confirm, so signing in again is the answer every account can meet; an account with a key may run `/step-up` instead, whose key proof the fresh-proof check accepts - `403` origin, binding, account, enrolment link, `409` duplicate, `410` ceremony used or expired, `422` key verification, `429`, `503`). Further: `401 webauthn/no-session`, `webauthn/step-up-unmet`, `webauthn/session-ended` (a failed step-up reached the lockout of the key path: assurance removed, session record `REVOKED` when a `SessionStore` is registered), `401 authentication/interim-token-rejected`, `404 webauthn/not-found` (also for an endpoint whose services are not configured), `405` with `Allow: POST`. |
| `WebAuthnRestHandler.freshProofCheck(store)` | The `FreshProofCheck` for a ceremony service whose registrations come through the handler: the session of a REST binding is found under `RestAuthenticationAssurance.sessionKey`. |
| `RestSecondFactorTokens` (`jCustos-rest`) | The interim token of the two-factor sign-in: the password login calls `issue(subject, clientAddress)` and answers with `writeChallenge(...)` (`401`, `WWW-Authenticate: StepUp method="MFA"`, `{"code": "authentication/second-factor-required", "interimToken", "expiresAt", "factors"}`). The token opens the second-factor endpoints only, never a resource: `peek` while the factor runs, `redeem` once it is proved (single use, of concurrent redemptions exactly one). Two minutes (`ttl(...)`, at most ten), at most five failed factors (`recordFailure`, which audits `SecondFactorFailedAfterPassword` with the `SessionRef` of the token; `WebAuthnRestHandler` counts a key that was checked and refused, by `CeremonyError.countsAsFailedFactor()` - the one predicate of REST, Vaadin and the OAuth2 server -, not a throttle (`429`), an unavailable store (`503`), a locked account or a stale, used or foreign ceremony such as a double submit (`401 webauthn/assertion-rejected`), which judged no key - the bound across attempts is then the login-attempt policy of the key path; RF07); only the SHA-256 is stored, in a `SingleUseTokenStore` under the purpose `rest-second-factor` (default in memory). Since RF07 the failure count lives in the same store, one record per failure under the purpose `rest-second-factor-failure` that expires with the token: nodes that share the store share the five attempts of a token, and a failure that cannot be stored uses the token up (fail closed). Unknown, used, expired and foreign-tenant tokens are refused alike. Since 00.87.00 (SC016, CWE-613, CWE-367) `retireOpen(subject)` and `retireOpen(tenant, subject)` retire the subject's open tokens and their failure counts; the class implements the core SPI `PendingSignInRetirer`, which `RevokingCredentialChangeListener.Builder.pendingSignIns(...)` calls after every credential change. The handlers issue the pair with `TokenService.issue(subject, passwordVerifiedAt)`, so a revocation after the password step refuses it even without that step; `SignIn.authenticatedAt()` of both handlers names the instant of the password step. Build the service and `TokenService` on the same `Clock`. |
| `RestAuthenticationAssurance` (`jCustos-rest`) | The `AuthenticationAssuranceLookup` of a REST application (decision S5a-D2): the assurance of the session `RestSubjectResolver.resolveSessionId` reports, stored under `sessionKey(...)` = its `SessionRef`, counts only for the configured tenant and the request's subject. `RestAuthorizationFilter` runs every decision inside `withRequest(...)`, so `requireFreshProof` policies see the proofs of a bearer session after `install()`. `rekey(store, from, to)` moves the assurance to the session id after a token rotation (the store's atomic `rekey`, never merged; `NotFound`/`TargetOccupied` as refusals). **Session end (RF02):** `endSessionOf(request)` / `endSession(id)` for the application's logout endpoint, `endAllSessionsOf(subject)` and `logoutListener()` for a `LogoutService`; `RestAuthenticationFilter`, `RestAuthorizationFilter` (revoked or expired session) and `OidcLogoutHandler` remove the assurance through `forgetSessionOf(request)` once the lookup is installed. |

Adapted working names: the architecture's mount point `/auth/webauthn` is the default mount path;
"Zwischen-Token" is `RestSecondFactorTokens`. Key management, recovery codes, enrolment links and
the administration over REST: next section (S10b).

**Migration:** none. `RestAuthorizationFilter` runs the access decision inside the request scope
of `RestAuthenticationAssurance`; without a registered lookup nothing changes.

### Security keys over REST: own keys, recovery codes, enrolment links, administration (S10b)

The management half of `jCustos-webauthn-rest` (Architecture-WebAuthn 4.4, 4.5, 5.6-5.8, 7.2).
All ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`. `WebAuthnRestHandler` gains further
endpoints below the same mount path; each is offered only when its service is configured, and
answers `404 webauthn/not-found` otherwise. A wrong method on an existing path is `405` with the
methods of that path in `Allow`. Every endpoint runs the origin guard first and answers
`Cache-Control: no-store`.

| Endpoint | Purpose |
|---|---|
| `keyManagement(SecurityKeyAccountService)` | `GET /credentials` - the own keys (`keyRef`, `label`, `deviceBound`, `aaguid`, `createdAt`, `lastUsedAt`, `status`, `countsForRule`; never the credential id), `compliantKeys`, `keysStillNeeded`, `mayAddKeys` and the `standing` (`NOT_REQUIRED`, `SATISFIED`, `ENROLMENT_PENDING`, `UNDER_PROVISIONED`, `ENROLMENT_OVERDUE` - since 00.87.00 with `active` and `minimum` -, or `null` when the rule cannot be decided). After the enrolment period `mayAddKeys` is `false` for an account with nothing enrolled, and `POST /registration/options` answers **`403 webauthn/enrolment-period-ended`** to a session without a fresh key proof (SC004). `PATCH /credentials/{keyRef}` with `{"label"}` renames (no fresh proof). `DELETE /credentials/{keyRef}` removes; it needs a fresh second factor of the session (`DEFAULT_REMOVAL_PROOF`) and is refused with **`409 webauthn/last-required-key`** for the last key that meets a requirement and `409 webauthn/last-passwordless-key` for the last key of a passwordless account - only the administrative reset takes them (Architecture 5.6). A key of another account, an unknown and a malformed reference are all `404 webauthn/key-not-found` (CWE-639). |
| `recoveryCodes(RecoveryCodeService)` | `GET /recovery-codes` - `{"remaining"}`. `POST /recovery-codes` - a new generation (`201`, `{"codes", "generation", "issuedAt"}`), shown once, retires every older one; needs a fresh second factor; `403 recovery-code/not-allowed` for an account with a hardware requirement (WebAuthn-5). `POST /recovery` with `{"interimToken", "recoveryCode"}` - the code in place of the key after the password (with `signIn` and `secondFactor`): on the recovery-code path with its own counter, the token pair with the proofs `PASSWORD` and `RECOVERY_CODE`, plus `recoveryCodesRemaining` and `recoveryCodesRunningLow`. A refused code is `401 recovery-code/rejected` with `StepUp method="MFA"` and counts against the interim token (`SecondFactorFailedAfterPassword`); a throttle (`429`) or a failing service (`503`) does not. `usernameResolver(...)` names the user name that keys the counter (default the subject id). |
| `enrolment(EnrolmentLinkRedemption)` | Needs `keyManagement`. `POST /enrolment` with `{"token", "password"?}` redeems the link (the password when the account has a usable one, open point 10): `200` with `{"enrolmentToken", "subjectId", "expiresAt", "keysNeeded"}`. `POST /enrolment/registration/options` and `/enrolment/registration` with the `enrolmentToken` register keys of kind `ENROLMENT` (the ceremony service confirms the redeemed link every time); the answer names `keysStillNeeded`, and the token ends when the rule's keys are there. Every refused link is `403 webauthn/enrolment-link-rejected` (reason in the audit trail), a missing password `400 webauthn/enrolment-password-required`; an unknown or ended enrolment token `403 webauthn/enrolment-token-rejected`. The enrolment token lasts 15 minutes at most and never beyond the link; it is no bearer token. |
| `administration(SecurityKeyAdministration, RestAuthorizationFilter)` | Every request passes the application's filter against `@RequiresPermission("admin:security-keys")` first (`403`/`401` otherwise); there is no way to offer it without a filter. `GET /admin/security-keys?user=` - the account's keys and standing, and the expiry of an open link (no fresh proof). `DELETE /admin/security-keys/{keyRef}?user=` with `{"reason"}` - removes one key; `409 webauthn/admin-last-required-key` for the last required key. `POST /admin/security-keys/reset?user=` with `{"reason"}` - removes all keys, retires the recovery codes, answers the enrolment link once (`removedKeys`, `retiredRecoveryCodes`, `enrolmentLink: {"token", "expiresAt"}`). `POST /admin/security-keys/enrolment-link?user=` with `{"reason"}` - a link on its own (`201`). Every change needs the administrator's fresh key (`401 webauthn/admin-fresh-proof-required`, `StepUp method="HARDWARE"`), never concerns the own account (`403 webauthn/admin-self-action-refused`), and needs a reason (`400`). |

A change that needs a fresh proof and finds none is `401` with `WWW-Authenticate: StepUp
method="..."` (the requirement's method); the client confirms the session through `/step-up/options`
and `/step-up` and repeats the request. The services must therefore check over the assurance store
given to `assurance(...)`: the step-up records its proof under `RestAuthenticationAssurance.sessionKey`
of the session, and the handler passes that key as the fresh session.

Adapted working names: `CredentialRef` in the paths is the `keyRef` (`SecurityKeyRef`); the
architecture's `?user=` and `reset` are `PATH_ADMIN`, `PATH_ADMIN_RESET` and
`PATH_ADMIN_ENROLMENT_LINK`; the "Einrichtungssitzung" of Architecture 5.8 is the enrolment token.
The sign-in with a recovery code is offered after the password only, as in Vaadin (S8); a
passwordless sign-in with user name and code is not offered.

**Migration:** none. The S10a endpoints answer as before; a `405` now names the methods of the
path in `Allow` (`POST` for every S10a path).

### TOTP over REST: set-up, second factor, step-up, administrative reset (T5)

The REST half of TOTP (TOTP concept A.4-A.6; Architecture-WebAuthn 5.2, 5.4, 7.2; decision
TOTP-1 a). All ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`. New `TotpRestHandler` in
`jCustos-rest` (package `eu.jsentinel.jcustos.rest`, no further dependency): it parses and answers;
every decision - policy, fresh proof, attempt counter, replay, four-eyes rule, audit - is that of
the core services `TotpEnrolmentService`, `TotpVerificationService` and `TotpAdministration`, which
the Vaadin views (T4) use as well. JSON in and out, `Cache-Control: no-store`, origin guard first
(the configured one, otherwise the installed one, otherwise `RestOriginGuard.sameOrigin()`). Each
endpoint is offered only when its services are configured (`404 totp/not-found` otherwise); a wrong
method is `405` with `Allow`; `415` for a body not declared as `application/json`, `413` above
8 KiB, `400 totp/invalid-request` for a body that is no JSON object or lacks a member, or a code
above 32 characters.

| Endpoint | Purpose |
|---|---|
| `GET /auth/totp` | Signed in. `{"enrolled"}` and, when set up, `algorithm`, `digits`, `createdAt`, `lastUsedAt`. |
| `POST /auth/totp/enrolment` | Signed in, fresh proof (any factor for an account without a second factor - `401 totp/enrolment-fresh-proof-required` with `StepUp method="REAUTH"` - otherwise a second factor, `StepUp method="MFA"`). `200` with `enrolmentToken`, `otpauthUri`, `manualKey`, `issuer`, `accountName`, `algorithm`, `digits`, `period`, `expiresAt` - exactly once, the handler keeps no copy. The account name the app shows comes from the function of `enrolment(service, accountNames)` and is never the internal subject id; a blank name, one with a colon or a control character, or a failing function start nothing (`503`). `403 totp/enrolment-not-allowed` for a rule that does not accept TOTP (a hardware requirement). |
| `POST /auth/totp/enrolment/confirm` | Signed in, `{"enrolmentToken", "code"}`. `201` `{"enrolled": true, "replacedExisting", "activatedAt"}`. A wrong code is `422 totp/enrolment-code-rejected` and the set-up stays open (counted on the TOTP path); an older, used, expired or foreign set-up is `410 totp/enrolment-invalid`. |
| `DELETE /auth/totp` | Signed in, fresh second factor. `200` `{"removed": true}`; `404 totp/not-enrolled`; `409 totp/removal-refused` when the account's rule needs TOTP (an administrator resets it). |
| `POST /auth/totp/verify` | `{"interimToken", "code"}` - the code as second factor after the password, with the interim token of `RestSecondFactorTokens` (factor `totp`). On the TOTP path with its own counter; the token pair of `TokenService` after the application's `SignInHook` (`onSignIn`, required with `signIn`) has opened the session, whose assurance then holds `PASSWORD` (dated at the password check) and `TOTP`. Every refused code - wrong, replayed, no credential, rule, account gate - is `401 totp/rejected` with `StepUp method="MFA"`, counts against the interim token and is audited as `SecondFactorFailedAfterPassword`; a throttle (`429`, `Retry-After`) or a failing service (`503`) does not count. Fail closed as in `jCustos-webauthn-rest`: a hook that refuses or fails, and a proof that cannot be recorded, revoke the refresh token and answer `503`. |
| `POST /auth/totp/step-up` | Signed in, `{"code"}`. Confirms the session against `stepUpRequirement(...)` (default `StepUpRequirement.secondFactor(5 min)`; one TOTP cannot meet is refused by the builder) and records the proof under `RestAuthenticationAssurance.sessionKey`: `200` `{"satisfied": true, "method", "proof": "TOTP"}`. An account that is not offered TOTP (none set up, or a hardware requirement) is `403 totp/not-accepted` before a code is checked. A refused or throttled code that reaches the lockout of the TOTP path ends the session (`401 totp/session-ended`; assurance removed, session record `REVOKED`). |
| `GET /admin/second-factors/totp?user=` | `@RequiresPermission("admin:second-factors")` through the application's `RestAuthorizationFilter` (mandatory in `administration(...)`). The account's TOTP status. |
| `POST /admin/second-factors/totp/reset?user=` | Same permission, `{"reason"}` (1 to 500 characters). `200` `{"subjectId", "credentialRemoved", "enrolmentsRetired", "at"}`. The administrator's fresh second factor (`401 totp/admin-fresh-proof-required`, `StepUp method="MFA"`), never the own account (`403 totp/admin-self-reset-refused`), `404 totp/admin-not-enrolled`. |

Both paths are configurable (`mountPath`, `administrationPath`); the application routes both to the
handler. `TotpRestHandler.SignInHook` and `SignIn` have the contract of the hook of
`jCustos-webauthn-rest`; one application class can implement both. `enrolmentStatus(...)`,
`verificationStatus(...)` and `administrationStatus(...)` give the status of every service
refusal.

Adapted working names: the concept's `POST /auth/totp/enrolment`, `/enrolment/confirm`,
`/verify`, `DELETE /auth/totp` and `POST /admin/second-factors/totp/reset` are kept as defaults;
the status endpoints (`GET`) and `POST /step-up` are additions, so that a REST-only account can see
its state and confirm a session with its code before it changes or removes TOTP.

**Migration:** none. All types are new.

### Emergency access for the last administrator: `jCustos-admin-cli`, PUK, 30-minute link (S12)

Decision WebAuthn-7 a (Architecture-WebAuthn 8): with access to the host **and** the PUK, an
operator obtains a single-use enrolment link of 30 minutes for exactly one administrator whose
role carries a hardware requirement. The command signs nobody in and is never reachable over the
network. All ⚠️ `@ExperimentalJCustosApi`, `@since 00.86.00`.

| Type | Purpose |
|---|---|
| `EmergencyPukFormat` (`jCustos-core`, package `eu.jsentinel.jcustos.credential.webauthn.emergency`) | The PUK: 31 random Crockford Base32 symbols from `SecureRandom` (155 bits, more than the 128 of the concept) and a check symbol (weighted sum, weights `2i + 1`, modulo 32: every single wrong symbol is detected), shown as eight groups of four. Reading ignores case, spaces and hyphens and maps `O`/`I`/`L`; a wrong check symbol is `CHECK_SYMBOL_MISMATCH`, refused before an attempt is counted. |
| `EmergencyPukHasher` | The PUK only as a KDF hash of the password pipeline (PBKDF2 by default, Argon2id with `jCustos-crypto-bc`, pepper and cost floor included), labelled with the new `CredentialType.EMERGENCY_PUK`; only such envelopes are accepted, so a password or recovery-code hash never matches, and a PUK hash never verifies as a password. Every check costs one KDF run - a dummy run when no PUK is stored (CWE-208); a shed KDF throws `CredentialVerificationUnavailableException`, and since 00.87.00 (SC006) so does an outage of an active pepper source, with or without a stored PUK. Since 00.87.00 (SC003) `check(puk, stored)` has three outcomes (`PukCheck`): `Match`, `Mismatch` and `Unverifiable(reason, pepperKeyId)` for a stored hash the current pipeline cannot verify at all - a pepper key removed after a rotation, an algorithm dropped, maximum parameters lowered, a newer policy version, an unreadable or foreign envelope (`UNVERIFIABLE_REASONS`; every other failure stays a mismatch). The outcome does not depend on the PUK and costs the same one KDF run; `matches` is deprecated and answers `true` only for `Match`. |
| `EmergencyAccessStore`, `InMemoryEmergencyAccessStore`, `FileEmergencyAccessStore`; `EmergencyPukRecord`, `EmergencyAttemptCounter`, `EmergencyAttemptLimit`, `EmergencyAttemptDecision` | The PUK record per tenant (`installPuk` only when none exists, `replacePuk` by compare-and-set; nothing removes a PUK) and the attempt counter per tenant and host (`admitAttempt`, `recordOutcome`; default three attempts per hour, 24 hours lockout after five wrong PUKs in a row; a clock set back keeps the window). The file store keeps both in one owner-only file (`rw-------`, directory `rwx------`) of the application's data directory, so host command and application share them across processes: an exclusive `FileLock` on `<file>.lock` plus a lock per file and JVM, the whole file written to a temporary file and moved into place atomically. A write is durable across an operating-system crash or a power loss (RF13): the temporary file is forced before the move and, on a POSIX file system, the directory after it (a directory the store creates is forced in its parent as well), so once a write returns, a crash cannot bring back a used PUK generation. A file system that cannot replace the file by an atomic move is refused (`UncheckedIOException`, log `emergency/store-not-atomic`, the file unchanged, no plain move as a fallback), so the host command reports `UNAVAILABLE` and issues no link; a directory that cannot be forced fails the write as well. The file then reads back the new content without being known to be durable: the host command hands out a first PUK whose record reads back, but reports such a rotation as `PukUncertain` and issues no link on it. A file that is not a regular file of the process user, grants anything to group or others, exceeds 1 MiB, has another format, an unreadable entry or more than 1 024 counters is refused - and, unlike the bootstrap token file, not replaced, because that would discard the PUK (fail closed). Both stores take a smaller counter bound (`new InMemoryEmergencyAccessStore(max)`, `new FileEmergencyAccessStore(file, max)`); the file store finds the process user with one probe file per store instance. Contract for own stores: `EmergencyAccessStoreContract` in `jCustos-persistence-testkit` (install once, compare-and-set replace with 32 racing threads, the attempt limit under 32 racing attempts, lockout per host and tenant, bound, restart), run against both stores. |
| `EmergencyKeyRevocation`; `EnrolmentLinkRedemption.withEmergencyRevocation` (package `…credential.webauthn.enrolment`) | Redeeming a link of purpose `EMERGENCY` revokes every key of the account (`EmergencyKeyRevocation.over(WebAuthnCredentialStore)`, `removeAllFor`) after the link is consumed, audits `EmergencyAccessRedeemed` (revoked keys, session reference) beside `EnrolmentLinkRedeemed`, and reports `SECURITY_KEYS_RESET` to the change listener (sessions, remember-me, tokens) before a registration is admitted. The role stays withheld until the account holds the two keys of its hardware requirement again (S5c). Every refusal of an emergency link is also audited as `EmergencyAccessRejected` (level Alarm): `LINK_EXPIRED`, `LINK_ALREADY_USED`, `LINK_RETIRED`, `LINK_UNKNOWN`, `MALFORMED`, `PASSWORD_INVALID` (wrong or missing password), `THROTTLED`, `ACCOUNT_REFUSED` and `UNAVAILABLE` (a store, counter, password check, revocation or listener failed, or the redemption is not configured for emergency links). An emergency link is refused as `Unavailable` before it is consumed unless both `withEmergencyRevocation` and `withChangeListener` (usually a `RevokingCredentialChangeListener`) are configured (`redeemsEmergencyLinks()`); a revocation or listener that fails after consumption admits no registration (fail closed). Links of an administrative reset are unchanged. Since 00.87.00 (SC011) `withTenantAudit(Function<TenantId, JCustosAuditService>)` audits every record of a redemption in the audit service of the tenant the link is presented in, and `EmergencyAccessRedeemed` and `EmergencyAccessRejected` carry that tenant in their field `tenant`. |
| `EmergencyAccessService` (`jCustos-admin-cli`, package `eu.jsentinel.jcustos.admin.emergency`) | `setUpPuk(tenant)`: the first PUK, once (`PukAlreadySet` afterwards). `issueEmergencyLink(tenant, host, account, puk)`: format check (`Malformed`, not counted) → attempt counter (`Throttled`) → PUK check like a password (`PukRejected`, `NoPuk`; since 00.87.00 a stored hash the pipeline cannot verify is `PukUnverifiable(reason, pepperKeyId)`, audited as `PUK_UNVERIFIABLE` with a WARN `emergency/puk-unverifiable`, and **not** counted as a wrong PUK, so a rotated pepper key no longer locks the host out for 24 hours - SC003) → the account must exist, hold the administration permission (`DEFAULT_ADMIN_PERMISSION` = `admin:security-keys`, `withAdminPermission`) and a role whose effective rule is a hardware requirement (`NotEligible`; a policy conflict fails closed; the PUK stays valid) → the PUK is replaced by compare-and-set (of concurrent commands with one PUK exactly one goes on) → the link of purpose `EMERGENCY`, issued by no account, 30 minutes (`MAX_LINK_TTL`; `withLinkTtl` accepts only shorter). Should the link store fail after the PUK was replaced, `LinkFailed` carries the new PUK so that it is still shown; should the store fail so that it is unknown whether the PUK was replaced, `PukUncertain` carries the candidate PUK, which the operator keeps beside the old one (exactly one of the two is in effect) - also when the store fails but the replacement reads back, because it is not known to survive a crash (RF13). A set-up whose store fails hands out the PUK when its record reads back, so that no PUK is stored that nobody saw. Every issue (`EmergencyAccessIssued`: selector, expiry, host) and every refusal (`EmergencyAccessRejected`, including `UNAVAILABLE`, `LINK_FAILED` and `PUK_UNCERTAIN` after the PUK matched) is audited - level Alarm, `CRITICAL` on the event bus - and raises the `EmergencyAlarm` of the application (for example a notice to the other administrators). No PUK and no link token in audit, log or `toString()` (`IssuedPuk`, `EmergencyGrant`, `EmergencyPukRecord` mask them). Since 00.87.00 (SC011) every record carries the tenant of the command in its field `tenant` and goes to the audit service of that tenant: `withTenantAudit(Function<TenantId, JCustosAuditService>)` resolves it per record, `withAudit(...)` keeps one service for every tenant; a service that cannot be resolved is logged as `emergency/audit-unresolved` (`AUDIT_UNRESOLVED`) and the alarm is raised all the same. |
| `JCustosAdminCli`, `PukReader`; `PukOutput`, `ConsolePukOutput`, `FilePukOutput`; `EmergencyAccessBackend`, `EmergencyAccessBackendFactory` | The host command (working name `jcustos-admin`, `Main-Class` of the jar): `emergency-puk-setup [--tenant ID] [--puk-output console\|file --puk-file PATH]` and `emergency-enrolment --account NAME [--puk-input terminal|stdin] [...]`. The PUK is read from the terminal without echo, never from the command line: `--puk…` options are refused without echoing the value. Standard input only with `--puk-input stdin` (`PukReader.terminalOrStandardInput()`, the input is then not hidden); without a console the command refuses (`PukReader.terminal()` answers `PukReader.NO_TERMINAL` without reading, exit code 2) - under JDK 26 that is already the case when standard output is redirected (SC005, since 00.87.00). A new PUK is shown once after the `BootstrapTokenOutput` pattern - a console banner with the custody instructions, or an owner-only file created new (never overwritten, no symbolic link followed) whose path alone is printed; the output is checked before anything changes, and a file that cannot be written falls back to the console, because a PUK shown nowhere would be lost. The application registers exactly one `EmergencyAccessBackendFactory` (`ServiceLoader`) that opens its configuration and data store (PUK store, enrolment links, accounts with effective roles and permissions, security-key policy, hashing pipeline, audit service, optional alarm and `enrolmentUrlOf`). Since 00.87.00 (SC011) the command audits through `EmergencyAccessBackend.audit(TenantId)` for the tenant of `--tenant` (default: `audit()`); a multi-tenant application overrides it and returns the audit service, bus bridge or audit chain of the tenant named. Exit codes 0, 2 (usage), 3 (refused), 4 (throttled), 5 (unavailable; with `emergency/link-failed` or `emergency/puk-uncertain` the new or candidate PUK is shown all the same; since 00.87.00 also `emergency/puk-unverifiable`, whose message names the reason and the pepper key). |

**Local only.** No module of the reactor depends on `jCustos-admin-cli` (the BOM lists it); no main
source outside `jCustos-core`, `jCustos-admin-cli` and the test kits issues an `EMERGENCY` link, and
the module opens no port and uses no HTTP or UI framework - `LocalOnlyBoundaryTest` checks all
three on the sources. The command runs with the operating-system account that owns the data store;
the file store refuses files of other users.

**Operation.** A store that only one process may open (an embedded Eclipse Store storage) is opened
by the command while the application is stopped; the link waits for the restart within its 30
minutes. A lost PUK can only be replaced at the level of the data store (operations manual, S13).

Adapted working names: the sketch's `jcustos-admin emergency-enrolment --account <name>` is kept;
the PUK set-up is the command `emergency-puk-setup`. The issuing service lives in
`jCustos-admin-cli`, not in `jCustos-core`, so that no web adapter can reach it; the store, the
format and the hash live in `jCustos-core` for persistence adapters. The concept's 8 × 4 Base32
symbols are kept; 31 of them are random (155 bits) and the last is the check symbol.

**Migration:** `CredentialType` gains `EMERGENCY_PUK` (labels only PUK hashes in the emergency
store; a reader older than 00.86.00 cannot read such envelopes; code that switches over the type
exhaustively has to handle the value). Everything else is new. `FileEmergencyAccessStore` refuses
every write on a file system without atomic moves (RF13); such a data directory has to move to a
local file system that supports them (every common POSIX and Windows file system does).
