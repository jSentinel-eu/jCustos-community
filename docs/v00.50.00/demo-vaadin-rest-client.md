# Demo: Vaadin UI gegen REST-Backend

`demo-vaadin-rest-client` zeigt das Zielbild für eine reale Architektur:
ein REST-Server (`demo-rest`) hält die Datenhoheit über Benutzer, Rollen,
Permissions; eine Vaadin-Flow-UI ist reiner Client und benutzt einen
gekapselten Java-Backend-Client für jede HTTP-Interaktion.

> **Verwandte Demos**:
> - [`demo-vaadin.md`](demo-vaadin.md) — dieselbe UI-Idee, aber
>   single-JVM (kein Backend, kein HTTP).
> - [`demo-rest.md`](demo-rest.md) — der gleiche REST-Server, aber
>   ohne UI (CLI-Client statt Browser).
> - [`bootstrap.md`](bootstrap.md) — der Initial-Admin-Setup-
>   Mechanismus, den dieses Demo `/setup` über REST aufruft.

## Architektur-Leitlinien

- **Vaadin-Code sieht keine REST-Aufrufe.** Im gesamten `views/`,
  `security/` Code findest du keinen Import von `java.net.http.*`,
  `URI`, `HttpClient`, JSON-Encoding oder Endpoint-Pfaden. Der
  Vertrag ist `DemoBackendClient`; die HTTP-Implementierung
  (`HttpDemoBackendClient`) ist die einzige Klasse mit Transport-Wissen.
- **REST-Server ist authoritativ.** Mutierende Klicks rufen den Server.
  Der Server liefert `200 / 401 / 403` zurück und hat das letzte Wort.
  Lokale `PermissionGuard`-Checks gegen den gecachten `RemoteUser` sind
  reine UX-Hinweise.
- **Bootstrap geht über REST.** Die Vaadin-`/setup`-Seite ruft
  `POST /api/bootstrap/admin` — sie macht keine eigene Admin-Logik im JVM.

## Voraussetzungen

- JDK 26+
- Maven 3.9.9+
- `demo-rest` und `demo-rest-shared` müssen einmal im lokalen `~/.m2/`
  installiert sein (passiert automatisch bei `mvn install` aus dem
  Projekt-Root).

```bash
# Einmalig: alles bauen + installieren
mvn clean install -DskipTests
```

## Demo starten

Zwei Konsolen — Backend und Frontend laufen als zwei separate Prozesse.

### Konsole 1 — Backend (`demo-rest`)

```bash
mvn -pl :demo-rest exec:java -Djcustos.demo.rest.trusted-proxies=127.0.0.1,::1
```

Die Eigenschaft `jcustos.demo.rest.trusted-proxies` (seit 00.84.30, SB34)
lässt das Backend die Browser-Adresse annehmen, die die Vaadin-Schicht in
`X-Forwarded-For` mitschickt — siehe Abschnitt „Client-Adresse und
Drosselung“. Ohne sie zählt das Backend alle Anmeldungen unter der Adresse
der Vaadin-Schicht und protokolliert beim Start eine Warnung.

Defaults:

- HTTP-Server auf `http://localhost:8080`
- Bootstrap-Modus `TRANSIENT_CONSOLE` — der Token wird **in die Backend-
  Konsole** gedruckt, sobald der Server bootet:

```
============================================================
Initial administrator setup required.

Open the Vaadin setup page or POST to /api/bootstrap/admin
(server on port 8080).

Bootstrap token:
  AAAA-BBBB-CCCC-DDDD-EEEE

This token is single-use and only valid while the system is uninitialized.
============================================================
```

### Konsole 2 — Vaadin-Client (`demo-vaadin-rest-client`)

```bash
mvn -pl :demo-vaadin-rest-client jetty:run
```

- UI auf `http://localhost:9090/`
- Backend-URL default `http://localhost:8080`. Override via:

```bash
mvn -pl :demo-vaadin-rest-client jetty:run -Ddemo.backend.url=http://localhost:9000
```

Oder per Env-Var: `DEMO_BACKEND_URL=http://localhost:9000`.

## Reviewer-Pfad

1. Browser öffnet `http://localhost:9090/`. Da es noch keinen Admin gibt,
   leitet die UI auf `/setup` um.
2. Setup-Form ausfüllen:
   - **Bootstrap token**: aus Backend-Konsole kopieren
   - **Admin username**: `admin`
   - **Password** + Bestätigung
3. Nach „Create administrator" → Erfolg → Forward zu `/login`.
4. Login als `admin` mit dem gerade gesetzten Passwort.
5. Welcome-Screen zeigt die vom Backend gelieferten Rollen + Permissions.
6. Linke Navigation:
   - **Documents** — `BackendOperationCard` mit echten REST-Calls.
     Klick auf „Create document" → 201. Klick auf „Delete document #1"
     → je nach Rolle 204 oder 403.
   - **Permission demo** — Pattern A (UX) vs. Pattern B (lokaler Guard).
     Vergleicht UX-Sichtbarkeit mit der lokalen `PermissionGuard`-Logik
     gegen den gecachten Subject-Snapshot.
   - **Standalone routes** — drei Router-Links zu drei Stilen:
     - `/documents` — `@RequiresPermission("document:read")` (Stil A1)
     - `/admin` — `@RequiresRole("ROLE_ADMIN")` (Stil A2)
     - `/nerd` — `@VisibleForRoles({ADMIN, EDITOR})` (Stil B, projekt-eigen)
7. Logout: Sign-out-Button rechts oben → ruft `POST /api/logout`,
   invalidiert VaadinSession + HTTP-Session, leitet auf `/login`.

## Mit anderen Demo-Usern testen

Demo-User mit festen Passwörtern legt das Backend seit 00.84.00
(JS-SEC-137) nur mit dem Entwicklungsschalter
`-Djcustos.demo.insecure-seed-accounts=true` an — ausschließlich für eine
lokale Wegwerf-Instanz, nie für eine, die andere erreichen. Mit dem
Schalter entstehen `editor/editor` und `viewer/viewer`; startet das Backend
zusätzlich mit `SECURITY_BOOTSTRAP_MODE=DISABLED`, auch `admin/admin`, und
der Setup-Flow entfällt. Ohne den Schalter verweigert der Modus `DISABLED`
den Start, weil dann niemand einen Administrator anlegen könnte.

```bash
# Backend (nur lokal: feste, öffentlich bekannte Passwörter)
mvn -pl :demo-rest exec:java -Dsecurity.bootstrap.mode=DISABLED \
    -Djcustos.demo.insecure-seed-accounts=true \
    -Djcustos.demo.rest.trusted-proxies=127.0.0.1,::1

# Frontend (anderes Terminal)
mvn -pl :demo-vaadin-rest-client jetty:run
```

Browser öffnet `/login` direkt, kein `/setup` erforderlich.

## Client-Adresse und Drosselung (SB34, seit 00.84.30)

Die Vaadin-Schicht ruft das Backend stellvertretend für jeden Browser auf.
Das Backend zählt Anmeldungen je Client-Adresse: Login-Rate-Limit (200 pro
Minute) und Missbrauchserkennung (Sperre ab 120 Versuchen pro Stunde für
30 Minuten, erfolgreiche Anmeldungen eingeschlossen). Bis 00.84.20 kam jede
Anmeldung unter der Adresse der Vaadin-Schicht an; ein anonymer Besucher
sperrte mit 120 falschen Anmeldungen unter wechselnden Benutzernamen alle
Benutzer für 30 Minuten aus, gewöhnlicher Anmeldeverkehr ab 120 Anmeldungen
pro Stunde ebenso.

Ein Backend-for-Frontend muss deshalb drei Dinge leisten:

1. **Adresse weitergeben.** `RestBackedAuthenticationService` ermittelt die
   Browser-Adresse über `VaadinClientAddress` vor dem Backend-Aufruf und
   ruft `DemoBackendClient.login(credentials, clientAddress)` auf; `/setup`
   verwendet `createInitialAdmin(request, clientAddress)`.
   `HttpDemoBackendClient` setzt daraus genau einen Header
   `X-Forwarded-For` — nur für ein IP-Literal (ohne Namensauflösung), nie
   einen vom Browser mitgeschickten Header.
2. **Header nur von der Vaadin-Schicht annehmen.** Das Backend vertraut
   `X-Forwarded-For` nur von den Peers in
   `-Djcustos.demo.rest.trusted-proxies`. Ohne die Eigenschaft gilt kein
   Header (fail-closed). Weil `demo-rest` nur an Loopback bindet, kann mit
   `127.0.0.1,::1` jeder lokale Prozess seine Adresse wählen; außerhalb der
   Demo die Adresse der Vaadin-Schicht eintragen, nie ein Netz.
3. **Selbst je Adresse drosseln.** `DemoPolicyInitListener` setzt über
   `.bruteForce(DemoPolicyInitListener.newLoginAttemptPolicy())` eine
   `InMemoryLoginAttemptPolicy` mit Adresszähler (30 Fehlversuche in
   15 Minuten, Sperre von einer bis 15 Minuten) und höchstens acht
   gleichzeitigen Prüfungen. Ein Browser, der Benutzernamen durchprobiert,
   wird damit in der Vaadin-Schicht nur gebremst, nicht unter der
   Sperrschwelle des Backends gehalten: Der Zähler beginnt nach jeder Sperre
   von vorn, und die Sperren wachsen von einer auf 15 Minuten, sodass eine
   Adresse in der ersten Stunde noch etwa 210 Fehlversuche absetzen kann.
   Erfolgreiche Anmeldungen drosselt die Vaadin-Schicht gar nicht, die
   Missbrauchserkennung des Backends zählt sie dennoch. Den gemeinsamen
   Zähler beseitigt nur Schritt 2. Ohne registrierten `ClientAddressResolver` bestätigt der
   Listener den Verbindungs-Peer (`ClientAddressResolver.remoteAddress()`);
   hinter einem Reverse Proxy stattdessen
   `ClientAddressResolver.trustedProxies(...)` registrieren, sonst teilen
   sich alle Browser die Adresse des Proxys und damit einen Zähler.

Lässt sich die Adresse nicht weitergeben, muss das Backend die
Vaadin-Schicht von adressbezogenen Limits ausnehmen, und die
Vaadin-Schicht setzt diese Limits selbst durch.

**Migrationshinweis für kopierte Demos:** Die Datei
`META-INF/services/eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy`
entfernen (der parameterlose Konstruktor kann keinen Adresszähler tragen),
die Policy über `.bruteForce(...)` setzen und das Backend mit
vertrauenswürdigem Proxy starten. Eigene `DemoBackendClient`-Implementierungen
kompilieren weiter; die neuen Methoden mit Adresse sind Default-Methoden, die
die Adresse verwerfen.

## Kein Urteil ist kein Fehlversuch (SB75, seit 00.85.00)

`HttpDemoBackendClient.login(...)` unterscheidet drei Ergebnisse von
`LoginResult`:

- `Authenticated` — HTTP 200 mit Token;
- `InvalidCredentials` — HTTP 401 (falsches Passwort) und HTTP 400
  (Benutzername oder Passwort fehlt), das einzige Urteil über die Eingabe;
- `Unavailable(retryAfter, reason)` — jede Antwort ohne Urteil: HTTP 429
  (Rate-Limit je Adresse, Missbrauchssperre, bestehende Sperre, belegtes
  Prüf-Gate) und HTTP 503 (abgeworfene Schlüsselableitung) mit ihrem
  `Retry-After` in Sekunden, höchstens eine Stunde
  (`HttpDemoBackendClient.MAX_RETRY_AFTER`); jeder andere 5xx-Status und jeder
  sonstige unerwartete Status; HTTP 200 ohne Token oder mit nicht lesbarem
  Rumpf; ein nicht erreichbares Backend, eine Zeitüberschreitung und eine
  Unterbrechung (das Interrupt-Flag bleibt gesetzt).

`RestBackedAuthenticationService.checkCredentials(...)` liefert `false` nur für
`InvalidCredentials` und wirft für `Unavailable` genau
`CredentialVerificationUnavailableException`. Die Bibliotheks-`LoginView` gibt
den reservierten Versuch dann zurück, zählt nichts und schreibt kein
`LoginFailed`; `MyLoginView` zeigt „Sign-in is temporarily unavailable, please
try again in a moment.“ (`reactOnVerificationUnavailable()`) und bei belegtem
eigenem Prüf-Gate die Wartezeit (`reactOnCredentialCheckDeferred(Duration)`).
Bis 00.84.x zählte jede dieser Antworten als falsches Passwort: Nach fünf
Versuchen während eines Ausfalls oder einer Drosselung des Backends war der
Benutzername in der Vaadin-Schicht gesperrt, auch nachdem das Backend wieder
antwortete.

**Migrationshinweis für kopierte Demos:** `LoginResult.TransportError` entfällt;
alle Fälle, die es abdeckte, sind jetzt `LoginResult.Unavailable`. Ein
eigener `AuthenticationService` muss 401/400 von 429/5xx/Transportfehlern
unterscheiden und für Letztere `CredentialVerificationUnavailableException`
werfen; die Exception weder im `AuthenticationService` noch in der Login-Ansicht
fangen oder in eine andere Exception verpacken, denn `LoginView` zählt jede
andere Exception als Fehlversuch.

## Was die Demo zeigt

| Schicht | Mechanismus | Datei |
|---|---|---|
| Auth (HTTP) | `RestBackedAuthenticationService` ruft `backend.login(...)`, cached Token + RemoteUser; ohne Urteil des Backends `CredentialVerificationUnavailableException` statt `false` (SB75) | `security/RestBackedAuthenticationService.java`, `backend/LoginResult.java` |
| Authorization-Snapshot | `RestBackedAuthorizationService` liefert Rollen + Permissions aus dem RemoteUser | `security/RestBackedAuthorizationService.java` |
| Revalidierung (SB76) | `BackendSnapshotRevalidator` fragt vor Navigationen höchstens alle 30 s `GET /api/me` ab, ersetzt geänderte Rollen, beendet die Sitzung bei `401`, verweigert die Navigation bei nicht erreichbarem Backend; `confirmCurrent()` leistet dasselbe vor Aktionen innerhalb einer geöffneten Ansicht | `security/BackendSnapshotRevalidator.java`, `views/standalone/AuditView.java`, `views/standalone/ResourcePolicyDemoView.java`, `views/components/PermissionDemoCard.java` |
| Sitzungsende bei `401` (SB76) | `BackendSessionGuard` beendet die Vaadin-Sitzung und leitet zur Login-Ansicht | `security/BackendSessionGuard.java` |
| View-Schutz Stil A1 | `@RequiresPermission` auf der Route | `views/standalone/DocumentsView.java` |
| View-Schutz Stil A2 | `@RequiresRole` auf der Route | `views/standalone/AdminStatusView.java` |
| View-Schutz Stil B | Projekt-eigene `@VisibleForRoles` + `ProjectRoleAccessEvaluator` | `views/standalone/NerdView.java`, `security/VisibleForRoles.java`, `security/ProjectRoleAccessEvaluator.java` |
| UX-Adaption | `PermissionGuard.hasPermission` gegen den gecachten Subject | `views/components/PermissionDemoCard.java` |
| Server-authoritativer Klick | echte REST-Calls über den `DemoBackendClient` | `views/components/BackendOperationCard.java` |
| Bootstrap-via-REST | `/setup` ruft `backend.createInitialAdmin(...)` | `views/SetupView.java` |
| Logout | `VaadinLogoutService` + vorgeschalteter `backend.logout(token)` | `views/MainView.java` |

## Konfiguration — vollständig

| Sysprop | Env | Default |
|---|---|---|
| `demo.backend.url` | `DEMO_BACKEND_URL` | `http://localhost:8080` |
| `demo.backend.connect-timeout` | `DEMO_BACKEND_CONNECT_TIMEOUT` | `PT5S` |
| `demo.backend.request-timeout` | `DEMO_BACKEND_REQUEST_TIMEOUT` | `PT10S` |
| `demo.backend.revalidate-interval` | `DEMO_BACKEND_REVALIDATE_INTERVAL` | `PT30S` (`PT0S`: bei jeder Navigation) |

Backend-seitig (gilt für `demo-rest`, nicht für den Client):

| Sysprop | Env | Default |
|---|---|---|
| `security.bootstrap.mode` | `SECURITY_BOOTSTRAP_MODE` | `TRANSIENT_CONSOLE` |
| `security.bootstrap.token.file` | `SECURITY_BOOTSTRAP_TOKEN_FILE` | `./data/bootstrap.token` |
| `security.bootstrap.token.ttl` | `SECURITY_BOOTSTRAP_TOKEN_TTL` | `PT24H` |
| `jcustos.demo.insecure-seed-accounts` | — | `false` (Demo-User mit festen Passwörtern, nur lokal) |
| `jcustos.demo.rest.trusted-proxies` | — | leer: kein `X-Forwarded-For` wird angenommen; für den gekoppelten Demo-Verbund `127.0.0.1,::1` (SB34) |

## Bekannte Limitierungen

- Kein Token-Refresh — bei `401` endet die Vaadin-Sitzung, und der User muss
  sich neu anmelden (seit V00.85.00, SB76).
- Kein Audit-Event für Login/Logout/Access-Denied (siehe Konzept V00.60 § 2).
- UI-Tests nur für den Widerrufspfad (SB76) und die Anmeldung ohne Urteil des Backends
  (SB75): `BackendRevocationBrowserlessTest` und `BackendRevalidationThrottleBrowserlessTest`
  laufen als Browserless-Tests gegen ein echtes `demo-rest` auf Loopback,
  `BackendWithoutVerdictLoginBrowserlessTest` gegen einen JDK-`HttpServer`, der 429, 503 oder
  gar nicht antwortet; die übrigen Ansichten haben keine UI-Tests.
- `RemoteUser` ist ein Cache begrenzter Frische (seit V00.85.00, SB76): Vor
  einer Navigation zu einer nicht öffentlichen Route bestätigt die Vaadin-Schicht
  ihn beim Backend, sobald er älter als `demo.backend.revalidate-interval`
  (30 s) ist. Klicks innerhalb einer geöffneten Ansicht navigieren nicht. Ruft
  ein Klick das Backend auf, prüft das Backend selbst, und eine `401` beendet die
  Sitzung. Entscheidet die Vaadin-Schicht einen Klick selbst (Aktualisieren und
  Filter der Audit-Ansicht, „Try edit“ der Ressourcen-Policy-Demo, lokaler Guard
  der Berechtigungs-Demo), bestätigt sie den Benutzer vorher über
  `BackendSnapshotRevalidator.confirmCurrent()` mit derselben Drosselung.
- Innerhalb des Intervalls entscheidet die Vaadin-Schicht weiterhin mit dem
  zuletzt bestätigten Stand; ein Widerruf wirkt dort spätestens nach
  `demo.backend.revalidate-interval`. `PT0S` schließt dieses Fenster auf Kosten
  eines Backend-Aufrufs je Navigation und Aktion.
