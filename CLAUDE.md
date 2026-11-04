# laravel-keycloak-bearer: Coding Guidelines

Open-Source-Paket (MIT, github.com/staegi) für Laravel-APIs, die Keycloak-Tokens
annehmen. Es läuft in ganz unterschiedlichen Projekten: deshalb nichts
Projektspezifisches im Code, sondern alles über die Konfiguration oder die
Contracts (`ClaimsValidator`, `UserFactory`).

## Paketregeln

- Unterstützt PHP ab 8.3 und die Laravel-Versionen mit Sicherheitsupdates, derzeit
  12 und 13 (Composer sperrt 10 und 11 wegen offener Lücken). Endet die
  Unterstützung einer Version, fliegt sie mit einer neuen Hauptversion raus.
  Kein Sprachmittel und keine Laravel-API, die eine dieser Versionen nicht
  kennt. Die Pipeline prüft jede.
- So wenige Abhängigkeiten wie möglich: Laravel-Bordmittel (HTTP-Client, Cache,
  Log) statt weiterer Pakete.
- Klassen lesen keine Config selbst; der `KeycloakBearerServiceProvider` liest sie
  einmal, prüft sie und reicht Werte per Konstruktor herein.
- Öffentliche API (Klassen, Config-Schlüssel, Treibername) folgt Semantic
  Versioning: Bruch nur mit neuer Hauptversion und Eintrag im README.
- README und Code auf Englisch; das README ist die Doku für Fremde.

## Prüfen

```sh
vendor/bin/pint --test
vendor/bin/phpstan analyse
composer audit
vendor/bin/pest --coverage --min=80
```

Tests: `tests/Support/Realm.php` erzeugt echte RSA-Schlüssel, die JWKS und signierte
Tokens; Keycloak antwortet per `Http::fake()`. Der Guard wird über eine Route
getestet, jeder Request mit frischem Guard (`me()` in `GuardTest`), sonst merkt
sich der Guard den Nutzer des vorigen Requests.
