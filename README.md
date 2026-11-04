# Keycloak bearer guard for Laravel

An auth guard for APIs that accept access tokens from [Keycloak](https://www.keycloak.org).
Tokens are verified locally against the realm's public keys (JWKS), so no request
goes to Keycloak per API call and key rotations in Keycloak just work.

- Signature (RS256 and the other algorithms Keycloak publishes), expiry with
  leeway, issuer and audience are checked.
- The keys are fetched from the realm and cached. A token with an unknown key ID
  (usually right after a key rotation) reloads them, at most once per minute, so
  forged key IDs cannot flood Keycloak.
- Your own checks on the claims plug in as classes, e.g. "the token lists this
  tenant".
- The authenticated user comes from the token: no database row needed. Roles of
  the realm and of clients are one call away.

Requires PHP 8.3 and Laravel 12 or 13, the versions that still receive security
fixes. Composer blocks Laravel 10 and 11 for open security advisories.

## Installation

```sh
composer require staegi/laravel-keycloak-bearer
```

Add a guard with the driver `keycloak-bearer` in `config/auth.php`:

```php
'guards' => [
    'api' => [
        'driver' => 'keycloak-bearer',
    ],
],
```

Configure the realm in `.env`:

```dotenv
KEYCLOAK_ISSUER=https://id.example.com/realms/acme
KEYCLOAK_AUDIENCE=orders-api
# Only if the application reaches Keycloak under another address (Docker, VPC):
KEYCLOAK_REALM_URL=http://keycloak:8080/realms/acme
```

`KEYCLOAK_AUDIENCE` must appear in the token's `aud` claim. In Keycloak, add an
*Audience* mapper to the client that requests the token (Included Custom
Audience = `orders-api`, Add to access token = on).

Protect routes as usual:

```php
Route::middleware('auth:api')->get('/orders', ListOrders::class);
```

## The user

```php
use Staegi\KeycloakBearer\KeycloakUser;

$user = KeycloakUser::of($request);   // throws AuthenticationException without a user

$user->id;                            // "sub" claim
$user->email;                         // or null
$user->name;                          // or null
$user->claim('preferred_username');
$user->hasRealmRole('admin');
$user->hasClientRole('orders-api', 'orders:write');
```

To use your own user class, implement `Staegi\KeycloakBearer\Contracts\UserFactory`
and set it as `user_factory` in the published config.

## Own claim checks

Implement `Staegi\KeycloakBearer\Contracts\ClaimsValidator` and throw an
`InvalidTokenException` when the claims do not fit. The check runs after
signature, expiry, issuer and audience:

```php
final class TenantClaimsValidator implements ClaimsValidator
{
    public function __construct(private readonly string $tenant) {}

    public function validate(object $claims): void
    {
        if (! in_array($this->tenant, (array) ($claims->tenants ?? []), true)) {
            throw new InvalidTokenException('Token is not valid for this tenant.');
        }
    }
}
```

```php
// config/keycloak-bearer.php
'claims_validators' => [TenantClaimsValidator::class],
```

Validators are resolved from the container, so constructor arguments can be
bound in a service provider.

## Calling other services without a user

Queue jobs and scheduled tasks have no user token. Give the application its own
confidential client in Keycloak (Client authentication on, Service account roles
on, plus the audience mapper of the receiving API) and ask for its token:

```dotenv
KEYCLOAK_CLIENT_ID=orders-service
KEYCLOAK_CLIENT_SECRET=…
```

```php
use Staegi\KeycloakBearer\ServiceAccountToken;

Http::withToken(app(ServiceAccountToken::class)->get())->get($url);
```

The token is cached until shortly before it expires.

## Configuration

Publish the config file to change more than the environment variables:

```sh
php artisan vendor:publish --tag=keycloak-bearer-config
```

| Key | Environment | Default |
|---|---|---|
| `issuer` | `KEYCLOAK_ISSUER` | required |
| `audience` | `KEYCLOAK_AUDIENCE` | required |
| `realm_url` | `KEYCLOAK_REALM_URL` | the issuer |
| `jwks_cache_seconds` | `KEYCLOAK_JWKS_CACHE_SECONDS` | 3600 |
| `jwks_refresh_lock_seconds` | `KEYCLOAK_JWKS_REFRESH_LOCK_SECONDS` | 60 |
| `http_timeout_seconds` | `KEYCLOAK_HTTP_TIMEOUT_SECONDS` | 5 |
| `leeway_seconds` | `KEYCLOAK_LEEWAY_SECONDS` | 30 |
| `cache_store` | `KEYCLOAK_CACHE_STORE` | default store |
| `client_id` | `KEYCLOAK_CLIENT_ID` | only for `ServiceAccountToken` |
| `client_secret` | `KEYCLOAK_CLIENT_SECRET` | only for `ServiceAccountToken` |
| `claims_validators` | | `[]` |
| `user_factory` | | `KeycloakUserFactory` |

## Behaviour on errors

- An invalid token (bad signature, expired, wrong issuer or audience, failed
  claim check) authenticates nobody: the route answers 401. The reason is logged
  at level `info`, which helps with misconfigured clients.
- If Keycloak cannot be reached while the keys are needed, the request fails
  with the HTTP client's exception (a 500), because that is a server problem,
  not a bad token.

## License

MIT, see [LICENSE](LICENSE).
