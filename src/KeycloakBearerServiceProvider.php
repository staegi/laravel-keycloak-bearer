<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\ServiceProvider;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Staegi\KeycloakBearer\Contracts\ClaimsValidator;
use Staegi\KeycloakBearer\Contracts\UserFactory;

/**
 * Registers the auth driver "keycloak-bearer". Use it for a guard in
 * config/auth.php:
 *
 *     'api' => ['driver' => 'keycloak-bearer'],
 */
final class KeycloakBearerServiceProvider extends ServiceProvider
{
    public const DRIVER = 'keycloak-bearer';

    private const CONFIG = 'keycloak-bearer';

    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/keycloak-bearer.php', self::CONFIG);

        $this->app->singleton(RealmKeys::class, function (Application $app): RealmKeys {
            $config = $app->make(Config::class);

            return new RealmKeys(
                http: $app->make(Http::class),
                cache: $app->make(CacheFactory::class)->store(self::optionalString($config, 'cache_store')),
                realmUrl: self::requiredString($config, 'realm_url'),
                cacheSeconds: self::integer($config, 'jwks_cache_seconds'),
                refreshLockSeconds: self::integer($config, 'jwks_refresh_lock_seconds'),
                timeoutSeconds: self::integer($config, 'http_timeout_seconds'),
            );
        });

        $this->app->singleton(ServiceAccountToken::class, function (Application $app): ServiceAccountToken {
            $config = $app->make(Config::class);

            return new ServiceAccountToken(
                http: $app->make(Http::class),
                cache: $app->make(CacheFactory::class)->store(self::optionalString($config, 'cache_store')),
                realmUrl: self::requiredString($config, 'realm_url'),
                clientId: self::requiredString($config, 'client_id'),
                clientSecret: self::requiredString($config, 'client_secret'),
                timeoutSeconds: self::integer($config, 'http_timeout_seconds'),
            );
        });

        $this->app->singleton(TokenVerifier::class, function (Application $app): TokenVerifier {
            $config = $app->make(Config::class);

            return new TokenVerifier(
                keys: $app->make(RealmKeys::class),
                users: self::instanceOf($app, $config->get(self::CONFIG.'.user_factory'), UserFactory::class),
                issuer: self::requiredString($config, 'issuer'),
                audience: self::requiredString($config, 'audience'),
                leewaySeconds: self::integer($config, 'leeway_seconds'),
                claimsValidators: array_map(
                    fn (mixed $class): ClaimsValidator => self::instanceOf($app, $class, ClaimsValidator::class),
                    array_values((array) $config->get(self::CONFIG.'.claims_validators', [])),
                ),
            );
        });
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/keycloak-bearer.php' => $this->app->configPath('keycloak-bearer.php'),
        ], 'keycloak-bearer-config');

        Auth::viaRequest(self::DRIVER, function (Request $request): ?Authenticatable {
            $token = $request->bearerToken();
            if ($token === null) {
                return null;
            }

            try {
                return $this->app->make(TokenVerifier::class)->verify($token);
            } catch (InvalidTokenException $e) {
                // An invalid token is the caller's problem, not an error of this
                // application; the reason helps when a client is misconfigured.
                $this->app->make(LoggerInterface::class)->info('Rejected Keycloak token.', ['reason' => $e->getMessage()]);

                return null;
            }
        });
    }

    private static function requiredString(Config $config, string $key): string
    {
        $value = $config->get(self::CONFIG.'.'.$key);
        if (! is_string($value) || $value === '') {
            throw new RuntimeException('Missing configuration '.self::CONFIG.".{$key} (see config/keycloak-bearer.php).");
        }

        return $value;
    }

    private static function optionalString(Config $config, string $key): ?string
    {
        $value = $config->get(self::CONFIG.'.'.$key);

        return is_string($value) && $value !== '' ? $value : null;
    }

    private static function integer(Config $config, string $key): int
    {
        $value = $config->get(self::CONFIG.'.'.$key);
        if (! is_int($value)) {
            throw new RuntimeException('Configuration '.self::CONFIG.".{$key} must be an integer.");
        }

        return $value;
    }

    /**
     * @template T of object
     *
     * @param  class-string<T>  $contract
     * @return T
     */
    private static function instanceOf(Application $app, mixed $class, string $contract): object
    {
        $instance = is_string($class) ? $app->make($class) : null;
        if (! $instance instanceof $contract) {
            throw new RuntimeException('Configured class '.(is_string($class) ? $class : gettype($class))." must implement {$contract}.");
        }

        return $instance;
    }
}
