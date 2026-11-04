<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer;

use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Http\Client\RequestException;

/**
 * The public keys that sign the realm's tokens (JWKS), cached. Keycloak rotates
 * them; an unknown key ID loads the set again, but not more often than the
 * refresh lock allows.
 */
final readonly class RealmKeys
{
    /** Keycloak marks the keys that sign tokens with this "use" value. */
    private const SIGNING_KEY_USE = 'sig';

    private const CERTS_PATH = '/protocol/openid-connect/certs';

    public function __construct(
        private Http $http,
        private Cache $cache,
        private string $realmUrl,
        private int $cacheSeconds,
        private int $refreshLockSeconds,
        private int $timeoutSeconds,
    ) {}

    /**
     * @throws InvalidTokenException when no key with this ID exists, even after reloading
     * @throws RequestException when Keycloak cannot be reached: a server problem, not a bad token
     */
    public function find(string $keyId): Key
    {
        $keys = $this->signingKeys(refresh: false);

        if (! isset($keys[$keyId]) && $this->cache->add($this->cacheKey('refresh-lock'), true, $this->refreshLockSeconds)) {
            $keys = $this->signingKeys(refresh: true);
        }

        return $keys[$keyId] ?? throw new InvalidTokenException('Token was signed with an unknown key.');
    }

    /** @return array<string, Key> */
    private function signingKeys(bool $refresh): array
    {
        $cacheKey = $this->cacheKey('jwks');

        $jwks = $refresh ? null : $this->cache->get($cacheKey);
        if (! is_array($jwks)) {
            $jwks = $this->fetch();
            $this->cache->put($cacheKey, $jwks, $this->cacheSeconds);
        }

        return JWK::parseKeySet($jwks);
    }

    /** @return array{keys: list<array<string, mixed>>} */
    private function fetch(): array
    {
        $keys = $this->http
            ->timeout($this->timeoutSeconds)
            ->acceptJson()
            ->get(rtrim($this->realmUrl, '/').self::CERTS_PATH)
            ->throw()
            ->json('keys');

        $signingKeys = array_values(array_filter(
            is_array($keys) ? $keys : [],
            fn (mixed $key): bool => is_array($key) && ($key['use'] ?? null) === self::SIGNING_KEY_USE,
        ));

        /** @var list<array<string, mixed>> $signingKeys */
        return ['keys' => $signingKeys];
    }

    /** One realm, one set of cache entries, even with several realms in one cache. */
    private function cacheKey(string $name): string
    {
        return 'keycloak-bearer:'.sha1($this->realmUrl).':'.$name;
    }
}
