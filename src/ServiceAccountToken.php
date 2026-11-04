<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer;

use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Http\Client\Factory as Http;
use Illuminate\Http\Client\RequestException;
use RuntimeException;

/**
 * An access token of the application's own Keycloak client (client credentials
 * grant), for calls to other services when no user is involved, e.g. in queue
 * jobs. Cached until shortly before it expires.
 */
final readonly class ServiceAccountToken
{
    private const TOKEN_PATH = '/protocol/openid-connect/token';

    /** Renew the token this many seconds before it expires. */
    private const EXPIRY_MARGIN_SECONDS = 30;

    public function __construct(
        private Http $http,
        private Cache $cache,
        private string $realmUrl,
        private string $clientId,
        private string $clientSecret,
        private int $timeoutSeconds,
    ) {}

    /** @throws RequestException when Keycloak refuses the client or cannot be reached */
    public function get(): string
    {
        $cacheKey = 'keycloak-bearer:'.sha1($this->realmUrl.'|'.$this->clientId).':service-token';

        $cached = $this->cache->get($cacheKey);
        if (is_string($cached) && $cached !== '') {
            return $cached;
        }

        $response = $this->http
            ->timeout($this->timeoutSeconds)
            ->asForm()
            ->acceptJson()
            ->post(rtrim($this->realmUrl, '/').self::TOKEN_PATH, [
                'grant_type' => 'client_credentials',
                'client_id' => $this->clientId,
                'client_secret' => $this->clientSecret,
            ])
            ->throw();

        $token = $response->json('access_token');
        $expiresIn = $response->json('expires_in');
        if (! is_string($token) || $token === '' || ! is_int($expiresIn)) {
            throw new RuntimeException('Keycloak answered the client credentials grant without a token.');
        }

        $this->cache->put($cacheKey, $token, max(1, $expiresIn - self::EXPIRY_MARGIN_SECONDS));

        return $token;
    }
}
