<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer\Tests\Support;

use Firebase\JWT\JWT;
use OpenSSLAsymmetricKey;
use RuntimeException;

/**
 * A stand-in for a Keycloak realm: real RSA keys, its JWKS and tokens signed
 * like Keycloak signs them.
 */
final class Realm
{
    public const ISSUER = 'https://keycloak.test/realms/test';

    public const AUDIENCE = 'test-api';

    /** @var array<string, OpenSSLAsymmetricKey> by key ID */
    private array $keys = [];

    public function __construct(string ...$keyIds)
    {
        foreach ($keyIds as $keyId) {
            $this->addKey($keyId);
        }
    }

    public function addKey(string $keyId): void
    {
        $this->keys[$keyId] = self::newKey();
    }

    /** @return array{keys: list<array<string, string>>} */
    public function jwks(): array
    {
        $keys = [];
        foreach ($this->keys as $keyId => $key) {
            $details = openssl_pkey_get_details($key);
            if ($details === false) {
                throw new RuntimeException('Could not read the test key.');
            }
            $keys[] = [
                'kid' => $keyId,
                'kty' => 'RSA',
                'alg' => 'RS256',
                'use' => 'sig',
                'n' => self::base64Url($details['rsa']['n']),
                'e' => self::base64Url($details['rsa']['e']),
            ];
        }

        return ['keys' => $keys];
    }

    /** @param  array<string, mixed>  $claims  replace or, with null, drop default claims */
    public function token(array $claims = [], string $keyId = 'key-1', ?OpenSSLAsymmetricKey $signWith = null): string
    {
        $payload = array_filter([
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
            'sub' => 'user-1',
            'email' => 'gina@example.test',
            'name' => 'Gina Rossi',
            'iat' => time(),
            'exp' => time() + 300,
            ...$claims,
        ], fn (mixed $value): bool => $value !== null);

        return JWT::encode($payload, $signWith ?? $this->keys[$keyId], 'RS256', $keyId);
    }

    public static function newKey(): OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if ($key === false) {
            throw new RuntimeException('Could not create a test key.');
        }

        return $key;
    }

    private static function base64Url(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }
}
