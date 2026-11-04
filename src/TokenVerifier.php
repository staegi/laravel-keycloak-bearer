<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer;

use DomainException;
use Firebase\JWT\JWT;
use Illuminate\Contracts\Auth\Authenticatable;
use InvalidArgumentException;
use Staegi\KeycloakBearer\Contracts\ClaimsValidator;
use Staegi\KeycloakBearer\Contracts\UserFactory;
use UnexpectedValueException;

/**
 * Verifies a Keycloak access token locally: signature against the realm's keys,
 * expiry, issuer and audience, then the application's own claim checks. No
 * request goes to Keycloak per token, only the keys are fetched (and cached).
 */
final readonly class TokenVerifier
{
    /** @param  list<ClaimsValidator>  $claimsValidators */
    public function __construct(
        private RealmKeys $keys,
        private UserFactory $users,
        private string $issuer,
        private string $audience,
        private int $leewaySeconds,
        private array $claimsValidators = [],
    ) {}

    /** @throws InvalidTokenException */
    public function verify(string $token): Authenticatable
    {
        $claims = $this->decode($token);

        if (($claims->iss ?? null) !== $this->issuer) {
            throw new InvalidTokenException('Token was issued by another realm.');
        }

        $audiences = (array) ($claims->aud ?? []);
        if (! in_array($this->audience, $audiences, true)) {
            throw new InvalidTokenException('Token is not meant for this application.');
        }

        foreach ($this->claimsValidators as $validator) {
            $validator->validate($claims);
        }

        return $this->users->fromClaims($claims);
    }

    /** @throws InvalidTokenException */
    private function decode(string $token): object
    {
        $key = $this->keys->find($this->keyId($token));

        // php-jwt reads the leeway from a static property; set it right before use.
        JWT::$leeway = $this->leewaySeconds;

        try {
            return JWT::decode($token, $key);
        } catch (UnexpectedValueException|DomainException|InvalidArgumentException $e) {
            throw new InvalidTokenException($e->getMessage(), previous: $e);
        }
    }

    /** @throws InvalidTokenException */
    private function keyId(string $token): string
    {
        $segments = explode('.', $token);
        if (count($segments) !== 3) {
            throw new InvalidTokenException('Token is not a JWT.');
        }

        try {
            $header = JWT::jsonDecode(JWT::urlsafeB64Decode($segments[0]));
        } catch (DomainException|InvalidArgumentException $e) {
            throw new InvalidTokenException('Token header is unreadable.', previous: $e);
        }

        if (! is_object($header) || ! is_string($header->kid ?? null)) {
            throw new InvalidTokenException('Token header has no key ID.');
        }

        return $header->kid;
    }
}
