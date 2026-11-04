<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer;

use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use LogicException;

/**
 * The caller as described by a verified access token. The user lives in
 * Keycloak, so there is no database row, password or remember token behind it.
 */
final readonly class KeycloakUser implements Authenticatable
{
    /** @param  array<string, mixed>  $claims  all claims of the token */
    public function __construct(
        public string $id,
        public ?string $email,
        public ?string $name,
        public array $claims,
    ) {}

    /** The authenticated caller of a route behind this guard. */
    public static function of(Request $request): self
    {
        // The resolver, not user(): static analysis would assume the app's own
        // user model behind user(), which a token guard never returns.
        $user = ($request->getUserResolver())();

        return $user instanceof self ? $user : throw new AuthenticationException;
    }

    public function claim(string $name): mixed
    {
        return $this->claims[$name] ?? null;
    }

    /** A role of the realm (claim realm_access.roles). */
    public function hasRealmRole(string $role): bool
    {
        $access = $this->claim('realm_access');

        return in_array($role, self::roles($access), true);
    }

    /** A role of one client (claim resource_access.{client}.roles). */
    public function hasClientRole(string $client, string $role): bool
    {
        $access = $this->claim('resource_access');
        $clientAccess = is_object($access) ? ($access->{$client} ?? null) : null;

        return in_array($role, self::roles($clientAccess), true);
    }

    public function getAuthIdentifierName(): string
    {
        return 'id';
    }

    public function getAuthIdentifier(): string
    {
        return $this->id;
    }

    public function getAuthPasswordName(): string
    {
        throw new LogicException('Keycloak users have no password in this application.');
    }

    public function getAuthPassword(): string
    {
        throw new LogicException('Keycloak users have no password in this application.');
    }

    public function getRememberToken(): string
    {
        throw new LogicException('Keycloak users have no remember token.');
    }

    public function setRememberToken($value): void
    {
        throw new LogicException('Keycloak users have no remember token.');
    }

    public function getRememberTokenName(): string
    {
        throw new LogicException('Keycloak users have no remember token.');
    }

    /** @return list<string> */
    private static function roles(mixed $access): array
    {
        $roles = is_object($access) ? ($access->roles ?? null) : null;

        return is_array($roles) ? array_values(array_filter($roles, is_string(...))) : [];
    }
}
