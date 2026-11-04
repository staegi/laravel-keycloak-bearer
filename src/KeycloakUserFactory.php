<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer;

use Staegi\KeycloakBearer\Contracts\UserFactory;

/** Default user: subject, email and name from the standard claims. */
final class KeycloakUserFactory implements UserFactory
{
    public function fromClaims(object $claims): KeycloakUser
    {
        $subject = $claims->sub ?? null;
        if (! is_string($subject) || $subject === '') {
            throw new InvalidTokenException('Token has no subject.');
        }

        $allClaims = [];
        foreach (get_object_vars($claims) as $claim => $value) {
            if (is_string($claim)) {
                $allClaims[$claim] = $value;
            }
        }

        $email = $claims->email ?? null;
        $name = $claims->name ?? null;

        return new KeycloakUser(
            id: $subject,
            email: is_string($email) ? $email : null,
            name: is_string($name) ? $name : null,
            claims: $allClaims,
        );
    }
}
