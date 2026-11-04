<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Staegi\KeycloakBearer\InvalidTokenException;

/** Turns the verified claims of a token into the authenticated user. */
interface UserFactory
{
    /** @throws InvalidTokenException when the claims do not describe a user */
    public function fromClaims(object $claims): Authenticatable;
}
