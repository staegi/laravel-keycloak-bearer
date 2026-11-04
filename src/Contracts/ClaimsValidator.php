<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer\Contracts;

use Staegi\KeycloakBearer\InvalidTokenException;

/**
 * An application-specific check on a token whose signature, expiry, issuer and
 * audience are already verified, e.g. "the token lists this tenant".
 */
interface ClaimsValidator
{
    /** @throws InvalidTokenException when the claims are not acceptable */
    public function validate(object $claims): void;
}
