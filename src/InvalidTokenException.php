<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer;

use RuntimeException;

/** The token is malformed, expired, forged or meant for someone else. */
final class InvalidTokenException extends RuntimeException {}
