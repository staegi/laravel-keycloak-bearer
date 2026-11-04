<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Staegi\KeycloakBearer\Tests\Support\Realm;
use Staegi\KeycloakBearer\Tests\TestCase;

uses(TestCase::class)->in('Feature');

/** The realm answers its JWKS; returns it to sign tokens. */
function fakeRealm(string ...$keyIds): Realm
{
    $realm = new Realm(...($keyIds === [] ? ['key-1'] : $keyIds));
    Http::fake([TestCase::CERTS_URL => fn () => Http::response($realm->jwks())]);

    return $realm;
}
