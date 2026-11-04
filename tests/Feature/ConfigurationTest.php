<?php

declare(strict_types=1);

use Staegi\KeycloakBearer\ServiceAccountToken;
use Staegi\KeycloakBearer\TokenVerifier;

it('names a missing setting', function (string $setting, string $service) {
    config(["keycloak-bearer.{$setting}" => null]);

    app($service);
})->throws(RuntimeException::class, 'Missing configuration keycloak-bearer.')->with([
    ['issuer', TokenVerifier::class],
    ['audience', TokenVerifier::class],
    ['realm_url', TokenVerifier::class],
    ['client_id', ServiceAccountToken::class],
    ['client_secret', ServiceAccountToken::class],
]);

it('needs whole numbers for durations', function () {
    config(['keycloak-bearer.leeway_seconds' => '30']);

    app(TokenVerifier::class);
})->throws(RuntimeException::class, 'leeway_seconds must be an integer');

it('needs a user factory and claim checks that implement the contracts', function (string $setting, mixed $value, string $contract) {
    config(["keycloak-bearer.{$setting}" => $value]);

    expect(fn () => app(TokenVerifier::class))->toThrow(RuntimeException::class, "must implement Staegi\\KeycloakBearer\\Contracts\\{$contract}");
})->with([
    ['user_factory', stdClass::class, 'UserFactory'],
    ['user_factory', null, 'UserFactory'],
    ['claims_validators', [stdClass::class], 'ClaimsValidator'],
]);
