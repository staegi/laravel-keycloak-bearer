<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Facades\Http;
use Staegi\KeycloakBearer\ServiceAccountToken;
use Staegi\KeycloakBearer\Tests\TestCase;

it('gets a token with the client credentials and keeps it until shortly before expiry', function () {
    Http::fake([TestCase::TOKEN_URL => Http::sequence()
        ->push(['access_token' => 'token-1', 'expires_in' => 300])
        ->push(['access_token' => 'token-2', 'expires_in' => 300])]);
    $tokens = app(ServiceAccountToken::class);

    expect($tokens->get())->toBe('token-1')->and($tokens->get())->toBe('token-1');
    Http::assertSent(fn (Request $request): bool => $request['grant_type'] === 'client_credentials'
        && $request['client_id'] === 'test-service'
        && $request['client_secret'] === 'client-secret');

    // Cached for 300 - 30 seconds.
    $this->travel(269)->seconds();
    expect($tokens->get())->toBe('token-1');
    $this->travel(2)->seconds();
    expect($tokens->get())->toBe('token-2');
});

it('fails when Keycloak refuses the client', function () {
    Http::fake([TestCase::TOKEN_URL => Http::response(['error' => 'unauthorized_client'], 401)]);

    app(ServiceAccountToken::class)->get();
})->throws(RequestException::class);

it('fails when Keycloak answers without a token', function (array $answer) {
    Http::fake([TestCase::TOKEN_URL => Http::response($answer)]);

    app(ServiceAccountToken::class)->get();
})->throws(RuntimeException::class, 'without a token')->with([
    'no token' => [['expires_in' => 300]],
    'empty token' => [['access_token' => '', 'expires_in' => 300]],
    'no expiry' => [['access_token' => 'token-1']],
]);
