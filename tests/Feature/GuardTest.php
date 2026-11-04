<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Staegi\KeycloakBearer\Contracts\ClaimsValidator;
use Staegi\KeycloakBearer\InvalidTokenException;
use Staegi\KeycloakBearer\KeycloakUser;
use Staegi\KeycloakBearer\Tests\Support\Realm;
use Staegi\KeycloakBearer\Tests\TestCase;

/** A request of its own, as in production: the guard has not seen a user yet. */
function me(?string $token): TestResponse
{
    app('auth')->forgetGuards();

    return $token === null ? test()->getJson('/me') : test()->withToken($token)->getJson('/me');
}

beforeEach(function () {
    Route::middleware('auth:api')->get('/me', fn (Request $request): array => [
        'id' => KeycloakUser::of($request)->id,
        'email' => KeycloakUser::of($request)->email,
        'name' => KeycloakUser::of($request)->name,
    ]);
});

it('lets a valid token through as the user it describes', function () {
    $realm = fakeRealm();

    me($realm->token())
        ->assertOk()
        ->assertExactJson(['id' => 'user-1', 'email' => 'gina@example.test', 'name' => 'Gina Rossi']);
});

it('accepts the audience among several', function () {
    $realm = fakeRealm();

    me($realm->token(['aud' => ['account', Realm::AUDIENCE]]))->assertOk();
});

it('refuses tokens that are not valid here and logs why', function (Closure $token, string $reason) {
    $realm = fakeRealm();
    Log::spy();

    me($token($realm))->assertUnauthorized();

    Log::shouldHaveReceived('info')->once()->withArgs(fn (string $text, array $context): bool => $text === 'Rejected Keycloak token.'
        && str_contains($context['reason'], $reason));
})->with([
    'expired' => [fn (Realm $realm) => $realm->token(['exp' => time() - 60]), 'Expired'],
    'other realm' => [fn (Realm $realm) => $realm->token(['iss' => 'https://keycloak.test/realms/other']), 'another realm'],
    'no issuer' => [fn (Realm $realm) => $realm->token(['iss' => null]), 'another realm'],
    'other audience' => [fn (Realm $realm) => $realm->token(['aud' => 'other-api']), 'not meant'],
    'no audience' => [fn (Realm $realm) => $realm->token(['aud' => null]), 'not meant'],
    'no subject' => [fn (Realm $realm) => $realm->token(['sub' => null]), 'no subject'],
    'forged signature' => [fn (Realm $realm) => $realm->token(signWith: Realm::newKey()), 'Signature verification failed'],
    'unknown key' => [fn (Realm $realm) => (new Realm('key-9'))->token(keyId: 'key-9'), 'unknown key'],
    'not a JWT' => [fn () => 'not-a-token', 'not a JWT'],
    'unreadable header' => [fn () => '%%%.e30.sig', 'unreadable'],
    'no key ID' => [fn () => JWT::urlsafeB64Encode('{"alg":"RS256"}').'.e30.sig', 'no key ID'],
    'symmetric algorithm' => [fn (Realm $realm) => JWT::encode(['iss' => Realm::ISSUER, 'aud' => Realm::AUDIENCE, 'sub' => 'x', 'exp' => time() + 60], str_repeat('s', 32), 'HS256', 'key-1'), 'Incorrect key'],
]);

it('allows a little clock skew, but not more', function () {
    $realm = fakeRealm();
    config(['keycloak-bearer.leeway_seconds' => 30]);

    me($realm->token(['exp' => time() - 10]))->assertOk();
    me($realm->token(['exp' => time() - 40]))->assertUnauthorized();
});

it('answers 401 without a token, without asking Keycloak', function () {
    fakeRealm();

    me(null)->assertUnauthorized();
    Http::assertNothingSent();
});

it('loads the keys once and keeps them', function () {
    $realm = fakeRealm();

    me($realm->token())->assertOk();
    me($realm->token())->assertOk();

    Http::assertSentCount(1);
});

it('loads the keys again when Keycloak rotated them', function () {
    $realm = fakeRealm('key-1');
    me($realm->token())->assertOk();

    $realm->addKey('key-2');
    me($realm->token(keyId: 'key-2'))->assertOk();

    Http::assertSentCount(2);
});

it('does not let unknown key IDs hammer Keycloak', function () {
    $realm = fakeRealm();
    $stranger = new Realm('key-9');

    foreach (range(1, 3) as $attempt) {
        me($stranger->token(keyId: 'key-9'))->assertUnauthorized();
    }

    // The first load, then one reload for the unknown key; the lock holds the rest.
    Http::assertSentCount(2);
});

it('ignores keys that are not for signing', function () {
    $realm = new Realm('key-1', 'key-2');
    $jwks = $realm->jwks();
    $jwks['keys'][1]['use'] = 'enc';
    Http::fake([TestCase::CERTS_URL => Http::response($jwks)]);

    me($realm->token())->assertOk();
    me($realm->token(keyId: 'key-2'))->assertUnauthorized();
});

it('treats an unreachable Keycloak as a server error, not as a bad token', function () {
    $realm = new Realm('key-1');
    Http::fake([TestCase::CERTS_URL => Http::response('down', 503)]);

    me($realm->token())->assertServerError();
});

it('runs the application\'s own claim checks', function () {
    $realm = fakeRealm();
    app()->bind('tenant-check', fn () => new class implements ClaimsValidator
    {
        public function validate(object $claims): void
        {
            if (($claims->tenant ?? null) !== 'acme') {
                throw new InvalidTokenException('Token is for another tenant.');
            }
        }
    });
    config(['keycloak-bearer.claims_validators' => ['tenant-check']]);

    me($realm->token(['tenant' => 'acme']))->assertOk();
    me($realm->token(['tenant' => 'other']))->assertUnauthorized();
});
