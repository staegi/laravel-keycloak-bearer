<?php

declare(strict_types=1);

use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Staegi\KeycloakBearer\InvalidTokenException;
use Staegi\KeycloakBearer\KeycloakUser;
use Staegi\KeycloakBearer\KeycloakUserFactory;

function userFrom(array $claims): KeycloakUser
{
    return (new KeycloakUserFactory)->fromClaims(json_decode((string) json_encode($claims)));
}

it('takes subject, email, name and all claims from the token', function () {
    $user = userFrom(['sub' => 'user-1', 'email' => 'gina@example.test', 'name' => 'Gina', 'locale' => 'de']);

    expect([$user->id, $user->email, $user->name, $user->getAuthIdentifier(), $user->getAuthIdentifierName()])
        ->toBe(['user-1', 'gina@example.test', 'Gina', 'user-1', 'id'])
        ->and($user->claim('locale'))->toBe('de')
        ->and($user->claim('missing'))->toBeNull();
});

it('leaves out email and name that are missing or no text', function () {
    $user = userFrom(['sub' => 'service-account', 'email' => 42]);

    expect([$user->email, $user->name])->toBe([null, null]);
});

it('needs a subject', function (array $claims) {
    userFrom($claims);
})->throws(InvalidTokenException::class, 'no subject')->with([
    'missing' => [['email' => 'x@example.test']],
    'empty' => [['sub' => '']],
    'no text' => [['sub' => 7]],
]);

it('knows realm and client roles', function () {
    $user = userFrom([
        'sub' => 'user-1',
        'realm_access' => ['roles' => ['editor', 3]],
        'resource_access' => ['web-portal' => ['roles' => ['admin']]],
    ]);

    expect($user->hasRealmRole('editor'))->toBeTrue()
        ->and($user->hasRealmRole('admin'))->toBeFalse()
        ->and($user->hasClientRole('web-portal', 'admin'))->toBeTrue()
        ->and($user->hasClientRole('mobile-app', 'admin'))->toBeFalse()
        ->and(userFrom(['sub' => 'x'])->hasRealmRole('editor'))->toBeFalse();
});

it('has no password or remember token', function (string $method) {
    $user = userFrom(['sub' => 'user-1']);

    $method === 'setRememberToken' ? $user->setRememberToken('x') : $user->{$method}();
})->throws(LogicException::class)->with([
    'getAuthPassword', 'getAuthPasswordName', 'getRememberToken', 'setRememberToken', 'getRememberTokenName',
]);

it('is the caller of a request only behind the guard', function () {
    $request = Request::create('/');
    $user = userFrom(['sub' => 'user-1']);

    expect(fn () => KeycloakUser::of($request))->toThrow(AuthenticationException::class);
    $request->setUserResolver(fn () => $user);
    expect(KeycloakUser::of($request))->toBe($user);
});
