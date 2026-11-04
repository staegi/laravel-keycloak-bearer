<?php

declare(strict_types=1);

namespace Staegi\KeycloakBearer\Tests;

use Illuminate\Support\Facades\Http;
use Orchestra\Testbench\TestCase as Orchestra;
use Staegi\KeycloakBearer\KeycloakBearerServiceProvider;
use Staegi\KeycloakBearer\Tests\Support\Realm;

abstract class TestCase extends Orchestra
{
    public const CERTS_URL = Realm::ISSUER.'/protocol/openid-connect/certs';

    public const TOKEN_URL = Realm::ISSUER.'/protocol/openid-connect/token';

    protected function setUp(): void
    {
        parent::setUp();

        // Keycloak is faked per test; nothing reaches a real server.
        Http::preventStrayRequests();
    }

    protected function getPackageProviders($app): array
    {
        return [KeycloakBearerServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('cache.default', 'array');
        $app['config']->set('auth.guards.api', ['driver' => KeycloakBearerServiceProvider::DRIVER]);
        $app['config']->set('keycloak-bearer.issuer', Realm::ISSUER);
        $app['config']->set('keycloak-bearer.realm_url', Realm::ISSUER);
        $app['config']->set('keycloak-bearer.audience', Realm::AUDIENCE);
        $app['config']->set('keycloak-bearer.client_id', 'test-service');
        $app['config']->set('keycloak-bearer.client_secret', 'client-secret');
    }
}
