<?php

declare(strict_types=1);

use Staegi\KeycloakBearer\KeycloakUserFactory;

return [

    // Must match the "iss" claim exactly: the realm URL as the token's issuer
    // saw it, e.g. https://id.example.com/realms/acme.
    'issuer' => env('KEYCLOAK_ISSUER'),

    // Where this application reaches the realm to fetch its keys. Only needed
    // when it differs from the issuer, e.g. inside Docker or a private network.
    'realm_url' => env('KEYCLOAK_REALM_URL', env('KEYCLOAK_ISSUER')),

    // The token's "aud" claim must contain this value. Add it in Keycloak with an
    // audience mapper on the client that requests the token.
    'audience' => env('KEYCLOAK_AUDIENCE'),

    // How long the realm's public keys are cached.
    'jwks_cache_seconds' => (int) env('KEYCLOAK_JWKS_CACHE_SECONDS', 3600),

    // A token with an unknown key ID (usually after a key rotation) reloads the
    // keys at most this often, so forged key IDs cannot flood Keycloak.
    'jwks_refresh_lock_seconds' => (int) env('KEYCLOAK_JWKS_REFRESH_LOCK_SECONDS', 60),

    // Timeout for fetching the keys.
    'http_timeout_seconds' => (int) env('KEYCLOAK_HTTP_TIMEOUT_SECONDS', 5),

    // The application's own confidential client with a service account, for
    // calls to other services without a user (ServiceAccountToken). Optional.
    'client_id' => env('KEYCLOAK_CLIENT_ID'),
    'client_secret' => env('KEYCLOAK_CLIENT_SECRET'),

    // Tolerated clock difference between Keycloak and this application.
    'leeway_seconds' => (int) env('KEYCLOAK_LEEWAY_SECONDS', 30),

    // Cache store for the keys; null uses the default store.
    'cache_store' => env('KEYCLOAK_CACHE_STORE'),

    // Extra checks on the verified claims, e.g. a tenant claim. Each class
    // implements Staegi\KeycloakBearer\Contracts\ClaimsValidator.
    'claims_validators' => [],

    // Turns the verified claims into the authenticated user. Implements
    // Staegi\KeycloakBearer\Contracts\UserFactory.
    'user_factory' => KeycloakUserFactory::class,

];
