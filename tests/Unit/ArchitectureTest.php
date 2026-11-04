<?php

declare(strict_types=1);

// The ruleset's baseline as tests: a rule that only lives in CLAUDE.md is
// forgotten, a red test is not.

arch('debugging statements are not used')
    ->expect(['dd', 'dump', 'var_dump', 'ray', 'print_r'])
    ->not
    ->toBeUsed();

arch('env() is only called in config files')
    ->expect('Staegi\KeycloakBearer')
    ->not
    ->toUse('env');

arch('the config() helper is not used, configuration is passed in')
    ->expect('Staegi\KeycloakBearer')
    ->not
    ->toUse('config');

arch('every class declares strict types')
    ->expect('Staegi\KeycloakBearer')
    ->toUseStrictTypes();
