<?php

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require_once dirname(__DIR__) . '/config.php';
require_once dirname(__DIR__) . '/token_pull_cache.php';

$lock = fopen(TOKEN_PULL_CACHE_FILE . '.lock', 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(1);

try {
    $tokens = array_column(read_token_blacklist_entries(), 'token');
    exit(refresh_token_pull_cache(LOG_FILE, TOKEN_PULL_CACHE_FILE, $tokens) ? 75 : 0);
} catch (Throwable $error) {
    fwrite(STDERR, '[token-pull-cache] ' . $error->getMessage() . PHP_EOL);
    exit(1);
}
