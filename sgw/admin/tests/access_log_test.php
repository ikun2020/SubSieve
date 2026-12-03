<?php

require_once dirname(__DIR__) . '/src/config.php';
require_once dirname(__DIR__) . '/src/token_pull_cache.php';

function expect_same(mixed $expected, mixed $actual, string $message): void {
    if ($expected !== $actual) {
        throw new RuntimeException($message);
    }
}

$log = tempnam(sys_get_temp_dir(), 'subsieve-log-');
$cacheFile = tempnam(sys_get_temp_dir(), 'subsieve-cache-');
if ($log === false || $cacheFile === false) throw new RuntimeException('Cannot create test fixtures');

try {
    $getTail = static function () use ($log): array {
        $handle = fopen($log, 'rb');
        try {
            return iterator_to_array(access_log_tail($handle, fstat($handle)['size']), false);
        } finally {
            fclose($handle);
        }
    };

    $crossBlock = str_repeat('a', 100000);
    file_put_contents($log, "first\n{$crossBlock}\n\nlast");
    expect_same(['last', $crossBlock, 'first'], $getTail(), 'Reverse reader lost a line at a block boundary');
    file_put_contents($log, str_repeat('x', ACCESS_LOG_SCAN_BYTES) . "\nrecent\n");
    expect_same(['recent'], $getTail(), 'Reverse reader returned a partial line at the byte limit');

    $today = new DateTimeImmutable('today', app_timezone());
    $now = $today->modify('+12 hours');
    $yesterday = $now->modify('-1 day');
    $tomorrow = $now->modify('+1 day');
    $makeLog = static function (DateTimeImmutable $timestamp, string $target, int $status): string {
        return '192.0.2.1 [' . $timestamp->format('d/M/Y:H:i:s O')
            . "] \"example.test\" \"GET {$target} HTTP/2.0\" {$status} 0 \"Test\"\n";
    };
    $readStats = static function (string $token) use ($log, $cacheFile): array {
        clearstatcache(true, $log);
        $state = read_token_pull_cache($cacheFile, stat($log), access_log_revision($log));
        return $state['stats'][token_pull_cache_key($token)];
    };

    $path = '/s/blocked';
    $legacyPath = '/api/v1/client/subscribe?token=blocked';
    $other = $makeLog($yesterday, '/s/ordinary', 200);
    file_put_contents(
        $log,
        $makeLog($now, $path, 403)
            . str_repeat($other, intdiv(TOKEN_PULL_BATCH_BYTES, strlen($other)) + 1)
            . $makeLog($yesterday, $legacyPath, 403)
            . $makeLog($now->modify('+1 minute')->setTimezone(new DateTimeZone('UTC')), $legacyPath, 429)
            . $makeLog($tomorrow, $path, 403)
    );
    access_log_mark_rewritten($log);
    expect_same(true, refresh_token_pull_cache($log, $cacheFile, ['blocked']), 'Backfill exceeded one batch');
    expect_same(false, refresh_token_pull_cache($log, $cacheFile, ['blocked']), 'Backfill did not finish');
    expect_same([
        'latest' => $tomorrow->getTimestamp(),
        'days' => [$today->format('Y-m-d') => 2, $tomorrow->format('Y-m-d') => 1],
    ], $readStats('blocked'), 'Stats lost status codes, legacy paths, dates or timezones');

    file_put_contents($log, $makeLog($now, $path, 403), FILE_APPEND);
    expect_same(false, refresh_token_pull_cache($log, $cacheFile, ['blocked']), 'Append triggered a full rebuild');
    expect_same(3, $readStats('blocked')['days'][$today->format('Y-m-d')], 'Append double-counted history');

    expect_same(true, refresh_token_pull_cache($log, $cacheFile, ['blocked', 'ordinary']), 'New Token skipped history');
    expect_same(false, refresh_token_pull_cache($log, $cacheFile, ['blocked', 'ordinary']), 'New Token backfill did not finish');
    expect_same($yesterday->getTimestamp(), $readStats('ordinary')['latest'], 'New Token lost its last historical pull');

    $beforeRewrite = stat($log);
    // Rewrite the same inode and length, as an import can do.
    file_put_contents($log, str_repeat("\n", $beforeRewrite['size'] - strlen($other)) . $other);
    access_log_mark_rewritten($log);
    expect_same(null, read_token_pull_cache($cacheFile, stat($log), access_log_revision($log)), 'Rewritten log kept stale statistics');
    file_put_contents($log, '');
    access_log_mark_rewritten($log);
    expect_same(false, refresh_token_pull_cache($log, $cacheFile, ['blocked']), 'Empty log did not finish');
    expect_same(['latest' => null, 'days' => []], $readStats('blocked'), 'Cleared log kept pulls');

    echo "Access log and Token pull cache tests passed\n";
} finally {
    unlink($log);
    if (is_file($log . '.revision')) unlink($log . '.revision');
    unlink($cacheFile);
}
