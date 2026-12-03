<?php

require_once __DIR__ . '/access_log.php';

const TOKEN_PULL_CACHE_FILE = '/run/subsieve/token-pulls.json';
const TOKEN_PULL_BATCH_BYTES = 8 * 1024 * 1024;

function read_token_pull_cache(string $path, array $logStat, string $revision): ?array {
    $cache = json_decode((string)@file_get_contents($path), true);
    if (!is_array($cache)
        || ($cache['file'] ?? null) !== [$logStat['dev'], $logStat['ino'], $revision]
        || ($cache['paths'] ?? null) !== subscribe_path_candidates()
        || ($cache['offset'] ?? PHP_INT_MAX) > $logStat['size']
    ) {
        return null;
    }
    return $cache;
}

function token_pull_cache_key(string $token): string {
    return hash('sha256', $token);
}

function write_token_pull_cache(string $path, array $cache): void {
    $encoded = json_encode($cache, JSON_THROW_ON_ERROR);
    $temporary = $path . '.tmp';
    // Keep readers on the previous complete JSON document until the rename.
    if (file_put_contents($temporary, $encoded) !== strlen($encoded)
        || !chmod($temporary, 0644)
        || !rename($temporary, $path)
    ) {
        @unlink($temporary);
        throw new RuntimeException('Could not persist the Token pull cache');
    }
}

function refresh_token_pull_cache(string $logPath, string $cachePath, array $tokens): bool {
    if (!$tokens) return false;

    $revision = access_log_revision($logPath);
    $handle = @fopen($logPath, 'rb');
    if (!$handle) return false;

    try {
        $logStat = fstat($handle);
        $size = $logStat['size'];
        $keys = [];
        foreach ($tokens as $token) {
            $keys[$token] = token_pull_cache_key($token);
        }

        $cache = read_token_pull_cache($cachePath, $logStat, $revision);
        $wanted = array_fill_keys(array_values($keys), ['latest' => null, 'days' => []]);
        if ($cache === null || array_diff_key($wanted, $cache['stats'])) {
            // Newly tracked Tokens need a pass over their existing history.
            $cache = [
                'file' => [$logStat['dev'], $logStat['ino'], $revision],
                'paths' => subscribe_path_candidates(),
                'offset' => 0,
                'complete' => false,
                'stats' => $wanted,
            ];
        } elseif ($cache['complete'] && $cache['offset'] === $size && count($cache['stats']) === count($wanted)) {
            return false;
        }
        $cache['stats'] = array_intersect_key($cache['stats'], $wanted);

        $today = app_today_key();
        foreach ($cache['stats'] as &$stats) {
            foreach (array_keys($stats['days']) as $day) {
                if ($day < $today) unset($stats['days'][$day]);
            }
        }
        unset($stats);

        $offset = $cache['offset'];
        $batchEnd = min($size, $offset + TOKEN_PULL_BATCH_BYTES);
        if (fseek($handle, $offset) !== 0) throw new RuntimeException('Could not seek the access log');
        while ($offset < $batchEnd && ($line = fgets($handle)) !== false) {
            $next = $offset + strlen($line);
            if ($next > $size || !str_ends_with($line, "\n")) break;
            $offset = $next;

            $entry = parse_access_log_line($line);
            if (!$entry) continue;
            $key = $keys[token_from_request($entry['request'])] ?? null;
            if ($key === null) continue;

            $date = log_datetime($line);
            if (!$date) continue;
            $timestamp = $date->getTimestamp();
            $stats = &$cache['stats'][$key];
            if ($stats['latest'] === null || $timestamp > $stats['latest']) {
                $stats['latest'] = $timestamp;
            }
            $day = $date->setTimezone(app_timezone())->format('Y-m-d');
            if ($day >= $today) {
                $stats['days'][$day] = ($stats['days'][$day] ?? 0) + 1;
            }
            unset($stats);
        }

        if (access_log_revision($logPath) !== $revision || fstat($handle)['size'] < $size) return true;

        $more = $offset >= $batchEnd && $offset < $size && $batchEnd < $size;
        $cache['offset'] = $offset;
        $cache['complete'] = !$more;
        write_token_pull_cache($cachePath, $cache);
        return $more;
    } finally {
        fclose($handle);
    }
}
