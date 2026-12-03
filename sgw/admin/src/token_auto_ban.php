<?php

const TOKEN_AUTO_BAN_THRESHOLD = 2;

function lock_token_blacklist() {
    $lock = @fopen(TOKEN_BLACKLIST_JSON . '.lock', 'c');
    if (!$lock) return null;
    if (flock($lock, LOCK_EX)) return $lock;
    fclose($lock);
    return null;
}

function read_token_release_times(): ?array {
    $path = TOKEN_BLACKLIST_JSON . '.releases';
    clearstatcache(true, $path);
    if (!file_exists($path)) return [];
    $contents = file_get_contents($path);
    $times = $contents === false ? null : json_decode($contents, true);
    return is_array($times) ? $times : null;
}

// Both record and enforce releases while holding the same blacklist lock.
function record_token_release(string $token): bool {
    $times = read_token_release_times();
    if ($times === null) return false;
    $times[hash('sha256', $token)] = time();
    $json = json_encode($times);
    if ($json === false) return false;

    $path = TOKEN_BLACKLIST_JSON . '.releases';
    $temporary = tempnam(dirname($path), '.token-release-');
    if ($temporary === false) return false;

    if (file_put_contents($temporary, $json) === strlen($json) && rename($temporary, $path)) {
        return true;
    }
    @unlink($temporary);
    return false;
}

function note_token_blacklisted_ip_attempt(array &$attempts, string $token, string $ip, string $line): void {
    $timestamp = log_datetime($line)?->getTimestamp() ?? 0;
    $attempts[$token][$ip] = max($attempts[$token][$ip] ?? 0, $timestamp);
}

function auto_ban_tokens(array $attempts): array {
    $candidates = array_filter($attempts, fn($ips) => count($ips) >= TOKEN_AUTO_BAN_THRESHOLD);
    $result = ['tokens' => [], 'reloaded' => false, 'error' => ''];
    if (!$candidates) return $result;

    $lock = lock_token_blacklist();
    if (!$lock) {
        $result['error'] = 'lock_failed';
        return $result;
    }

    try {
        $releaseTimes = read_token_release_times();
        if ($releaseTimes === null) {
            $result['error'] = 'release_read_failed';
            return $result;
        }

        $entries = read_token_blacklist_entries();
        $existing = array_fill_keys(array_column($entries, 'token'), true);
        $added = [];
        foreach ($candidates as $token => $ips) {
            $token = (string)$token;
            if (isset($existing[$token]) || !token_blacklist_value_is_safe($token)) continue;

            $releasedAt = $releaseTimes[hash('sha256', $token)] ?? null;
            if ($releasedAt !== null) {
                // Log timestamps have one-second precision. Exclude the release second.
                $ips = array_filter($ips, fn($timestamp) => $timestamp > $releasedAt);
                if (count($ips) < TOKEN_AUTO_BAN_THRESHOLD) continue;
            }

            $entries[] = [
                'token' => $token,
                'comment' => '自动拉黑：2 个黑名单 IP 访问',
                'added_at' => date('Y-m-d H:i'),
            ];
            $added[] = $token;
        }

        if ($added) {
            if (write_token_blacklist_files($entries)) {
                $result['tokens'] = $added;
                $result['reloaded'] = nginx_reload();
            } else {
                $result['error'] = 'write_failed';
            }
        }
        return $result;
    } finally {
        fclose($lock);
    }
}
