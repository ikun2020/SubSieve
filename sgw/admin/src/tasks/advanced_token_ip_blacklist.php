<?php
error_reporting(E_ALL);
ini_set('display_errors', '0');

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require_once dirname(__DIR__) . '/config.php';

const ADVANCED_TOKEN_IP_BLACKLIST_MAX_LINES = 50000;
const ADVANCED_TOKEN_IP_BLACKLIST_MAX_BYTES = 33554432;
const ADVANCED_TOKEN_IP_BLACKLIST_LOCK = '/tmp/subsieve_advanced_token_ip_blacklist.lock';

$lock = @fopen(ADVANCED_TOKEN_IP_BLACKLIST_LOCK, 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit(0);
}

$result = advanced_token_ip_blacklist_run();
if ($result['error'] !== '') {
    fwrite(STDERR, '[advanced-token-ip-blacklist] error=' . $result['error'] . PHP_EOL);
}
if ($result['added_count'] > 0) {
    echo '[advanced-token-ip-blacklist] added=' . $result['added_count']
        . ' reload=' . ($result['reloaded'] ? '1' : '0') . PHP_EOL;
}

flock($lock, LOCK_UN);
fclose($lock);

function advanced_token_ip_blacklist_run(): array {
    $tokenEntries = read_token_blacklist_entries();
    $advancedTokens = [];
    foreach ($tokenEntries as $entry) {
        if (empty($entry['advanced'])) continue;
        $token = (string)$entry['token'];
        if (!token_blacklist_value_is_safe($token)) continue;
        $advancedTokens[$token] = advanced_token_ip_blacklist_cutoff_ts((string)($entry['advanced_at'] ?? ''));
    }

    if (!$advancedTokens) {
        return ['added_count' => 0, 'reloaded' => false, 'error' => ''];
    }

    $whitelistIndex = advanced_token_ip_blacklist_build_cidr_index(advanced_token_ip_blacklist_read_whitelist_cidrs());
    $manualEntries = read_ip_blacklist_entries();
    $existingBlockedCidrs = [];
    foreach ($manualEntries as $entry) {
        $existingBlockedCidrs[] = $entry['ip'];
    }
    foreach (advanced_token_ip_blacklist_read_cloud_cidrs() as $cidr) {
        $existingBlockedCidrs[] = $cidr;
    }
    $existingBlockedIndex = advanced_token_ip_blacklist_build_cidr_index($existingBlockedCidrs);

    $whitelistHitCache = [];
    $blockedHitCache = [];
    $ipTokenHits = [];

    foreach (advanced_token_ip_blacklist_recent_log_lines(LOG_FILE, ADVANCED_TOKEN_IP_BLACKLIST_MAX_LINES) as $line) {
        $parsed = parse_access_log_line($line);
        if (!$parsed) continue;

        $status = $parsed['status'];
        if ($status !== 200 && $status !== 403) continue;

        $request = $parsed['request'];
        if (!is_subscribe_request($request)) continue;

        $tok = token_from_request($request);
        if ($tok === '' || !array_key_exists($tok, $advancedTokens)) continue;

        $dt = log_datetime($line);
        if ($dt) {
            $cutoffTs = $advancedTokens[$tok];
            if ($cutoffTs !== null && $dt->setTimezone(app_timezone())->getTimestamp() < $cutoffTs) {
                continue;
            }
        }

        $ip = normalize_ip_cidr((string)$parsed['ip']);
        if ($ip === null || str_contains($ip, '/')) continue;

        if (!isset($whitelistHitCache[$ip])) {
            $whitelistHitCache[$ip] = advanced_token_ip_blacklist_ip_in_cidr_index($ip, $whitelistIndex);
        }
        if ($whitelistHitCache[$ip]) continue;

        if (!isset($blockedHitCache[$ip])) {
            $blockedHitCache[$ip] = advanced_token_ip_blacklist_ip_in_cidr_index($ip, $existingBlockedIndex);
        }
        if ($blockedHitCache[$ip]) continue;

        $ipTokenHits[$ip][$tok] = true;
    }

    if (!$ipTokenHits) {
        return ['added_count' => 0, 'reloaded' => false, 'error' => ''];
    }

    $updatedEntries = $manualEntries;
    foreach ($ipTokenHits as $ip => $tokenSet) {
        $tokens = array_keys($tokenSet);
        $updatedEntries[] = [
            'ip' => $ip,
            'comment' => advanced_token_ip_blacklist_comment($tokens),
            'added_at' => date('Y-m-d H:i'),
        ];
    }

    if (!write_ip_blacklist_files($updatedEntries)) {
        return ['added_count' => 0, 'reloaded' => false, 'error' => 'write_failed'];
    }

    return [
        'added_count' => count($ipTokenHits),
        'reloaded' => nginx_reload(),
        'error' => '',
    ];
}

function advanced_token_ip_blacklist_cutoff_ts(string $value): ?int {
    $value = trim($value);
    if ($value === '') return null;

    $dt = DateTimeImmutable::createFromFormat('!Y-m-d H:i', $value, app_timezone());
    if (!$dt) {
        try {
            $dt = new DateTimeImmutable($value, app_timezone());
        } catch (Throwable $e) {
            return null;
        }
    }
    return $dt->getTimestamp();
}

function advanced_token_ip_blacklist_comment(array $tokens): string {
    $masks = [];
    foreach (array_slice($tokens, 0, 3) as $token) {
        $masks[] = advanced_token_ip_blacklist_mask_token((string)$token);
    }
    $suffix = $masks ? '：' . implode(',', $masks) : '';
    return safe_comment('高级Token拉取自动拉黑' . $suffix);
}

function advanced_token_ip_blacklist_mask_token(string $token): string {
    if (strlen($token) <= 12) return $token;
    return substr($token, 0, 8) . '...' . substr($token, -4);
}

function advanced_token_ip_blacklist_recent_log_lines(string $path, int $maxRows): array {
    if (!file_exists($path) || $maxRows <= 0) return [];

    $handle = fopen($path, 'rb');
    if (!$handle) return [];

    clearstatcache(true, $path);
    $position = filesize($path);
    if ($position === false || $position <= 0) {
        fclose($handle);
        return [];
    }

    $chunkSize = 65536;
    $readBytes = 0;
    $buffer = '';
    $lines = [];

    while ($position > 0 && count($lines) <= $maxRows && $readBytes < ADVANCED_TOKEN_IP_BLACKLIST_MAX_BYTES) {
        $readSize = min($chunkSize, $position, ADVANCED_TOKEN_IP_BLACKLIST_MAX_BYTES - $readBytes);
        if ($readSize <= 0) break;
        $position -= $readSize;
        $readBytes += $readSize;
        if (fseek($handle, $position) !== 0) break;

        $chunk = fread($handle, $readSize);
        if ($chunk === false) break;

        $buffer = $chunk . $buffer;
        $parts = explode("\n", $buffer);
        $buffer = array_shift($parts);
        $lines = array_merge($parts, $lines);
    }
    fclose($handle);

    if ($buffer !== '') {
        array_unshift($lines, $buffer);
    }

    $lines = array_values(array_filter(array_map(static fn($line) => rtrim($line, "\r"), $lines), static fn($line) => $line !== ''));
    if (count($lines) > $maxRows) {
        $lines = array_slice($lines, -$maxRows);
    }
    return $lines;
}

function advanced_token_ip_blacklist_read_whitelist_cidrs(): array {
    $cidrs = [];
    if (!file_exists(WHITELIST_IPS)) return $cidrs;

    foreach (file(WHITELIST_IPS, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#')) continue;
        $value = normalize_ip_cidr((string)strtok($line, " \t#"));
        if ($value !== null) $cidrs[] = $value;
    }
    return array_values(array_unique($cidrs));
}

function advanced_token_ip_blacklist_read_cloud_cidrs(): array {
    $cidrs = [];
    if (!file_exists(CLOUD_GEO_CONF)) return $cidrs;

    foreach (file(CLOUD_GEO_CONF, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        $line = trim($line);
        if (preg_match('/^([0-9a-fA-F:.\/]+)\s+1;$/', $line, $m)) {
            $value = normalize_ip_cidr($m[1]);
            if ($value !== null) $cidrs[] = $value;
        }
    }
    return array_values(array_unique($cidrs));
}

function advanced_token_ip_blacklist_build_cidr_index(array $cidrs): array {
    $index = [
        'v4_exact' => [],
        'v6_exact' => [],
        'v4_prefix' => [],
        'v6_prefix' => [],
    ];

    foreach ($cidrs as $cidr) {
        $cidr = normalize_ip_cidr((string)$cidr);
        if ($cidr === null) continue;

        $parts = explode('/', $cidr, 2);
        $bin = inet_pton($parts[0]);
        if ($bin === false) continue;

        $isV4 = strlen($bin) === 4;
        $maxPrefix = $isV4 ? 32 : 128;
        if (count($parts) === 1) {
            $index[$isV4 ? 'v4_exact' : 'v6_exact'][bin2hex($bin)] = true;
            continue;
        }

        $prefix = (int)$parts[1];
        if ($prefix < 0 || $prefix > $maxPrefix) continue;
        $bucket = $isV4 ? 'v4_prefix' : 'v6_prefix';
        $index[$bucket][$prefix][advanced_token_ip_blacklist_masked_prefix_hex($bin, $prefix)] = true;
    }

    krsort($index['v4_prefix']);
    krsort($index['v6_prefix']);
    return $index;
}

function advanced_token_ip_blacklist_ip_in_cidr_index(string $ip, array $index): bool {
    $ip = normalize_ip_cidr($ip);
    if ($ip === null || str_contains($ip, '/')) return false;

    $bin = inet_pton($ip);
    if ($bin === false) return false;

    $isV4 = strlen($bin) === 4;
    if (isset($index[$isV4 ? 'v4_exact' : 'v6_exact'][bin2hex($bin)])) {
        return true;
    }

    foreach ($index[$isV4 ? 'v4_prefix' : 'v6_prefix'] as $prefix => $keys) {
        if (isset($keys[advanced_token_ip_blacklist_masked_prefix_hex($bin, (int)$prefix)])) {
            return true;
        }
    }
    return false;
}

function advanced_token_ip_blacklist_masked_prefix_hex(string $bin, int $prefix): string {
    $fullBytes = intdiv($prefix, 8);
    $remainingBits = $prefix % 8;
    $out = $fullBytes > 0 ? substr($bin, 0, $fullBytes) : '';

    if ($remainingBits > 0) {
        $mask = (0xFF << (8 - $remainingBits)) & 0xFF;
        $out .= chr(ord($bin[$fullBytes]) & $mask);
    }
    return bin2hex($out);
}