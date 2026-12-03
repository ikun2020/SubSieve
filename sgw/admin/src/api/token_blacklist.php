<?php
require_once __DIR__ . '/_auth.php';
require_once dirname(__DIR__) . '/token_pull_cache.php';
require_once dirname(__DIR__) . '/token_auto_ban.php';

$method = $_SERVER['REQUEST_METHOD'];

// GET — 列出黑名单 Token，并读取后台准备的拉取统计
if ($method === 'GET') {
    $entries = read_token_blacklist();
    if (empty($entries)) {
        json_out(['ok' => true, 'entries' => []]);
    }

    $logStat = @stat(LOG_FILE);
    $cache = $logStat ? read_token_pull_cache(TOKEN_PULL_CACHE_FILE, $logStat, access_log_revision(LOG_FILE)) : null;
    $todayKey = app_today_key();
    $logEmpty = ($logStat['size'] ?? null) === 0;
    $result = array_map(function ($e) use ($cache, $todayKey, $logEmpty) {
        $stats = !empty($cache['complete']) ? ($cache['stats'][token_pull_cache_key($e['token'])] ?? null) : null;
        $latest = $stats['latest'] ?? null;
        $e['stats_ready'] = $logEmpty || $stats !== null;
        $e['today_total'] = $e['stats_ready'] ? ($stats['days'][$todayKey] ?? 0) : null;
        $e['last_pull_at'] = $latest === null ? '' : date('Y-m-d H:i:s', $latest);
        return $e;
    }, $entries);

    json_out(['ok' => true, 'entries' => $result]);
}

if (in_array($method, ['POST', 'PATCH', 'DELETE'], true)) {
    $writeLock = lock_token_blacklist();
    if (!$writeLock) json_err('无法锁定 Token 黑名单，请稍后重试', 500);
}

// POST — 添加 Token 黑名单
if ($method === 'POST') {
    $body    = json_decode(file_get_contents('php://input'), true) ?? [];
    $token   = trim($body['token'] ?? '');
    $comment = trim($body['comment'] ?? '');

    if (!$token) json_err('请输入 Token');
    if (!token_blacklist_value_is_safe($token)) json_err('Token contains invalid characters');

    $entries = read_token_blacklist();
    foreach ($entries as $e) {
        if ($e['token'] === $token) json_err('该 Token 已在黑名单中');
    }

    $entries[] = [
        'token' => $token,
        'comment' => $comment,
        'added_at' => date('Y-m-d H:i'),
        'advanced' => false,
        'advanced_at' => '',
    ];
    if (!write_token_blacklist($entries)) json_err('写入失败，请检查文件权限');
    $reload = nginx_reload();
    json_out(['ok' => true, 'nginx_reloaded' => $reload]);
}

// PATCH — 更新备注 / 批量设置高级黑名单
if ($method === 'PATCH') {
    $body = json_decode(file_get_contents('php://input'), true) ?? [];
    $action = trim((string)($body['action'] ?? ''));

    if ($action === 'set_advanced') {
        $tokens = $body['tokens'] ?? [];
        if (!is_array($tokens)) json_err('tokens 参数不合法');

        $targetSet = [];
        foreach ($tokens as $rawToken) {
            $token = trim((string)$rawToken);
            if ($token === '') continue;
            if (!token_blacklist_value_is_safe($token)) json_err('Token contains invalid characters');
            $targetSet[$token] = true;
        }
        if (!$targetSet) json_err('请先勾选 Token');

        $advanced = !empty($body['advanced']);
        $entries = read_token_blacklist();
        $updated = 0;
        $now = date('Y-m-d H:i');
        foreach ($entries as &$e) {
            if (!isset($targetSet[$e['token']])) continue;
            $e['advanced'] = $advanced;
            $e['advanced_at'] = $advanced ? ($e['advanced_at'] ?: $now) : '';
            $updated++;
        }
        unset($e);

        if ($updated <= 0) json_err('未找到选中的 Token');
        if (!write_token_blacklist($entries)) json_err('写入失败，请检查文件权限');
        json_out(['ok' => true, 'updated' => $updated]);
    }

    $token   = trim($body['token'] ?? '');
    $comment = trim($body['comment'] ?? '');

    if (!$token) json_err('缺少 token 参数');
    if (!token_blacklist_value_is_safe($token)) json_err('Token contains invalid characters');

    $entries = read_token_blacklist();
    $found   = false;
    foreach ($entries as &$e) {
        if ($e['token'] === $token) { $e['comment'] = $comment; $found = true; break; }
    }
    unset($e);

    if (!$found) json_err('未找到该Token');
    if (!write_token_blacklist($entries)) json_err('写入失败，请检查文件权限');
    json_out(['ok' => true]);
}
// DELETE — 移除 Token 黑名单
if ($method === 'DELETE') {
    $body  = json_decode(file_get_contents('php://input'), true) ?? [];
    $token = trim($body['token'] ?? '');

    if (!$token) json_err('缺少 token 参数');
    if (!token_blacklist_value_is_safe($token)) json_err('Token contains invalid characters');

    $currentEntries = read_token_blacklist();
    $entries = array_values(array_filter($currentEntries, fn($e) => $e['token'] !== $token));
    if (count($entries) === count($currentEntries)) {
        json_out(['ok' => true, 'nginx_reloaded' => nginx_reload()]);
    }
    if (!record_token_release($token)) json_err('无法保存移除时间，请检查文件权限', 500);
    if (!write_token_blacklist($entries)) json_err('写入失败，请检查文件权限');
    $reload = nginx_reload();
    json_out(['ok' => true, 'nginx_reloaded' => $reload]);
}

json_err('不支持的请求方式', 405);

// ── 读写 Token 黑名单 ────────────────────────────────────────

function read_token_blacklist(): array {
    return read_token_blacklist_entries();
}

function write_token_blacklist(array $entries): bool {
    return write_token_blacklist_files($entries);
}
