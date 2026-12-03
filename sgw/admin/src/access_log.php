<?php

const ACCESS_LOG_SCAN_BYTES = 32 * 1024 * 1024;

// Read newest-first from a size snapshot so active writes cannot extend the scan.
function access_log_tail($handle, int $size): Generator {
    $start = max(0, $size - ACCESS_LOG_SCAN_BYTES);
    $position = $size;
    $carry = '';

    while ($position > $start) {
        $length = min(65536, $position - $start);
        $position -= $length;
        if (fseek($handle, $position) !== 0) return;
        $chunk = fread($handle, $length);
        if ($chunk === false || strlen($chunk) !== $length) return;

        $lines = explode("\n", $chunk);
        if (count($lines) === 1) {
            $carry = $chunk . $carry;
            continue;
        }
        $lines[count($lines) - 1] .= $carry;
        $carry = $lines[0];
        for ($i = count($lines) - 1; $i > 0; $i--) {
            if ($lines[$i] !== '') yield $lines[$i];
        }
    }
    // At a capped boundary the first line may be incomplete.
    if ($start === 0 && $carry !== '') yield $carry;
}

function access_log_revision(string $path): string {
    return (string)@file_get_contents($path . '.revision');
}

function access_log_mark_rewritten(string $path): void {
    if (file_put_contents($path . '.revision', bin2hex(random_bytes(16)), LOCK_EX) === false) {
        error_log('Could not update the access log revision');
    }
}
