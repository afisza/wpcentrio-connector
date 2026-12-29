<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\ProbeMarker;

/**
 * Probe marker (SLICE-2 §2): while the probe key of the newest update is active (2 h after its iat),
 * a GET with `{key}_probe=<nonce 32 hex>` gets `{prefix}-Marker: hex(HMAC-SHA-256(probe_key, nonce))[0..32]`
 * and is never cached. Nothing else changes for that request.
 */
final class Probe
{
    public static function maybeMark(): void
    {
        $param = Config::key('probe');
        if (!isset($_GET[$param]) || !is_string($_GET[$param]) || ($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
            return;
        }
        $nonce = (string) $_GET[$param];
        if (!ProbeMarker::isNonce($nonce)) {
            return;
        }
        $area = PrivateArea::current();
        $p = $area !== null ? $area->probe() : null;
        if ($p === null || time() > $p['until'] || !ProbeMarker::isKey($p['key']) || headers_sent()) {
            return;
        }
        header(Config::wireHeader('Marker') . ': ' . ProbeMarker::marker($p['key'], $nonce));
        header('Cache-Control: no-store');
        header('X-LiteSpeed-Cache-Control: no-cache');
        if (!defined('DONOTCACHEPAGE')) {
            define('DONOTCACHEPAGE', true);
        }
        add_filter('wp_headers', static function ($h) {
            $h = is_array($h) ? $h : [];
            $h['Cache-Control'] = 'no-store';
            return $h;
        }, PHP_INT_MAX);
    }
}
