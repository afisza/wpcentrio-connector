<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Page-cache purge after a rollback (SLICE-2 §2; staging finding 2026-12-04: the LiteSpeed hook is not
 * registered in REST requests, the server header works). Header first, then the plugin action, then the
 * object cache.
 */
final class CachePurge
{
    /** @return string[] what was done */
    public static function all(): array
    {
        $done = [];
        if (!headers_sent()) {
            header('X-LiteSpeed-Purge: *', false);
            $done[] = 'litespeed_header';
        }
        if (has_action('litespeed_purge_all')) {
            do_action('litespeed_purge_all');
            $done[] = 'litespeed_purge_all';
        }
        if (function_exists('wp_cache_flush') && wp_cache_flush()) {
            $done[] = 'object_cache';
        }
        return $done;
    }
}
