<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/** SLICE-15: does the home page still answer after a change? Asked by the site itself; a host that blocks this gives no verdict. */
final class HomeCheck
{
    /** HTTP status of the home page, null when the site cannot reach itself. */
    public static function status(): ?int
    {
        $r = wp_remote_get(add_query_arg('nocache', bin2hex(random_bytes(6)), home_url('/')), ['timeout' => 12, 'redirection' => 3, 'sslverify' => false, 'cookies' => [],
            'headers' => ['Cache-Control' => 'no-cache']]);
        $code = is_wp_error($r) ? 0 : (int) wp_remote_retrieve_response_code($r);
        return $code >= 100 ? $code : null;
    }

    /** True when the page answered before and now fails with a server error. */
    public static function broke(?int $before): bool
    {
        if ($before === null || $before >= 500) {
            return false;
        }
        $after = self::status();
        return $after !== null && $after >= 500;
    }
}
