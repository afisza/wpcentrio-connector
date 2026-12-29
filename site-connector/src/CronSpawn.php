<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `cron.spawn` (R1, A+B, synchronous; SLICE-5 §6.4, SLICE-5-INTERFACES §3.6): WordPress's own spawn_cron() loopback to
 * wp-cron.php, then up to 5 s of waiting before the overdue events (> 10 min late) and past-due Action Scheduler actions are
 * counted again. Runs no event itself and selects nothing: the site's own cron decides what runs.
 */
final class CronSpawn implements Executor
{
    public const WAIT_S = 5;

    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseCronSpawn($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        if (!function_exists('spawn_cron') && is_file(ABSPATH . WPINC . '/cron.php')) {
            require_once ABSPATH . WPINC . '/cron.php';
        }
        return function_exists('spawn_cron') && function_exists('_get_cron_array');
    }

    private static function overdue(): int
    {
        wp_cache_delete('cron', 'options');
        wp_cache_delete('alloptions', 'options');
        return (int) DiagnoseFive::cron(time())['overdue'];
    }

    private static function asPastDue(): int
    {
        $as = DiagnoseFive::actionScheduler(time());
        return $as === null ? 0 : (int) $as['pending_past_due'];
    }

    public function run(array $params, CommandContext $ctx)
    {
        $before = self::overdue();
        $asBefore = self::asPastDue();
        $spawned = spawn_cron() === true;
        $after = $before;
        $asAfter = $asBefore;
        $end = microtime(true) + self::WAIT_S;
        if ($spawned) {
            do {
                usleep(500000);
                $after = self::overdue();
                $asAfter = self::asPastDue();
            } while (($after > 0 || $asAfter > 0) && ($after >= $before && $asAfter >= $asBefore) && microtime(true) < $end);
        }
        return ['overdue_before' => $before, 'overdue_after' => $after, 'as_past_due_before' => $asBefore, 'as_past_due_after' => $asAfter,
            'spawned' => $spawned];
    }
}
