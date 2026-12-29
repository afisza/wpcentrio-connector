<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\CoreAutoUpdate;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `core.auto_update_set` (R2, A+B, synchronous; connector 0.8.5, SLICE-12 §3, SLICE-12-INTERFACES §1.2–1.5). Body built by
 * B: {"major":"panel"|"wordpress","plan_id"}. "panel" stores the connector's own option (CoreMajor), "wordpress" removes it;
 * nothing else changes (no file, no WordPress option, no other auto-update). Idempotent: the same setting again keeps the
 * stored row and its set_at and answers changed:false. Signed refusals: Multisite → E_MULTISITE; the option did not end up
 * as asked (a pre_update_option_* / pre_option_* filter of another plugin) → E_ENV not_stored.
 */
final class CoreMajorSet implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return CoreAutoUpdate::parse($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return function_exists('update_option') && function_exists('delete_option') && function_exists('add_filter');
    }

    public function run(array $params, CommandContext $ctx)
    {
        if (function_exists('is_multisite') && is_multisite()) {
            throw new Refuse('E_MULTISITE', 'multisite');
        }
        $want = (string) $params['major'];
        $name = CoreMajor::option();
        $stored = CoreMajor::stored();
        $before = $stored !== null ? 'panel' : 'wordpress';
        if ($want === 'panel' && $stored === null) {
            update_option($name, ['major' => 'panel', 'op_id' => $ctx->cmd->opId, 'set_at' => gmdate('Y-m-d\TH:i:s\Z', $ctx->now)], true);
        } elseif ($want === 'wordpress') {
            delete_option($name);
        }
        // D49: the panel decided again, so a hand-back for lack of contact is no longer reported
        CoreMajor::forgetHandBack();
        wp_cache_delete('alloptions', 'options');
        wp_cache_delete($name, 'options');
        $after = CoreMajor::stored() !== null ? 'panel' : 'wordpress';
        if ($after !== $want || CoreMajor::setting() !== $want) {
            throw new Refuse('E_ENV', 'not_stored', true);
        }
        CoreMajor::apply();
        // the real version from the file, not the global another plugin may have changed (as Diagnose)
        $version = CoreFiles::versionOf(CoreFiles::root() . '/' . WPINC . '/version.php');
        $wpVersion = $version !== null ? $version['version'] : (function_exists('wp_get_wp_version') ? (string) wp_get_wp_version() : '');
        $result = ['after' => $after, 'auto_update' => CoreState::autoUpdate($wpVersion), 'before' => $before, 'changed' => $before !== $after];
        CoreAutoUpdate::checkResult($result);
        return $result;
    }
}
