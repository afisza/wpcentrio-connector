<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `option.set` (R2, A+B, synchronous; connector 0.7.0, SLICE-6 §3.2, SLICE-6-INTERFACES §1.2). Built only for blog_public:
 * the one-click „Przywróć widoczność dla wyszukiwarek” ("0" → "1", reason seo_fix) and its undo ("1" → "0", reason undo,
 * fix_op_id of the fix). Signed refusals: another option name → E_POLICY; Multisite → E_MULTISITE; the stored value differs
 * from `expect` (somebody changed it since the reading) → E_CONFLICT. Then update_option (WordPress API, its hooks run) and
 * the page-cache purge of SLICE-2 (CachePurge). Nothing else changes.
 */
final class OptionSet implements Executor
{
    public const ALLOWED = ['blog_public'];

    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseOptionSet($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return function_exists('update_option') && function_exists('get_option');
    }

    public function run(array $params, CommandContext $ctx)
    {
        $name = (string) $params['name'];
        if (!in_array($name, self::ALLOWED, true)) {
            throw new Refuse('E_POLICY', 'option.set is built only for blog_public');
        }
        if (function_exists('is_multisite') && is_multisite()) {
            throw new Refuse('E_MULTISITE', 'multisite');
        }
        wp_cache_delete('alloptions', 'options');
        wp_cache_delete($name, 'options');
        $before = get_option($name);
        $before = is_scalar($before) ? (string) $before : '';
        if ($before !== $params['expect']) {
            throw new Refuse('E_CONFLICT', 'stored value differs from expect');
        }
        update_option($name, (string) $params['value']);
        wp_cache_delete('alloptions', 'options');
        wp_cache_delete($name, 'options');
        $after = get_option($name);
        $after = is_scalar($after) ? (string) $after : '';
        if ($after !== $params['value']) {
            // a filter (pre_update_option_*) kept the old value: nothing changed, say so
            throw new Refuse('E_ENV', 'value not stored');
        }
        CachePurge::all();
        return ['after' => $after, 'before' => $before, 'cache_purged' => true, 'name' => $name];
    }
}
