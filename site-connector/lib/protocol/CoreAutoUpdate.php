<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * SLICE-12 (D38, connector 0.8.5): who installs MAJOR releases of WordPress on a site — the panel or WordPress itself.
 * `core.auto_update_set` (R2, A+B, synchronous; new in registry 1.6) with exactly this body (SLICE-12-INTERFACES §1.2):
 *
 *   {"major":"panel"|"wordpress","plan_id":"plan_<uuid>"}
 *
 * "panel": the connector stores its own setting and its allow_major_auto_core_updates filter answers false, so WordPress
 * stops installing major releases by itself; minor/patch releases, plugins, themes and translations are never touched.
 * "wordpress": the connector removes its setting and WordPress decides again by itself (WP_AUTO_UPDATE_CORE, the
 * auto_update_core_major option, other plugins' filters). No other value, no other key: B builds the body.
 *
 * Done result (§1.3): {"after","auto_update":{…},"before","changed":bool}; auto_update is the inventory block of §1.4
 * (the connector's own read of WordPress's background updates, with "panel").
 */
final class CoreAutoUpdate
{
    public const KIND = 'core.auto_update_set';
    public const MAJOR = ['panel', 'wordpress'];

    /** inventory.core.auto_update.panel.conflicts (sorted, unique). */
    public const CONFLICTS = ['auto_update_core_filter', 'file_mods_disallowed', 'other_major_filter', 'panel_overridden', 'updater_disabled',
        'vcs_checkout'];

    /** The block WordPress's own background updates had before connector 0.8.5 (CoreState::autoUpdate). */
    public const AUTO_UPDATE_KEYS = ['constant', 'enabled', 'file_mods', 'major', 'minor', 'option_major', 'vcs'];
    public const PANEL_KEYS = ['conflicts', 'effective_major', 'major', 'set_at', 'wordpress_major'];
    /**
     * D49 (connector 0.8.6): panel.handed_back — present only after the connector handed major releases back to WordPress
     * because no verified command of the panel came for 30 days (then major "wordpress", set_at null). Connectors ≤ 0.8.5
     * never send it; a core.auto_update_set result never carries it (the command clears the record).
     */
    public const HANDED_BACK_KEYS = ['at', 'last_contact_at', 'reason'];
    public const HANDED_BACK_REASONS = ['no_contact'];

    /** @param array<string,mixed> $o */
    public static function body(array $o): string
    {
        self::check($o);
        return Json::canonical($o);
    }

    /** @return array{major:string,plan_id:string} */
    public static function parse(string $body): array
    {
        if (strlen($body) > 512) {
            throw new ProtocolException('body: too large');
        }
        $v = Json::decode($body, 2);
        if (!($v instanceof \stdClass)) {
            throw new ProtocolException('body: JSON object');
        }
        $b = get_object_vars($v);
        self::check($b);
        return $b;
    }

    /** @param array<string,mixed> $b */
    private static function check(array $b): void
    {
        self::keys($b, ['major', 'plan_id']);
        if (!is_string($b['major']) || !in_array($b['major'], self::MAJOR, true)) {
            throw new ProtocolException('major: "panel" or "wordpress"');
        }
        if (!is_string($b['plan_id']) || !Bodies::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
    }

    /**
     * The `panel` block of inventory.core.auto_update (connector 0.8.5; optional handed_back since 0.8.6, D49). Throws on
     * anything else.
     * @param mixed $p decoded JSON (arrays)
     */
    public static function checkPanel($p): void
    {
        if (!is_array($p)) {
            throw new ProtocolException('panel: object');
        }
        $back = array_key_exists('handed_back', $p);
        self::keys($p, $back ? array_merge(self::PANEL_KEYS, ['handed_back']) : self::PANEL_KEYS);
        if (!in_array($p['major'], self::MAJOR, true)) {
            throw new ProtocolException('panel.major');
        }
        if ($p['set_at'] !== null && (!is_string($p['set_at']) || !self::iso($p['set_at']))) {
            throw new ProtocolException('panel.set_at: ISO Z or null');
        }
        if ($back) {
            $h = $p['handed_back'];
            if (!is_array($h)) {
                throw new ProtocolException('panel.handed_back: object');
            }
            self::keys($h, self::HANDED_BACK_KEYS);
            if (!in_array($h['reason'], self::HANDED_BACK_REASONS, true) || !is_string($h['at']) || !self::iso($h['at'])
                || !is_string($h['last_contact_at']) || !self::iso($h['last_contact_at']) || strcmp($h['last_contact_at'], $h['at']) > 0) {
                throw new ProtocolException('panel.handed_back: reason no_contact, at and last_contact_at ISO Z, contact before');
            }
            if ($p['major'] !== 'wordpress' || $p['set_at'] !== null) {
                throw new ProtocolException('panel.handed_back: only while WordPress decides');
            }
        }
        foreach (['effective_major', 'wordpress_major'] as $k) {
            if ($p[$k] !== null && !is_bool($p[$k])) {
                throw new ProtocolException('panel.' . $k . ': bool or null');
            }
        }
        $c = $p['conflicts'];
        if (!is_array($c) || ($c !== [] && array_keys($c) !== range(0, count($c) - 1))) {
            throw new ProtocolException('panel.conflicts: list');
        }
        $sorted = $c;
        sort($sorted, SORT_STRING);
        if ($sorted !== $c || count(array_unique($c)) !== count($c) || array_diff($c, self::CONFLICTS) !== []) {
            throw new ProtocolException('panel.conflicts: sorted, unique, known');
        }
    }

    /**
     * Done result of core.auto_update_set (§1.3). Throws on anything else.
     * @param mixed $r decoded JSON (arrays)
     */
    public static function checkResult($r): void
    {
        if (!is_array($r)) {
            throw new ProtocolException('result: object');
        }
        self::keys($r, ['after', 'auto_update', 'before', 'changed']);
        if (!in_array($r['after'], self::MAJOR, true) || !in_array($r['before'], self::MAJOR, true) || !is_bool($r['changed'])) {
            throw new ProtocolException('result: after, before, changed');
        }
        if ($r['changed'] !== ($r['after'] !== $r['before'])) {
            throw new ProtocolException('result: changed must say whether before and after differ');
        }
        $a = $r['auto_update'];
        if (!is_array($a)) {
            throw new ProtocolException('auto_update: object');
        }
        self::keys($a, array_merge(self::AUTO_UPDATE_KEYS, ['panel']));
        self::checkPanel($a['panel']);
        if (array_key_exists('handed_back', $a['panel'])) {
            throw new ProtocolException('auto_update.panel.handed_back: cleared by core.auto_update_set');
        }
        if ($a['panel']['major'] !== $r['after']) {
            throw new ProtocolException('auto_update.panel.major differs from after');
        }
    }

    private static function iso(string $s): bool
    {
        return preg_match('/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/', $s) === 1;
    }

    /**
     * @param array<string,mixed> $b
     * @param string[] $required
     */
    private static function keys(array $b, array $required): void
    {
        foreach ($required as $k) {
            if (!array_key_exists($k, $b)) {
                throw new ProtocolException('missing ' . $k);
            }
        }
        foreach (array_keys($b) as $k) {
            if (!in_array($k, $required, true)) {
                throw new ProtocolException('unknown field ' . $k);
            }
        }
    }
}
