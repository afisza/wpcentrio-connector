<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * SLICE-12 (D38, connector 0.8.5): who installs MAJOR releases of WordPress (7.2 → 7.3) on this site.
 *
 *  - The setting is the connector's own option `{key}_core_major` = {"major":"panel","op_id","set_at"}; without it WordPress
 *    decides by itself (WP_AUTO_UPDATE_CORE, the auto_update_core_major option, other plugins). Only a signed
 *    core.auto_update_set (CoreMajorSet) writes or removes it.
 *  - While the setting is "panel", the connector hooks `allow_major_auto_core_updates` (priority 100, after WP_AUTO_UPDATE_CORE
 *    and the option, WordPress applies the filter last) and answers false only while the site is paired. With "wordpress"
 *    nothing is hooked, so WordPress's own Updates screen keeps its switch.
 *  - Never touched: allow_minor_auto_core_updates, auto_update_plugin/theme/translation, wp-config.php, the WordPress option.
 *  - WordPress gets its own behaviour back without any command: the connector deactivated (nothing is hooked), unpaired
 *    (Pairing::unpair deletes the option; the filter also checks the pairing) or deleted (uninstall.php).
 *  - Conflicts are reported in the inventory (state()), never fought: a filter of another plugin at a later priority or an
 *    `auto_update_core` filter may still let WordPress install a major release → `panel_overridden`.
 *  - D49 (connector 0.8.6), dead-man switch: the connector keeps the time of the last verified command of the panel
 *    (`{key}_contact`, written by Pipeline row 15 through Store::noteContact). After NO_CONTACT_S (30 days) without one it
 *    removes its setting itself (handBackIfSilent: from the filter, the next command or the settings page), so WordPress
 *    decides again, and keeps `{key}_core_major_handback` {reason:"no_contact", at, last_contact_at, …}: the inventory reports
 *    it as panel.handed_back when contact returns, wp-admin shows it, and it lasts until the panel sets anything again
 *    (core.auto_update_set clears it).
 */
final class CoreMajor
{
    public const HOOK = 'allow_major_auto_core_updates';
    public const PRIORITY = 100;
    /** D49: without a verified command of the panel for this long, WordPress decides about major releases again. */
    public const NO_CONTACT_S = 30 * 86400;
    /** The contact time is written at most this often (every verified command also lands in the nonce table). */
    public const CONTACT_WRITE_S = 600;
    private const ISO = 'Y-m-d\TH:i:s\Z';

    public static function option(): string
    {
        return Config::key('core_major');
    }

    /** D49: unix time of the last verified command of the panel (not autoloaded). */
    public static function contactOption(): string
    {
        return Config::key('contact');
    }

    /** D49: the record of a hand-back after no contact (not autoloaded). */
    public static function handbackOption(): string
    {
        return Config::key('core_major_handback');
    }

    /**
     * D49, Store::noteContact: a verified command was accepted (Pipeline row 15). The hand-back is decided first, against the
     * contact before this command (a command after 30 silent days does not undo it: the panel shows it and a person decides),
     * then the new time is kept.
     */
    public static function contact(int $now): void
    {
        self::handBackIfSilent($now, $now);
        $prev = get_option(self::contactOption());
        if (!is_numeric($prev) || (int) $prev > $now || $now - (int) $prev >= self::CONTACT_WRITE_S) {
            update_option(self::contactOption(), $now, false);
        }
    }

    /**
     * D49: the last verified command of the panel — the newest of the stored contact time, the newest row of the nonce table
     * (sites updated from 0.8.5 have no contact time yet) and the set_at of the setting (the command that stored it).
     * @param array{major:string,op_id:string,set_at:string}|null $stored
     * @param int|null $before only commands accepted before this time (the command being accepted now is not "earlier contact")
     */
    public static function lastContact(?array $stored = null, ?int $before = null): ?int
    {
        $c = [];
        $v = get_option(self::contactOption());
        if (is_numeric($v) && ($before === null || (int) $v < $before)) {
            $c[] = (int) $v;
        }
        $t = WpStore::lastAccepted($before);
        if ($t !== null) {
            $c[] = $t;
        }
        $s = $stored !== null ? strtotime($stored['set_at']) : false;
        if ($s !== false) {
            $c[] = $s;
        }
        return $c === [] ? null : max($c);
    }

    /**
     * D49: while the setting is "panel" and the site is paired, no verified command for more than NO_CONTACT_S → remove the
     * setting (WordPress decides again) and keep the hand-back record. Returns true when it handed back now.
     * @param int|null $before contact before this time only (Store::noteContact: the command accepted at $now is not counted)
     */
    public static function handBackIfSilent(int $now, ?int $before = null): bool
    {
        $stored = self::stored();
        if ($stored === null || WpStore::state() === null) {
            return false;
        }
        $last = self::lastContact($stored, $before);
        if ($last === null || $now - $last <= self::NO_CONTACT_S) {
            return false;
        }
        update_option(self::handbackOption(), ['reason' => 'no_contact', 'at' => gmdate(self::ISO, $now), 'last_contact_at' => gmdate(self::ISO, $last),
            'set_at' => $stored['set_at'], 'op_id' => $stored['op_id']], false);
        delete_option(self::option());
        wp_cache_delete('alloptions', 'options');
        wp_cache_delete(self::option(), 'options');
        return true;
    }

    /**
     * D49: the hand-back after no contact, as the inventory reports it (panel.handed_back), or null.
     * @return array{at:string,last_contact_at:string,reason:string}|null
     */
    public static function handedBack(): ?array
    {
        $h = get_option(self::handbackOption());
        if (!is_array($h) || ($h['reason'] ?? null) !== 'no_contact') {
            return null;
        }
        foreach (['at', 'last_contact_at'] as $k) {
            if (!is_string($h[$k] ?? null) || preg_match('/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/', $h[$k]) !== 1) {
                return null;
            }
        }
        return ['at' => $h['at'], 'last_contact_at' => $h['last_contact_at'], 'reason' => 'no_contact'];
    }

    /** D49: the panel set the major releases again (core.auto_update_set) or the pairing ended: the record goes. */
    public static function forgetHandBack(): void
    {
        delete_option(self::handbackOption());
    }

    /** Plugin::boot: hook the filter when the setting (autoloaded option) is "panel". */
    public static function boot(): void
    {
        self::apply();
    }

    /** Hook or unhook the filter to match the setting (also right after CoreMajorSet changed it). */
    public static function apply(): void
    {
        $cb = [self::class, 'filterMajor'];
        if (self::setting() === 'panel') {
            if (has_filter(self::HOOK, $cb) === false) {
                add_filter(self::HOOK, $cb, self::PRIORITY);
            }
        } else {
            remove_filter(self::HOOK, $cb, self::PRIORITY);
        }
    }

    /**
     * The filter: false while the setting is "panel" and the site is paired; otherwise what it got.
     * @param mixed $upgrade
     * @return mixed
     */
    public static function filterMajor($upgrade)
    {
        if (self::setting() === 'panel' && WpStore::state() !== null) {
            // D49: 30 days without the panel → WordPress's own answer again (kept until the panel sets anything)
            return self::handBackIfSilent(time()) ? $upgrade : false;
        }
        return $upgrade;
    }

    /** "panel" | "wordpress" (WordPress's option cache). */
    public static function setting(): string
    {
        return self::valid(get_option(self::option())) !== null ? 'panel' : 'wordpress';
    }

    /**
     * The stored setting read straight from the options table (no cache): the executor's control read.
     * @return array{major:string,op_id:string,set_at:string}|null
     */
    public static function stored(): ?array
    {
        global $wpdb;
        if (!is_object($wpdb)) {
            return null;
        }
        $v = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", self::option()));
        return is_string($v) ? self::valid(maybe_unserialize($v)) : null;
    }

    /**
     * @param mixed $o
     * @return array{major:string,op_id:string,set_at:string}|null
     */
    private static function valid($o): ?array
    {
        if (!is_array($o) || ($o['major'] ?? null) !== 'panel' || !is_string($o['set_at'] ?? null) || !is_string($o['op_id'] ?? null)
            || preg_match('/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/', $o['set_at']) !== 1) {
            return null;
        }
        return ['major' => 'panel', 'op_id' => $o['op_id'], 'set_at' => $o['set_at']];
    }

    /**
     * inventory.core.auto_update.panel (SLICE-12-INTERFACES §1.4); with `handed_back` only after a hand-back for lack of
     * contact (D49, connector 0.8.6) while WordPress decides.
     * @param array<string,mixed> $auto the rest of the block (CoreState::autoUpdate: enabled, file_mods, vcs)
     * @return array<string,mixed> conflicts, effective_major, [handed_back,] major, set_at, wordpress_major
     */
    public static function state(string $version, array $auto): array
    {
        $stored = self::valid(get_option(self::option()));
        $setting = $stored !== null ? 'panel' : 'wordpress';
        $cb = [self::class, 'filterMajor'];
        $ours = has_filter(self::HOOK, $cb) !== false;
        $wordpress = null;
        $effective = null;
        $autoFilter = has_filter('auto_update_core') !== false;
        $next = CoreState::nextVersions($version);
        // WordPress installs nothing in the background while the updater is off, under version control or without file changes
        $base = $auto['enabled'] === null ? null : ($auto['enabled'] === true && $auto['file_mods'] === true && $auto['vcs'] !== true);
        try {
            if ($next !== null && $base !== null && class_exists('Core_Upgrader', false) && method_exists('Core_Upgrader', 'should_update_to_version')) {
                $decide = static function () use ($next, $autoFilter, $version): bool {
                    $d = (bool) \Core_Upgrader::should_update_to_version($next['major']);
                    if ($autoFilter) {
                        // the updater's last word (WP_Automatic_Updater::should_update) for a core offer of the next major
                        $item = (object) ['response' => 'autoupdate', 'current' => $next['major'], 'version' => $next['major'],
                            'locale' => function_exists('get_locale') ? get_locale() : 'en_US', 'partial_version' => $version, 'packages' => (object) []];
                        $d = (bool) apply_filters('auto_update_core', $d, $item);
                    }
                    return $d;
                };
                if ($ours) {
                    remove_filter(self::HOOK, $cb, self::PRIORITY);
                }
                try {
                    $wordpress = $base && $decide();
                } finally {
                    if ($ours) {
                        add_filter(self::HOOK, $cb, self::PRIORITY);
                    }
                }
                $effective = $base && $decide();
            }
        } catch (\Throwable $e) {
            $wordpress = null;
            $effective = null;
        }
        $conflicts = [];
        if ($autoFilter) {
            $conflicts[] = 'auto_update_core_filter';
        }
        if ($auto['file_mods'] === false) {
            $conflicts[] = 'file_mods_disallowed';
        }
        if (self::otherMajorFilters() > 0) {
            $conflicts[] = 'other_major_filter';
        }
        if ($setting === 'panel' && $effective === true) {
            $conflicts[] = 'panel_overridden';
        }
        if ($auto['enabled'] === false) {
            $conflicts[] = 'updater_disabled';
        }
        if ($auto['vcs'] === true) {
            $conflicts[] = 'vcs_checkout';
        }
        // shape of CoreAutoUpdate::checkPanel (the executor checks its whole result with CoreAutoUpdate::checkResult)
        $out = ['conflicts' => $conflicts, 'effective_major' => $effective];
        $back = $setting === 'wordpress' ? self::handedBack() : null;
        if ($back !== null) {
            $out['handed_back'] = $back;
        }
        return $out + ['major' => $setting, 'set_at' => $stored['set_at'] ?? null, 'wordpress_major' => $wordpress];
    }

    /** Callbacks of other code on allow_major_auto_core_updates (ours left out). */
    public static function otherMajorFilters(): int
    {
        $hook = $GLOBALS['wp_filter'][self::HOOK] ?? null;
        if (!is_object($hook) || !isset($hook->callbacks) || !is_array($hook->callbacks)) {
            return 0;
        }
        $n = 0;
        foreach ($hook->callbacks as $callbacks) {
            foreach ((array) $callbacks as $c) {
                $f = $c['function'] ?? null;
                if (!(is_array($f) && ($f[0] ?? null) === self::class && ($f[1] ?? null) === 'filterMajor')) {
                    $n++;
                }
            }
        }
        return $n;
    }
}
