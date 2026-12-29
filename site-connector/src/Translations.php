<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\SiteAction;

/**
 * D85 (connector 0.11.0): the language packs WordPress offers for itself, the plugins and the themes, and their update by
 * WordPress's own Language_Pack_Upgrader. The addresses come only from the site's own update check, never from the command.
 */
final class Translations
{
    /** The panel names at most this many; `count` is always the whole number. */
    private const LISTED = 200;
    private const PORTION = 5;
    /** No new portion after this; the rest is `left` and the panel asks again. */
    private const SECONDS = 25;
    private const LISTS = ['update_core' => 'core', 'update_plugins' => 'plugin', 'update_themes' => 'theme'];

    /** @return array{count:int,items:list<array<string,string>>} */
    public static function offered(): array
    {
        $items = [];
        $all = self::all();
        foreach (array_slice($all, 0, self::LISTED) as $t) {
            $items[] = [
                'type' => $t->type,
                'slug' => self::plain((string) ($t->slug ?? ''), 100),
                'language' => self::plain((string) $t->language, 20),
                'version' => self::plain((string) ($t->version ?? ''), 32),
            ];
        }
        return ['count' => count($all), 'items' => $items];
    }

    /** @return array<string,mixed> */
    public static function update(): array
    {
        if (!wp_is_file_mod_allowed('can_install_language_pack')) {
            throw new Refuse('E_POLICY', 'files_locked', true);
        }
        self::check();
        $waiting = self::all();
        $out = ['action' => 'update', 'done' => 0, 'failed' => [], 'left' => 0];
        if ($waiting === []) {
            return $out;
        }
        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        if (!WP_Filesystem()) {
            throw new Refuse('E_ENV', 'filesystem', true);
        }
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(300);
        }
        $until = microtime(true) + self::SECONDS;
        $done = [];
        $level = ob_get_level();
        ob_start();   // whatever other plugins print does not belong in the answer
        try {
            while ($waiting !== [] && microtime(true) < $until) {
                $portion = array_splice($waiting, 0, self::PORTION);
                // WordPress keeps the result of the pack before when a download fails, so it would name a failed one as installed
                $upgrader = new class(new \Automatic_Upgrader_Skin()) extends \Language_Pack_Upgrader {
                    public function run($options)
                    {
                        $this->result = null;
                        return parent::run($options);
                    }
                };
                // the update lists stay as they are: cleared, the site would report no update at all until its next check
                $r = $upgrader->bulk_upgrade($portion, ['clear_update_cache' => false]);
                if (!is_array($r)) {
                    throw new Refuse('E_ENV', 'filesystem', true);
                }
                foreach ($portion as $i => $t) {
                    if (is_array($r[$i] ?? null)) {
                        $done[self::key($t)] = true;
                        $out['done']++;
                    } elseif (count($out['failed']) < SiteAction::MAX_FAILED) {
                        $out['failed'][] = self::plain(self::key($t), 200);
                    }
                }
            }
        } finally {
            while (ob_get_level() > $level) {
                ob_end_clean();
            }
            self::forget($done);
        }
        $out['left'] = count($waiting);
        return $out;
    }

    /** A list of updates that a plugin or a cache flush removed is asked for again; one that is there stays as it is. */
    private static function check(): void
    {
        foreach (['update_core' => 'wp_version_check', 'update_plugins' => 'wp_update_plugins', 'update_themes' => 'wp_update_themes'] as $name => $ask) {
            if (!is_object(get_site_transient($name))) {
                $ask();
            }
        }
    }

    /** @return list<object> */
    private static function all(): array
    {
        $out = [];
        foreach (wp_get_translation_updates() as $t) {
            if (is_object($t) && in_array($t->type ?? null, self::LISTS, true) && is_string($t->language ?? null) && is_string($t->package ?? null) && $t->package !== '') {
                $out[self::key($t)] = $t;
            }
        }
        return array_values($out);
    }

    /** Takes the installed packs off the lists, as WordPress's next check would. @param array<string,bool> $done */
    private static function forget(array $done): void
    {
        if ($done === []) {
            return;
        }
        foreach (array_keys(self::LISTS) as $name) {
            $list = get_site_transient($name);
            if (!is_object($list) || empty($list->translations)) {
                continue;
            }
            $kept = array_values(array_filter((array) $list->translations, static function ($t) use ($done) {
                return !isset($done[self::key((object) $t)]);
            }));
            if (count($kept) !== count((array) $list->translations)) {
                $list->translations = $kept;
                set_site_transient($name, $list);
            }
        }
    }

    private static function key(object $t): string
    {
        return ($t->type ?? '') . ':' . ($t->slug ?? 'default') . ':' . ($t->language ?? '');
    }

    private static function plain(string $s, int $max): string
    {
        return substr((string) preg_replace('/[^A-Za-z0-9_.:@+-]/', '', $s), 0, $max);
    }
}
