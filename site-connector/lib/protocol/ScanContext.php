<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Context checks shared by the scanner (connector, full file) and the App (stored excerpt) that narrow a weak or
 * structural hit without touching the rules file (SLICE-4 §8 false-positive gate):
 *
 *  - honeypot CSS (kb.haz.offscreen): `.x__hp{position:absolute;left:-9999px}` hides a form trap field (or a
 *    screen-reader text) — not a hidden link block — when the CSS block's selector names a honeypot/accessibility
 *    class, no element of the file that uses that class contains a link, and the text has no spam words. An inline
 *    `style="position:absolute;left:-9999px"` (no selector) is never a honeypot here: hidden-link spam stays flagged.
 *  - server prepend (struct.prepend from the effective PHP configuration): a target outside the WordPress directory
 *    that no .user.ini/.htaccess/php.ini of the site tree sets is usually set by the hosting (naprawa-serwisu,
 *    htaccess-i-auto-prepend.md: "potwierdź u hostingu") — unless its name looks like a disguise (dot file, not .php)
 *    or it sits in a temporary directory.
 */
final class ScanContext
{
    /** a selector token naming a honeypot field or visually hidden (accessible) text */
    private const HONEYPOT_TOKEN = '~(?:^|[\s.#\[,>+\~_-])(?:hp|hpot|honeypot|honey-pot|ohnohoney|sr-only|screen-reader-text|screen-reader|visually-hidden|visuallyhidden)(?=$|[\s.#:\[\],>+\~{_-])~i';

    /** spam words of kb.haz.spam_words (kept in step with the rules file) */
    public const SPAM_WORDS = '~\b(?:casino|kasyn[a-ząćęłńóśźż]*|vavada|mostbet|1xbet|betfury|viagra|cialis|porn|slot gacor|pin-?up casino)\b~iu';

    public const NOTE_SERVER_PREPEND = 'Ustawione w konfiguracji serwera (poza katalogiem strony) — zwykle przez hosting; potwierdź u hostingu.';

    public const NOTE_HONEYPOT = 'Ukryte pole pułapki formularza (honeypot) lub tekst dla czytników ekranu — bez ukrytych linków ani słów spamu.';

    public const NOTE_OFFICIAL_COPY = 'Treść identyczna z oficjalnym plikiem tej wersji; nazwa nie zgadza się z wydaniem (np. obcięta przy rozpakowaniu). '
        . 'To uszkodzona instalacja, nie infekcja — zainstaluj ponownie tę wersję.';

    public const NOTE_TRUNCATED = 'Nazwa wygląda na obciętą nazwę oficjalnego pliku tej wersji (uszkodzone rozpakowanie). Sprawdź treść; '
        . 'zainstaluj ponownie tę wersję.';

    /**
     * kb.haz.offscreen hit at byte $off of $text: the selector of the CSS block the hit sits in, when that selector names a
     * honeypot or accessibility class; null otherwise (inline style, no block, ordinary selector).
     */
    public static function honeypotSelector(string $text, int $off): ?string
    {
        if ($off < 0 || $off > strlen($text)) {
            return null;
        }
        $before = substr($text, max(0, $off - 400), min($off, 400));
        $open = strrpos($before, '{');
        if ($open === false || strpos(substr($before, $open), '}') !== false || strpos(substr($before, $open), '"') !== false
            || strpos(substr($before, $open), "'") !== false) {
            return null; // not inside a CSS declaration block (inline style attribute, PHP string concatenation…)
        }
        $head = substr($before, 0, $open);
        $start = 0;
        foreach (['}', '{', "\n", '>', '*/', '"', "'"] as $b) {
            $p = strrpos($head, $b);
            if ($p !== false && $p + strlen($b) > $start) {
                $start = $p + strlen($b);
            }
        }
        $sel = trim(substr($head, $start));
        if ($sel === '' || strlen($sel) > 200 || preg_match(self::HONEYPOT_TOKEN, $sel) !== 1) {
            return null;
        }
        return $sel;
    }

    /**
     * Full-file check (scanner): the hit's selector is a honeypot one, every element of the file that uses one of its
     * classes contains no link, and the file has no spam words. Returns the selector or null.
     */
    public static function honeypot(string $data, int $off): ?string
    {
        $sel = self::honeypotSelector($data, $off);
        if ($sel === null || preg_match(self::SPAM_WORDS, $data) === 1) {
            return null;
        }
        if (preg_match_all('~[.#]([A-Za-z0-9_-]{1,100})~', $sel, $m) > 0) {
            foreach (array_unique($m[1]) as $cls) {
                if (preg_match_all('~(?:class|id)\s*=\s*(?:\\\\?["\'])[^"\'>]*(?<![A-Za-z0-9_-])' . preg_quote($cls, '~') . '(?![A-Za-z0-9_-])~i',
                    $data, $u, PREG_OFFSET_CAPTURE) > 0) {
                    foreach ($u[0] as $hit) {
                        $win = substr($data, (int) $hit[1], 800);
                        $end = preg_match('~</(?:div|span|p|li|label|fieldset|section)\s*>~i', $win, $e, PREG_OFFSET_CAPTURE) === 1 ? (int) $e[0][1] : strlen($win);
                        if (preg_match('~<a\b|\bhref\s*=~i', substr($win, 0, $end)) === 1) {
                            return null; // a link inside the hidden element: hidden-link spam
                        }
                    }
                }
            }
        }
        return $sel;
    }

    /**
     * Stored excerpt (App, findings of connectors before 0.7.1): the selector is a honeypot one and the excerpt itself
     * has no link and no spam words. Excerpts escape control bytes ("\x0a").
     */
    public static function honeypotExcerpt(string $excerpt): ?string
    {
        $text = str_replace(['\x0a', '\x0d', '\x09'], ["\n", "\n", ' '], $excerpt);
        if (preg_match('~<a\b|\bhref\s*=~i', $text) === 1 || preg_match(self::SPAM_WORDS, $text) === 1) {
            return null;
        }
        if (preg_match('~position:\s*(?:absolute|fixed);\s*(?:left|top):\s*-\d{3,}px~i', $text, $m, PREG_OFFSET_CAPTURE) !== 1) {
            return null;
        }
        return self::honeypotSelector($text, (int) $m[0][1]);
    }

    /**
     * struct.prepend from the effective configuration (ref "env:auto_prepend_file" / "env:auto_append_file"): is it the
     * hosting's own prepend? $target as the scanner reports it ("<outside>/<basename>" outside the WordPress root);
     * $siteTargets = targets set by .user.ini/.htaccess/php.ini files of the site tree in the same scan; $tmp = the
     * scanner saw the target in a temporary directory (/tmp, /var/tmp, /dev/shm; connector ≥ 0.7.1).
     */
    public static function serverPrepend(?string $ref, ?string $target, array $siteTargets, bool $tmp): bool
    {
        if ($ref === null || preg_match('~\Aenv:auto_(?:prepend|append)_file\z~', $ref) !== 1 || $target === null || $tmp) {
            return false;
        }
        if (strncmp($target, '<outside>/', 10) !== 0 || in_array($target, $siteTargets, true)) {
            return false; // inside the WordPress directory, or set from a file of the site
        }
        $base = substr($target, 10);
        // disguises: hidden names, other extensions (.ico/.png/.txt…), names with "?" (non-ASCII), very short random names
        return preg_match('~\A[A-Za-z0-9][A-Za-z0-9._-]{2,118}\.php\z~', $base) === 1;
    }
}
