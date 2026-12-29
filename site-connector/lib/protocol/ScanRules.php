<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Rules file of the security scan (SLICE-4 §3, SLICE-4-INTERFACES §1), format "scan-rules/1":
 *
 *   {"format":"scan-rules/1","version":"1.0.0","released_at":"2026-12-07",
 *    "rules":[{"id","layer","pattern","flags","strength","category","family","kb_file","since","detect_only_until",
 *              "even_if_official","title_pl","files"}]}
 *
 *  - id        stable, lower case, dot separated ("kb.sc.markers"), ≤ 80 bytes, unique
 *  - layer     one of LAYERS; "struct" = built-in logic of the scanner identified by its id (pattern may be null)
 *  - pattern   PCRE without delimiters, compiled as '~' . pattern . '~' . flags; an unescaped "~" is invalid;
 *              null only for the "struct" layer. Whether it compiles is decided by the scanner (a rule that does
 *              not compile is skipped and reported), not here.
 *  - flags     subset of "imsx", each at most once
 *  - strength  strong | weak | info;   category one of CATEGORIES;   family one of FAMILIES
 *  - kb_file   "<name>.md" of the knowledge base (naprawa-serwisu/references/wirusy) or null
 *  - since / detect_only_until  YYYY-MM-DD; detect_only_until null or ≥ since
 *  - files     which files a content rule reads: null (layer default) | php | code | htaccess | ini | any
 * digest = lower-case hex SHA-256 of Json::canonical(document).
 */
final class ScanRules
{
    public const FORMAT = 'scan-rules/1';
    public const LAYERS = ['content', 'name', 'path', 'htaccess', 'ini', 'option_name', 'option_value', 'admin_login', 'admin_email',
        'usermeta', 'cron', 'table', 'trigger', 'post_content', 'snippet', 'struct', 'allow'];
    public const STRENGTHS = ['strong', 'weak', 'info'];
    public const CATEGORIES = ['malware', 'exposed', 'file_manager', 'snippet', 'second_install', 'residue', 'admin', 'trigger',
        'integrity', 'allow'];
    public const FAMILIES = ['SC', 'WCI', 'W2S', 'FLG', 'WSH', 'WPP', 'ASW', 'CSC', 'MT', 'FP', 'THM', 'CLK', 'ADM', 'MU', 'JS', 'OPT',
        'DW', 'EP', 'SUP', 'NUL', 'SRV', 'SKM', 'POST', 'HAZ', 'JP', 'HT', 'TS', 'CVE', 'IMU', 'EXP', 'FMG', 'GEN', 'ALLOW'];
    public const FILES = ['php', 'code', 'htaccess', 'ini', 'any'];
    public const RULE_KEYS = ['category', 'detect_only_until', 'even_if_official', 'family', 'files', 'flags', 'id', 'kb_file', 'layer',
        'pattern', 'since', 'strength', 'title_pl'];
    public const MAX_RULES = 2000;
    public const MAX_PATTERN = 8192;

    /**
     * Hex SHA-256 of the canonical JSON of the document.
     * @param array<string,mixed>|\stdClass $doc
     */
    public static function digest($doc): string
    {
        return hash('sha256', Json::canonical($doc));
    }

    /** @param array<string,mixed> $doc */
    public static function validate(array $doc): void
    {
        self::exactKeys($doc, ['format', 'released_at', 'rules', 'version'], 'rules file');
        if ($doc['format'] !== self::FORMAT) {
            throw new ProtocolException('rules: format must be ' . self::FORMAT);
        }
        if (!is_string($doc['version']) || preg_match('/\A[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\z/', $doc['version']) !== 1) {
            throw new ProtocolException('rules: version X.Y.Z');
        }
        if (!self::isDate($doc['released_at'])) {
            throw new ProtocolException('rules: released_at YYYY-MM-DD');
        }
        $rules = $doc['rules'];
        if (!is_array($rules) || $rules === [] || array_keys($rules) !== range(0, count($rules) - 1) || count($rules) > self::MAX_RULES) {
            throw new ProtocolException('rules: list of 1..' . self::MAX_RULES);
        }
        $seen = [];
        foreach ($rules as $i => $r) {
            if (!is_array($r)) {
                throw new ProtocolException('rules[' . $i . ']: object');
            }
            self::rule($r, (int) $i);
            if (isset($seen[$r['id']])) {
                throw new ProtocolException('rules: duplicate id ' . $r['id']);
            }
            $seen[$r['id']] = true;
        }
    }

    /** Read and validate a rules file. @return array<string,mixed> */
    public static function load(string $file): array
    {
        $raw = @file_get_contents($file);
        if (!is_string($raw)) {
            throw new ProtocolException('rules: cannot read ' . basename($file));
        }
        $doc = self::plain(Json::decode($raw, 8));
        if (!is_array($doc)) {
            throw new ProtocolException('rules: JSON object');
        }
        self::validate($doc);
        return $doc;
    }

    /** Is a hit of this rule still in its detect-only week on $date (YYYY-MM-DD)? @param array<string,mixed> $rule */
    public static function detectOnly(array $rule, string $date): bool
    {
        $until = $rule['detect_only_until'] ?? null;
        return is_string($until) && strcmp($date, $until) <= 0;
    }

    /**
     * JSON value (as Json::decode returns it) to plain PHP: objects → arrays, lists kept, floats refused.
     * @param mixed $v
     * @return mixed
     */
    public static function plain($v)
    {
        if ($v instanceof \stdClass) {
            $out = [];
            foreach (get_object_vars($v) as $k => $x) {
                $out[(string) $k] = self::plain($x);
            }
            return $out;
        }
        if (is_array($v)) {
            return array_map([self::class, 'plain'], $v);
        }
        if (is_float($v)) {
            throw new ProtocolException('floats are not allowed');
        }
        return $v;
    }

    /** @param array<string,mixed> $r */
    private static function rule(array $r, int $i): void
    {
        $w = 'rules[' . $i . ']';
        self::exactKeys($r, self::RULE_KEYS, $w);
        if (!is_string($r['id']) || strlen($r['id']) > 80 || preg_match('/\A[a-z0-9]+(?:\.[a-z0-9_-]+)+\z/', $r['id']) !== 1) {
            throw new ProtocolException($w . ': id');
        }
        $w = 'rule ' . $r['id'];
        if (!in_array($r['layer'], self::LAYERS, true)) {
            throw new ProtocolException($w . ': layer');
        }
        if ($r['pattern'] === null) {
            if ($r['layer'] !== 'struct') {
                throw new ProtocolException($w . ': pattern null only for the struct layer');
            }
        } elseif (!is_string($r['pattern']) || $r['pattern'] === '' || strlen($r['pattern']) > self::MAX_PATTERN
            || strpos($r['pattern'], "\0") !== false || preg_match('//u', $r['pattern']) !== 1 || self::hasBareTilde($r['pattern'])) {
            throw new ProtocolException($w . ': pattern (≤ ' . self::MAX_PATTERN . ' B, UTF-8, no unescaped ~)');
        }
        if (!is_string($r['flags']) || preg_match('/\A[imsx]{0,4}\z/', $r['flags']) !== 1
            || ($r['flags'] !== '' && count(array_unique(str_split($r['flags']))) !== strlen($r['flags']))) {
            throw new ProtocolException($w . ': flags ⊆ imsx');
        }
        if (!in_array($r['strength'], self::STRENGTHS, true)) {
            throw new ProtocolException($w . ': strength');
        }
        if (!in_array($r['category'], self::CATEGORIES, true)) {
            throw new ProtocolException($w . ': category');
        }
        if (!in_array($r['family'], self::FAMILIES, true)) {
            throw new ProtocolException($w . ': family');
        }
        if ($r['kb_file'] !== null && (!is_string($r['kb_file']) || preg_match('/\A[a-z0-9][a-z0-9-]{0,80}\.md\z/', $r['kb_file']) !== 1)) {
            throw new ProtocolException($w . ': kb_file');
        }
        if (!self::isDate($r['since'])) {
            throw new ProtocolException($w . ': since');
        }
        if ($r['detect_only_until'] !== null && (!self::isDate($r['detect_only_until']) || strcmp($r['detect_only_until'], $r['since']) < 0)) {
            throw new ProtocolException($w . ': detect_only_until');
        }
        if (!is_bool($r['even_if_official'])) {
            throw new ProtocolException($w . ': even_if_official boolean');
        }
        if (!is_string($r['title_pl']) || $r['title_pl'] === '' || strlen($r['title_pl']) > 200 || preg_match('//u', $r['title_pl']) !== 1
            || preg_match('/[\x00-\x1f\x7f]/', $r['title_pl']) === 1) {
            throw new ProtocolException($w . ': title_pl');
        }
        if ($r['files'] !== null && !in_array($r['files'], self::FILES, true)) {
            throw new ProtocolException($w . ': files');
        }
    }

    /** An unescaped "~" (the delimiter) anywhere in the pattern. */
    private static function hasBareTilde(string $p): bool
    {
        $n = strlen($p);
        for ($i = 0; $i < $n; $i++) {
            if ($p[$i] === '\\') {
                $i++;
                continue;
            }
            if ($p[$i] === '~') {
                return true;
            }
        }
        return false;
    }

    /** @param mixed $d */
    private static function isDate($d): bool
    {
        return is_string($d) && preg_match('/\A([0-9]{4})-([0-9]{2})-([0-9]{2})\z/', $d, $m) === 1
            && checkdate((int) $m[2], (int) $m[3], (int) $m[1]);
    }

    /** @param array<string,mixed> $a @param string[] $keys */
    private static function exactKeys(array $a, array $keys, string $what): void
    {
        $have = array_map('strval', array_keys($a));
        sort($have, SORT_STRING);
        $want = $keys;
        sort($want, SORT_STRING);
        if ($have !== $want) {
            throw new ProtocolException($what . ': keys must be exactly ' . implode(',', $want));
        }
    }
}
