<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Catalog of SEO rules (SLICE-6 §5.3, SLICE-6-INTERFACES §1.3), format "seo-rules/1", file protocol/seo-rules.json:
 *
 *   {"format":"seo-rules/1","version":"1.0.0","released_at":"2026-12-07",
 *    "points":[{"n":1,"section":"A","name_pl":"Indeksowanie","auto":"full"|"partial"|"none","na_reason_pl":null|"…"}, … 33],
 *    "rules":[{"id":"guard.site_noindex","layer":"guard"|"audit"|"render"|"inside","skill_point":1|null,"section":"A"…"F"|"3b",
 *              "severity":"critical"|"high"|"medium"|"low"|"info","effort":"S"|"M"|"L","title_pl":"…","how_to_fix_pl":"…",
 *              "source":{"url":"https://…","title":"…","checked":"YYYY-MM-DD"}}]}
 *
 *  - points: the 33 points of the owner's checklist (skill seo-audit-www), each n exactly once, in the section the skill puts
 *    it in (A 1–10, B 11–17, C 18–21, D 22–25, E 26–28, F 29–33); auto "none" ⇔ na_reason_pl is a text (why „Nie sprawdzono”)
 *  - rules: id `<layer>.<name>` ([a-z0-9_]), unique; skill_point null only with section "3b" (catalog module, not in the score),
 *    otherwise the section of that point
 *  - layer `google` (SLICE-6B, version ≥ 1.1.0): Google's own view from Search Console (ids `google.*`); optional rule field
 *    `scored` (bool, default true): false = an alert-only rule (traffic drops) that never changes a checklist point; such a rule
 *    may have skill_point null in any section
 *  - texts: UTF-8 without control characters (a line break is allowed in how_to_fix_pl), title_pl ≤ 200 B, how_to_fix_pl ≤ 2000 B
 *  - source: absolute https URL of the official page the fact comes from, its title and the date it was read
 * digest = lower-case hex SHA-256 of Json::canonical(document) (stored in every issue as `rules_digest`).
 */
final class SeoRules
{
    public const FORMAT = 'seo-rules/1';
    public const LAYERS = ['guard', 'audit', 'render', 'inside', 'google'];
    public const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
    public const EFFORTS = ['S', 'M', 'L'];
    public const AUTO = ['full', 'partial', 'none'];
    /** Section of the catalog module (skill Krok 3b): rules without a checklist point, never in the score. */
    public const MODULE_SECTION = '3b';
    /** Sections A–F of the skill: first and last point number. */
    public const SECTIONS = ['A' => [1, 10], 'B' => [11, 17], 'C' => [18, 21], 'D' => [22, 25], 'E' => [26, 28], 'F' => [29, 33]];
    public const POINTS = 33;
    public const DOC_KEYS = ['format', 'points', 'released_at', 'rules', 'version'];
    public const POINT_KEYS = ['auto', 'n', 'na_reason_pl', 'name_pl', 'section'];
    public const RULE_KEYS = ['effort', 'how_to_fix_pl', 'id', 'layer', 'section', 'severity', 'skill_point', 'source', 'title_pl'];
    /** Optional rule keys (SLICE-6B): `scored` (bool, default true). */
    public const RULE_OPTIONAL_KEYS = ['scored'];
    public const SOURCE_KEYS = ['checked', 'title', 'url'];
    public const MAX_RULES = 1000;

    /** @var array<string,mixed> */
    private array $doc;
    /** @var array<string,array<string,mixed>> */
    private array $byId = [];
    /** @var array<int,array<string,mixed>> */
    private array $points = [];
    private string $digest;

    /** @param array<string,mixed> $doc a validated document */
    private function __construct(array $doc)
    {
        $this->doc = $doc;
        $this->digest = self::digest($doc);
        foreach ($doc['rules'] as $r) {
            $this->byId[(string) $r['id']] = $r;
        }
        foreach ($doc['points'] as $p) {
            $this->points[(int) $p['n']] = $p;
        }
        ksort($this->points);
    }

    /** Hex SHA-256 of the canonical JSON of the document. @param array<string,mixed>|\stdClass $doc */
    public static function digest($doc): string
    {
        return hash('sha256', Json::canonical($doc));
    }

    /** Section (A–F) of a checklist point 1..33, null for any other number. */
    public static function sectionOf(int $n): ?string
    {
        foreach (self::SECTIONS as $s => [$from, $to]) {
            if ($n >= $from && $n <= $to) {
                return $s;
            }
        }
        return null;
    }

    /** Strict check; throws ProtocolException. @param array<string,mixed> $doc */
    public static function validate(array $doc): void
    {
        self::exactKeys($doc, self::DOC_KEYS, 'seo rules file');
        if ($doc['format'] !== self::FORMAT) {
            throw new ProtocolException('seo rules: format must be ' . self::FORMAT);
        }
        if (!is_string($doc['version']) || preg_match('/\A[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\z/', $doc['version']) !== 1) {
            throw new ProtocolException('seo rules: version X.Y.Z');
        }
        if (!self::isDate($doc['released_at'])) {
            throw new ProtocolException('seo rules: released_at YYYY-MM-DD');
        }
        $points = $doc['points'];
        if (!is_array($points) || !self::isList($points) || count($points) !== self::POINTS) {
            throw new ProtocolException('seo rules: points must list the ' . self::POINTS . ' checklist points');
        }
        $seen = [];
        foreach ($points as $i => $p) {
            $w = 'points[' . $i . ']';
            if (!is_array($p)) {
                throw new ProtocolException($w . ': object');
            }
            self::exactKeys($p, self::POINT_KEYS, $w);
            if (!is_int($p['n']) || $p['n'] < 1 || $p['n'] > self::POINTS) {
                throw new ProtocolException($w . ': n 1..' . self::POINTS);
            }
            if (isset($seen[$p['n']])) {
                throw new ProtocolException('seo rules: point ' . $p['n'] . ' listed twice');
            }
            $seen[$p['n']] = true;
            if ($p['section'] !== self::sectionOf($p['n'])) {
                throw new ProtocolException($w . ': point ' . $p['n'] . ' belongs to section ' . self::sectionOf($p['n']));
            }
            self::text($p['name_pl'], 200, false, $w . '.name_pl');
            if (!in_array($p['auto'], self::AUTO, true)) {
                throw new ProtocolException($w . ': auto full|partial|none');
            }
            if ($p['auto'] === 'none') {
                self::text($p['na_reason_pl'], 200, false, $w . '.na_reason_pl');
            } elseif ($p['na_reason_pl'] !== null) {
                throw new ProtocolException($w . ': na_reason_pl only for auto none');
            }
        }
        $rules = $doc['rules'];
        if (!is_array($rules) || $rules === [] || !self::isList($rules) || count($rules) > self::MAX_RULES) {
            throw new ProtocolException('seo rules: rules list of 1..' . self::MAX_RULES);
        }
        $ids = [];
        foreach ($rules as $i => $r) {
            if (!is_array($r)) {
                throw new ProtocolException('rules[' . $i . ']: object');
            }
            self::checkRule($r, (int) $i);
            if (isset($ids[$r['id']])) {
                throw new ProtocolException('seo rules: duplicate id ' . $r['id']);
            }
            $ids[$r['id']] = true;
        }
    }

    /** @param array<string,mixed> $doc */
    public static function fromArray(array $doc): self
    {
        self::validate($doc);
        return new self($doc);
    }

    /** Read and validate a seo-rules/1 file. */
    public static function load(string $file): self
    {
        $raw = @file_get_contents($file);
        if (!is_string($raw)) {
            throw new ProtocolException('seo rules: cannot read ' . basename($file));
        }
        if (strlen($raw) > 4194304) {
            throw new ProtocolException('seo rules: file too large');
        }
        $doc = ScanRules::plain(Json::decode($raw, 8));
        if (!is_array($doc)) {
            throw new ProtocolException('seo rules: JSON object');
        }
        return self::fromArray($doc);
    }

    /** @return array<string,mixed> the validated document */
    public function doc(): array
    {
        return $this->doc;
    }

    public function digestHex(): string
    {
        return $this->digest;
    }

    public function version(): string
    {
        return (string) $this->doc['version'];
    }

    /** Every rule by id (file order). @return array<string,array<string,mixed>> */
    public function byId(): array
    {
        return $this->byId;
    }

    /** One rule or null. @return array<string,mixed>|null */
    public function rule(string $id): ?array
    {
        return $this->byId[$id] ?? null;
    }

    /** One checklist point (1..33) or null. @return array<string,mixed>|null */
    public function point(int $n): ?array
    {
        return $this->points[$n] ?? null;
    }

    /** The 33 points ordered by n. @return array<int,array<string,mixed>> */
    public function points(): array
    {
        return $this->points;
    }

    /** Rules of one layer (file order). @return array<string,array<string,mixed>> */
    public function layer(string $layer): array
    {
        return array_filter($this->byId, static function (array $r) use ($layer): bool {
            return $r['layer'] === $layer;
        });
    }

    /** Whether a rule counts in the score (`scored`, default true; SLICE-6B alert-only rules are false). @param array<string,mixed> $r */
    public static function scored(array $r): bool
    {
        return ($r['scored'] ?? true) !== false;
    }

    /** Rules of one checklist point (file order). @return array<string,array<string,mixed>> */
    public function forPoint(int $n): array
    {
        return array_filter($this->byId, static function (array $r) use ($n): bool {
            return $r['skill_point'] === $n;
        });
    }

    /** @param array<string,mixed> $r */
    private static function checkRule(array $r, int $i): void
    {
        $w = 'rules[' . $i . ']';
        $keys = self::RULE_KEYS;
        foreach (self::RULE_OPTIONAL_KEYS as $k) {
            if (array_key_exists($k, $r)) {
                $keys[] = $k;
            }
        }
        self::exactKeys($r, $keys, $w);
        if (!is_string($r['id']) || strlen($r['id']) > 80 || preg_match('/\A(guard|audit|render|inside|google)\.[a-z0-9_]+\z/', $r['id'], $m) !== 1) {
            throw new ProtocolException($w . ': id <layer>.<name>');
        }
        $w = 'rule ' . $r['id'];
        if ($r['layer'] !== $m[1]) {
            throw new ProtocolException($w . ': layer must be the id prefix ' . $m[1]);
        }
        if (array_key_exists('scored', $r) && !is_bool($r['scored'])) {
            throw new ProtocolException($w . ': scored must be true or false');
        }
        if ($r['skill_point'] === null) {
            if (!is_string($r['section']) || (!isset(self::SECTIONS[$r['section']]) && $r['section'] !== self::MODULE_SECTION)) {
                throw new ProtocolException($w . ': section A–F or ' . self::MODULE_SECTION);
            }
            if ($r['section'] !== self::MODULE_SECTION && self::scored($r)) {
                throw new ProtocolException($w . ': skill_point null only with section ' . self::MODULE_SECTION);
            }
        } elseif (!is_int($r['skill_point']) || $r['skill_point'] < 1 || $r['skill_point'] > self::POINTS) {
            throw new ProtocolException($w . ': skill_point 1..' . self::POINTS . ' or null');
        } elseif ($r['section'] !== self::sectionOf($r['skill_point'])) {
            throw new ProtocolException($w . ': point ' . $r['skill_point'] . ' belongs to section ' . self::sectionOf($r['skill_point']));
        }
        if (!in_array($r['severity'], self::SEVERITIES, true)) {
            throw new ProtocolException($w . ': severity');
        }
        if (!in_array($r['effort'], self::EFFORTS, true)) {
            throw new ProtocolException($w . ': effort S|M|L');
        }
        self::text($r['title_pl'], 200, false, $w . ': title_pl');
        self::text($r['how_to_fix_pl'], 2000, true, $w . ': how_to_fix_pl');
        $s = $r['source'];
        if (!is_array($s)) {
            throw new ProtocolException($w . ': source object');
        }
        self::exactKeys($s, self::SOURCE_KEYS, $w . ': source');
        if (!is_string($s['url']) || strlen($s['url']) > 500 || preg_match('#\Ahttps://[a-z0-9.-]+\.[a-z]{2,}(/[\x21-\x7e]*)?\z#', $s['url']) !== 1) {
            throw new ProtocolException($w . ': source.url absolute https');
        }
        self::text($s['title'], 200, false, $w . ': source.title');
        if (!self::isDate($s['checked'])) {
            throw new ProtocolException($w . ': source.checked YYYY-MM-DD');
        }
    }

    /** @param mixed $t */
    private static function text($t, int $max, bool $lines, string $what): void
    {
        if (!is_string($t) || trim($t) === '' || strlen($t) > $max || preg_match('//u', $t) !== 1
            || preg_match($lines ? '/[\x00-\x09\x0b-\x1f\x7f]/' : '/[\x00-\x1f\x7f]/', $t) === 1) {
            throw new ProtocolException($what . ': 1..' . $max . ' B of UTF-8 text');
        }
    }

    /** @param mixed $d */
    private static function isDate($d): bool
    {
        return is_string($d) && preg_match('/\A([0-9]{4})-([0-9]{2})-([0-9]{2})\z/', $d, $m) === 1
            && checkdate((int) $m[2], (int) $m[3], (int) $m[1]);
    }

    /** @param array<mixed> $a */
    private static function isList(array $a): bool
    {
        return $a === [] || array_keys($a) === range(0, count($a) - 1);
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
