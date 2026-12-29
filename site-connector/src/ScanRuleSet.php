<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\ScanRules;

/**
 * Compiled scan-rules/1 document (SLICE-4 §3, §9). No WordPress needed (also used offline by tools/scan-fp-gate.php).
 *
 * Every rule runs as its own preg_match. Joining the rules of a subject into one alternation was measured slower: a big
 * alternation loses PCRE's first/required code unit search (memchr), so it is 2–3× slower with the JIT and ≈ 10× slower
 * without it (PHP builds without PCRE JIT exist, MAMP's PHP 8.3 is one). A rule that does not compile is skipped and
 * listed in $broken (reported in the scan result). A PCRE error (backtrack limit 1 000 000, JIT stack) is counted by the
 * caller as "not scanned", never as a pass.
 *
 * Subjects of content rules: php (PHP-executable file), code (other code-like file), htaccess, ini, media (first and last
 * 4 KiB of a media file in uploads), value (database value: option, snippet code). Applicability by the rule's `files`:
 * php → php, value; code/null → php, code, htaccess, ini, value; any → all; htaccess → htaccess; ini → ini.
 * Layers htaccess and ini add to their subject. Other layers are matched by match($layer, $subject).
 */
final class ScanRuleSet
{
    public const BACKTRACK_LIMIT = 1000000;
    public const SUBJECTS = ['php', 'code', 'htaccess', 'ini', 'media', 'value'];

    /** @var array<string,array<string,mixed>> id => rule */
    public array $rules = [];
    public string $version;
    public string $digest;
    /** @var string[] ids of rules whose pattern does not compile */
    public array $broken = [];
    /** @var array<string,string> id => compiled regex */
    private array $re = [];
    /** @var array<string,array<int,array{re:string,ids:string[]}>> subject or layer => groups */
    private array $groups = [];

    /** @param array<string,mixed> $doc a validated scan-rules/1 document */
    public function __construct(array $doc)
    {
        ScanRules::validate($doc);
        $this->version = (string) $doc['version'];
        $this->digest = ScanRules::digest($doc);
        @ini_set('pcre.backtrack_limit', (string) self::BACKTRACK_LIMIT);
        $bySubject = [];
        foreach ($doc['rules'] as $r) {
            $id = (string) $r['id'];
            $this->rules[$id] = $r;
            if ($r['pattern'] === null || $r['layer'] === 'struct') {
                continue;
            }
            $re = '~' . $r['pattern'] . '~' . $r['flags'];
            if (@preg_match($re, '') === false) {
                $this->broken[] = $id;
                continue;
            }
            $this->re[$id] = $re;
            foreach (self::subjectsOf($r) as $s) {
                $bySubject[$s][] = $id;
            }
        }
        foreach ($bySubject as $s => $ids) {
            $this->groups[$s] = $this->group($ids);
        }
    }

    /** @param array<string,mixed> $r @return string[] */
    private static function subjectsOf(array $r): array
    {
        switch ($r['layer']) {
            case 'content':
                switch ($r['files']) {
                    case 'php':
                        return ['php', 'value'];
                    case 'any':
                        return self::SUBJECTS;
                    case 'htaccess':
                        return ['htaccess'];
                    case 'ini':
                        return ['ini'];
                    default:
                        return ['php', 'code', 'htaccess', 'ini', 'value'];
                }
            case 'htaccess':
                return ['htaccess'];
            case 'ini':
                return ['ini'];
            default:
                return ['layer:' . $r['layer']];
        }
    }

    /** One group per rule (see the class comment). @param string[] $ids @return array<int,array{re:string,ids:string[]}> */
    private function group(array $ids): array
    {
        $out = [];
        foreach ($ids as $id) {
            $out[] = ['re' => $this->re[$id], 'ids' => [$id]];
        }
        return $out;
    }

    /**
     * Content rules for a subject (php, code, htaccess, ini, media, value).
     * @return array<int,array{id:string,off:int,len:int}> one hit per rule (its first match), in rule order of the groups
     */
    public function content(string $subject, string $data, int &$errors): array
    {
        return $this->run($this->groups[$subject] ?? [], $data, $errors);
    }

    /** Rules of a non-content layer (name, path, allow, option_name, …). @return array<int,array{id:string,off:int,len:int}> */
    public function match(string $layer, string $subject, int &$errors): array
    {
        return $this->run($this->groups['layer:' . $layer] ?? [], $subject, $errors);
    }

    /** @return string[] ids of matching rules of a layer (no offsets) */
    public function ids(string $layer, string $subject): array
    {
        $e = 0;
        return array_map(static function (array $h): string {
            return $h['id'];
        }, $this->match($layer, $subject, $e));
    }

    /** Single rule (struct rules with a pattern, fixtures). Null: PCRE error. */
    public function test(string $id, string $subject): ?bool
    {
        $re = $this->re[$id] ?? null;
        if ($re === null) {
            $r = $this->rules[$id] ?? null;
            if ($r === null || $r['pattern'] === null) {
                return false;
            }
            $re = '~' . $r['pattern'] . '~' . $r['flags'];
            $this->re[$id] = $re;
        }
        $m = @preg_match($re, $subject);
        return $m === false ? null : $m === 1;
    }

    /** @param array<int,array{re:string,ids:string[]}> $groups @return array<int,array{id:string,off:int,len:int}> */
    private function run(array $groups, string $data, int &$errors): array
    {
        $hits = [];
        foreach ($groups as $g) {
            $m = @preg_match($g['re'], $data);
            if ($m === 0) {
                continue;
            }
            if ($m === false && count($g['ids']) === 1) {
                $errors++;
                continue;
            }
            // a hit (or an error of the joined pattern): each rule of the group alone
            foreach ($g['ids'] as $id) {
                $mm = [];
                $r = @preg_match($this->re[$id], $data, $mm, PREG_OFFSET_CAPTURE);
                if ($r === false) {
                    $errors++;
                } elseif ($r === 1) {
                    $hits[] = ['id' => $id, 'off' => (int) $mm[0][1], 'len' => strlen((string) $mm[0][0])];
                }
            }
        }
        return $hits;
    }

    /** @return array<string,mixed> */
    public function rule(string $id): array
    {
        return $this->rules[$id];
    }

    public function has(string $id): bool
    {
        return isset($this->rules[$id]);
    }

    /** „Pewne” (true) or „Podejrzane”/info (false) on a date (Y-m-d). */
    public function certain(string $id, string $date): bool
    {
        $r = $this->rules[$id] ?? null;
        return $r !== null && $r['strength'] === 'strong' && !ScanRules::detectOnly($r, $date);
    }
}
