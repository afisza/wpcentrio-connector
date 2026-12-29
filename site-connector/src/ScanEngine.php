<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\ScanContext;

/**
 * File part of the security scan (SLICE-4 §3, §4.2, §4.5, §8), without WordPress: used by ScanJob on the site and by
 * tools/scan-fp-gate.php offline. It reads bytes and matches them; it never includes, evaluates, unserializes or runs
 * anything it reads, and makes no request.
 *
 * One call of file() gives the manifest entry of a file (SLICE-4-INTERFACES §2.2), its findings (with the file's stat)
 * and its auto_prepend/append targets (.user.ini, php.ini, .htaccess). Paths are relative to the WordPress root,
 * "/"-separated; $layout names the content directories relative to the same root.
 */
final class ScanEngine
{
    public const HEAD = 4096;
    /** Files above this size are listed with h null (counted as skipped_large): never core or plugin files. */
    public const MAX_HASH = 268435456;
    public const EXCERPT = 160;
    public const DROPINS = ['advanced-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php', 'object-cache.php',
        'php-error.php', 'fatal-error-handler.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php'];
    private const PHP_RE = '/\.(?:php[0-9]?|phtml|pht|phps|phar)\z/i';
    private const CODE_RE = '/\.(?:js|mjs|html?|txt|json|svg|ini|dat|cache|ico|inc|htaccess|xml|sh|py|pl|cgi)\z/i';
    private const MEDIA_RE = '/\.(?:jpe?g|png|gif|webp|avif|bmp|tiff?|heic|ico|mp4|m4v|mov|webm|avi|mkv|wmv|flv|mpe?g|mp3|wav|ogg|oga|m4a|flac|aac|woff2?|ttf|otf|eot|pdf|zip|gz|tgz|bz2|xz|rar|7z|tar)\z/i';
    /** No excerpt from these files (§4.5). */
    /** Version of what the engine extracts from a file; part of the quick-scan cache key (a new engine reads every file again).
     *  3 (connector 0.7.1): kb.haz.offscreen carries detail.honeypot when the hit is a honeypot/screen-reader CSS block.
     *  4 (connector 0.7.2): a released guard copy in mu-plugins (build manifest guard_released) is own, not struct.mu_unknown. */
    public const VERSION = 4;
    private const SECRET_FILE_RE = '~(?:^|/)(?:wp-config\.php|\.env|\.user\.ini|debug\.log|[^/]*\.ini)\z~i';

    private ScanRuleSet $rules;
    private int $maxBytes;
    /** @var array<string,string> content, plugins, themes, mu, uploads, languages (relative, no trailing "/") */
    private array $layout;
    /** drop-in basename => plugin dirs that ship a file of that name (set by the job) @var array<string,string[]> */
    public array $dropinShippers = [];
    /** also run content rules (malware_scan); false = hashes only (integrity) */
    public bool $malware = true;
    public string $today;
    /** absolute WordPress root (realpath, no trailing "/"), so absolute prepend targets inside it become relative */
    public ?string $root = null;
    /**
     * files this connector installed itself (its guard in mu-plugins): rel => sha256 or list of sha256 (this package's guard
     * and the released ones); byte-identical copies are not "unknown"
     * @var array<string,string|string[]>
     */
    public array $own = [];

    /** @param array<string,string> $layout */
    public function __construct(ScanRuleSet $rules, int $maxBytes, array $layout)
    {
        $this->rules = $rules;
        $this->maxBytes = $maxBytes;
        $this->layout = $layout + ['content' => 'wp-content', 'plugins' => 'wp-content/plugins', 'themes' => 'wp-content/themes',
            'mu' => 'wp-content/mu-plugins', 'uploads' => 'wp-content/uploads', 'languages' => 'wp-content/languages'];
        $this->today = gmdate('Y-m-d');
    }

    public function rules(): ScanRuleSet
    {
        return $this->rules;
    }

    /** @return array<string,string> */
    public function layout(): array
    {
        return $this->layout;
    }

    private static function under(string $rel, string $dir): bool
    {
        return $dir !== '' && strncmp($rel, $dir . '/', strlen($dir) + 1) === 0;
    }

    /** Manifest kind of a path (SLICE-4-INTERFACES §2.2). */
    public function kind(string $rel): string
    {
        if (strncmp($rel, 'wp-admin/', 9) === 0 || strncmp($rel, 'wp-includes/', 12) === 0) {
            return 'core';
        }
        $L = $this->layout;
        foreach (['plugins' => 'plugin:', 'themes' => 'theme:'] as $k => $prefix) {
            if (self::under($rel, $L[$k])) {
                $rest = substr($rel, strlen($L[$k]) + 1);
                $slash = strpos($rest, '/');
                if ($slash === false) {
                    return $rest === 'index.php' || ($k === 'plugins' && preg_match('/\.php\z/i', $rest) !== 1) || $k === 'themes' ? 'other' : $prefix . $rest;
                }
                return $prefix . substr($rest, 0, $slash);
            }
        }
        if (self::under($rel, $L['mu'])) {
            return 'mu';
        }
        if (self::under($rel, $L['uploads'])) {
            return 'uploads';
        }
        if (self::under($rel, $L['content'])) {
            $rest = substr($rel, strlen($L['content']) + 1);
            return strpos($rest, '/') === false && in_array($rest, self::DROPINS, true) ? 'dropin' : 'other';
        }
        return 'root';
    }

    public static function isPhp(string $rel): bool
    {
        return preg_match(self::PHP_RE, $rel) === 1;
    }

    /** Content subject of a file: php, htaccess, ini, code, media (uploads media: head/tail only) or '' (hash only). */
    public function subject(string $rel, string $kind): string
    {
        $base = basename($rel);
        if (self::isPhp($rel)) {
            return 'php';
        }
        if ($base === '.htaccess') {
            return 'htaccess';
        }
        if ($base === '.user.ini' || preg_match('/\.ini\z/i', $base) === 1) {
            return 'ini';
        }
        if ($kind === 'uploads' && preg_match(self::MEDIA_RE, $base) === 1 && preg_match('/\.ico\z/i', $base) !== 1) {
            return 'media';
        }
        if (preg_match(self::CODE_RE, $base) === 1 || strpos(ltrim($base, '.'), '.') === false) {
            return 'code';
        }
        return '';
    }

    /**
     * Scan one file. $st = lstat() of it. $cached: a quick-scan cache entry that still matches (size, mtime, ctime, rules).
     * @param array<string|int,mixed> $st
     * @return array{entry:array<string,mixed>,findings:array<int,array<string,mixed>>,prepend:string[],read:int,hashed:bool,large:bool,unreadable:bool,pcre:int,cache:array<string,mixed>|null}
     */
    public function file(string $abs, string $rel, array $st, bool $isLink): array
    {
        $kind = $this->kind($rel);
        $entry = self::pathField($rel, 'p') + ['s' => (int) $st['size'], 'm' => (int) $st['mtime'], 'c' => (int) $st['ctime'], 'h' => null, 'k' => $kind];
        $out = ['entry' => $entry, 'findings' => [], 'prepend' => [], 'read' => 0, 'hashed' => false, 'large' => false, 'unreadable' => false, 'pcre' => 0,
            'cache' => null];
        $errors = 0;
        $hits = [];
        if ($isLink) {
            $out['entry']['l'] = 1;
            if ($this->malware) {
                $hits = $this->nameHits($rel, $errors);
                $out['findings'] = $this->build($rel, $st, null, null, $hits, $kind);
            }
            $out['pcre'] = $errors;
            return $out;
        }
        $size = (int) $st['size'];
        $subject = $this->subject($rel, $kind);
        $data = null;
        $sha = null;
        if ($subject === 'media') {
            $data = self::headTail($abs, $size);
            if ($data === null) {
                $out['unreadable'] = true;
            } else {
                $out['read'] = strlen($data);
            }
        } elseif ($subject !== '' && $size <= $this->maxBytes && ($this->malware || $subject === 'ini' || $subject === 'htaccess')) {
            $data = @file_get_contents($abs);
            if (!is_string($data)) {
                $data = null;
                $out['unreadable'] = true;
            } else {
                $out['read'] = strlen($data);
                $sha = hash('sha256', $data);
                $out['hashed'] = true;
            }
        } elseif ($size <= self::MAX_HASH) {
            $h = @hash_file('sha256', $abs);
            if (!is_string($h)) {
                $out['unreadable'] = true;
            } else {
                $sha = $h;
                $out['hashed'] = true;
                $out['read'] = $size;
            }
            $out['large'] = $subject !== '' && $subject !== 'media' && $size > $this->maxBytes;
        } else {
            $out['large'] = true;
        }
        if ($out['unreadable']) {
            $out['entry']['u'] = 1;
        }
        $out['entry']['h'] = $sha;
        if ($subject === 'ini' || $subject === 'htaccess') {
            $out['prepend'] = $data !== null ? self::prependTargets($data, $subject, $rel, $this->root) : [];
        }
        if (!$this->malware) {
            $out['pcre'] = $errors;
            return $out;
        }
        $hits = $this->nameHits($rel, $errors);
        $struct = $this->structHits($rel, $kind, $subject, $size, $data, $out['prepend'], $sha);
        if ($data !== null && $subject !== '') {
            foreach ($this->rules->content($subject, $data, $errors) as $h) {
                $hits[] = $h;
            }
        }
        $findings = $this->build($rel, $st, $sha, $data, $hits, $kind);
        foreach ($struct as $s) {
            $findings[] = $this->finding($s[0], $rel, $st, $sha, $s[1], null, $s[2]);
        }
        if ($out['unreadable'] || $errors > 0) {
            $findings[] = $this->finding('struct.not_scanned', $rel, $st, $sha, null, null, ['reason' => $out['unreadable'] ? 'unreadable' : 'pcre']);
        }
        $out['findings'] = $this->allowAndResidue($rel, $size, $findings, $errors);
        $out['pcre'] = $errors;
        return $out;
    }

    /** @return array<int,array{id:string,off:int,len:int}> name (basename) and path ("/" + rel) rules */
    private function nameHits(string $rel, int &$errors): array
    {
        $hits = [];
        foreach ($this->rules->match('name', basename($rel), $errors) as $h) {
            $hits[] = ['id' => $h['id'], 'off' => -1, 'len' => 0];
        }
        foreach ($this->rules->match('path', '/' . $rel, $errors) as $h) {
            $hits[] = ['id' => $h['id'], 'off' => -1, 'len' => 0];
        }
        return $hits;
    }

    /**
     * Built-in structural rules of a file. @param string[] $prepend
     * @return array<int,array{0:string,1:int|null,2:array<string,mixed>|null}> [rule id, line, detail]
     */
    private function structHits(string $rel, string $kind, string $subject, int $size, ?string $data, array $prepend, ?string $sha = null): array
    {
        $L = $this->layout;
        $base = basename($rel);
        $out = [];
        $php = $subject === 'php';
        $l10n = substr($base, -9) === '.l10n.php';
        if ($kind === 'uploads' && $php) {
            $out[] = ['struct.uploads_php', null, null];
        }
        if ($kind === 'mu' && $php) {
            $ours = false;
            if (isset($this->own[$rel]) && is_string($sha)) {
                foreach ((array) $this->own[$rel] as $h) {
                    if (is_string($h) && hash_equals($h, $sha)) {
                        $ours = true;
                        break;
                    }
                }
            }
            if (dirname($rel) === $L['mu'] && !$ours) {
                $out[] = ['struct.mu_unknown', null, null];
            }
            if ($size > 102400) {
                $out[] = ['struct.mu_big', null, ['size' => $size]];
            }
        }
        if ($kind === 'dropin') {
            $out[] = ['struct.dropin', null, ['dropin' => $base, 'shipped_by' => array_values($this->dropinShippers[$base] ?? [])]];
        }
        if ($base === 'wp-config.php' && $rel !== 'wp-config.php') {
            $out[] = ['struct.second_install', null, ['dir' => dirname($rel)]];
        }
        if ($php && self::under($rel, $L['content']) && $size >= 1048576 && !$l10n) {
            $out[] = ['struct.big_php', null, ['size' => $size]];
        }
        // first line > 200 characters of PHP code (not HTML templates, not build "<?php return array(…)" asset files)
        if ($php && $data !== null && !$l10n && substr($base, -10) !== '.asset.php' && strncasecmp($data, '<?php', 5) === 0
            && preg_match('/\A<\?php\s+return\s+(?:array\s*\(|\[)/i', $data) !== 1) {
            $nl = strpos($data, "\n");
            $first = $nl === false ? strlen($data) : $nl;
            if ($first > 200) {
                $out[] = ['struct.long_first_line', 1, ['length' => $first]];
            }
        }
        if ($php && $size >= 150 && $size <= 250 && !$l10n
            && ($kind === 'uploads' || self::under($rel, $L['languages']) || (strpos($kind, 'theme:') === 0))) {
            $out[] = ['struct.small_dropper', null, ['size' => $size]];
        }
        if ($subject === 'media' && $data !== null) {
            if (stripos($data, '<?php') !== false) {
                $out[] = ['struct.media_php', null, null];
            } elseif (strpos($data, '<?=') !== false) {
                $out[] = ['struct.media_short_tag', null, null];
            }
        }
        foreach ($prepend as $t) {
            if (!self::isWordfenceWaf($t)) {
                $out[] = ['struct.prepend', null, ['target' => $t]];
            }
        }
        if ($base === 'wp-config.php' && $data !== null) {
            foreach (self::configIncludes($data) as [$line, $target]) {
                $out[] = ['struct.wpconfig_include', $line, ['target' => $target]];
            }
        }
        return $out;
    }

    /** Is an absolute directive value in a temporary directory (/tmp, /var/tmp, /dev/shm, also through a symbolic link)? */
    public static function inTempDir(string $value): bool
    {
        $re = '~\A/(?:private/)?(?:tmp|var/tmp|dev/shm)/~i';
        $v = str_replace('\\', '/', $value);
        $real = str_replace('\\', '/', (string) @realpath($value));
        return preg_match($re, $v) === 1 || ($real !== '' && preg_match($re, $real) === 1);
    }

    public static function isWordfenceWaf(string $target): bool
    {
        return preg_match('~(?:^|/)wordfence-waf\.php\z~i', $target) === 1;
    }

    /**
     * include/require in wp-config.php other than wp-settings.php and the allow-listed WAF loaders (MalCare, Wordfence).
     * @return array<int,array{0:int,1:string}> [line, basename of the target or "?"]
     */
    public static function configIncludes(string $data): array
    {
        $out = [];
        if (preg_match_all('/\b(?:include|require)(?:_once)?\b\s*\(?\s*([^;]{0,300});/i', $data, $m, PREG_OFFSET_CAPTURE | PREG_SET_ORDER) === false) {
            return [[1, '?']];
        }
        foreach ($m as $hit) {
            $arg = (string) $hit[1][0];
            if (preg_match('~wp-settings\.php|malcare-waf\.php|wordfence-waf\.php~i', $arg) === 1) {
                continue;
            }
            $line = substr_count($data, "\n", 0, (int) $hit[0][1]) + 1;
            // the line must not be a comment
            $ls = strrpos(substr($data, 0, (int) $hit[0][1]), "\n");
            $prefix = trim(substr($data, $ls === false ? 0 : $ls + 1, (int) $hit[0][1] - ($ls === false ? 0 : $ls + 1)));
            if ($prefix !== '' && ($prefix[0] === '#' || substr($prefix, 0, 2) === '//' || $prefix[0] === '*' || substr($prefix, 0, 2) === '/*')) {
                continue;
            }
            $t = preg_match('~[\'"]([^\'"]*)[\'"]~', $arg, $q) === 1 ? basename($q[1]) : '?';
            $out[] = [$line, self::ascii($t, 80)];
        }
        return $out;
    }

    /**
     * auto_prepend_file / auto_append_file directives of a .user.ini, php.ini or .htaccess, resolved to a path relative to
     * the WordPress root when inside it ("<outside>/<basename>" otherwise, "" = directive with an empty value).
     * @return string[]
     */
    public static function prependTargets(string $data, string $subject, string $rel, ?string $root = null): array
    {
        $re = $subject === 'htaccess'
            ? '/^\s*php_(?:admin_)?value\s+auto_(?:prepend|append)_file\s+("[^"\r\n]*"|\'[^\'\r\n]*\'|\S+)/im'
            : '/^\s*auto_(?:prepend|append)_file\s*=\s*("[^"\r\n]*"|\'[^\'\r\n]*\'|[^;\r\n]*)/im';
        $out = [];
        if (preg_match_all($re, $data, $m) > 0) {
            foreach ($m[1] as $v) {
                $v = trim(trim((string) $v), '"\'');
                if ($v === '' || strtolower($v) === 'none') {
                    continue;
                }
                $out[] = self::relTarget($v, dirname($rel) === '.' ? '' : dirname($rel), $root);
            }
        }
        return array_values(array_unique($out));
    }

    /** A directive's target as a path relative to the root (best effort; absolute paths outside → "<outside>/<basename>"). */
    public static function relTarget(string $target, string $dirRel, ?string $root = null): string
    {
        $t = str_replace('\\', '/', $target);
        if ($t !== '' && $t[0] === '/') {
            if ($root !== null) {
                $r = rtrim($root, '/') . '/';
                // as written, or resolved (the directive may name the root through a symbolic link)
                foreach ([$t, str_replace('\\', '/', (string) @realpath($t))] as $c) {
                    if ($c !== '' && strncmp($c, $r, strlen($r)) === 0) {
                        return self::normal(substr($c, strlen($r)));
                    }
                }
            }
            return '<outside>/' . self::ascii(basename($t), 120);
        }
        return self::normal(($dirRel === '' ? '' : $dirRel . '/') . $t);
    }

    private static function normal(string $p): string
    {
        $parts = [];
        foreach (explode('/', $p) as $s) {
            if ($s === '' || $s === '.') {
                continue;
            }
            if ($s === '..') {
                if ($parts === []) {
                    return '<outside>/' . self::ascii(basename($p), 120);
                }
                array_pop($parts);
                continue;
            }
            $parts[] = $s;
        }
        return implode('/', $parts);
    }

    /**
     * Allow rules never hide a strong content hit (§8); 0-byte files hit only by a name/path rule are host-cleanup residue,
     * except the SC 0-byte markers and mu-plugins/wp-defence.php.
     * @param array<int,array<string,mixed>> $findings
     * @return array<int,array<string,mixed>>
     */
    private function allowAndResidue(string $rel, int $size, array $findings, int $errors): array
    {
        $allow = $this->rules->ids('allow', '/' . $rel);
        if (in_array('allow.temp_write_test', $allow, true) && $size !== 0) {
            $allow = array_values(array_diff($allow, ['allow.temp_write_test']));
        }
        $out = [];
        foreach ($findings as $f) {
            $r = $this->rules->has((string) $f['rule']) ? $this->rules->rule((string) $f['rule']) : null;
            $content = $r !== null && in_array($r['layer'], ['content', 'htaccess', 'ini'], true);
            if ($allow !== [] && !($content && $r['strength'] === 'strong') && $f['rule'] !== 'struct.not_scanned') {
                continue;
            }
            if ($size === 0 && $r !== null && $r['strength'] === 'strong' && in_array($r['layer'], ['name', 'path', 'struct'], true)
                && $f['rule'] !== 'kb.sc.marker_files' && substr($rel, -strlen('/wp-defence.php')) !== '/wp-defence.php') {
                $f['detail'] = ['rule' => $f['rule']];
                $f['rule'] = 'struct.host_residue';
                $f['layer'] = 'struct';
            }
            $out[] = $f;
        }
        if (in_array('allow.virusdie', $allow, true)) {
            $out[] = ['rule' => 'allow.virusdie', 'layer' => 'allow'] + $this->stub($rel);
        }
        return $out;
    }

    /** @return array<string,mixed> */
    private function stub(string $rel): array
    {
        return self::pathField($rel, 'path') + ['line' => null, 'excerpt' => null, 'sha256' => null, 'size' => null, 'mtime' => null, 'ctime' => null,
            'mode' => null, 'uid' => null, 'detail' => null];
    }

    /**
     * @param array<int,array{id:string,off:int,len:int}> $hits
     * @param array<string|int,mixed> $st
     * @return array<int,array<string,mixed>>
     */
    private function build(string $rel, array $st, ?string $sha, ?string $data, array $hits, string $kind): array
    {
        $out = [];
        $seen = [];
        foreach ($hits as $h) {
            if (isset($seen[$h['id']])) {
                continue;
            }
            $seen[$h['id']] = true;
            $line = null;
            $excerpt = null;
            if ($h['off'] >= 0 && $data !== null) {
                $line = substr_count($data, "\n", 0, $h['off']) + 1;
                if (preg_match(self::SECRET_FILE_RE, $rel) !== 1) {
                    $excerpt = self::excerpt($data, $h['off'], $h['len']);
                }
            }
            $detail = null;
            if ($h['id'] === 'kb.haz.offscreen' && $h['off'] >= 0 && $data !== null) {
                // a honeypot field / screen-reader text, not a hidden link block: the App shows it as info (0.7.1)
                $sel = ScanContext::honeypot($data, (int) $h['off']);
                // "checked": the full file was looked at (no honeypot), so the App does not fall back to the excerpt
                $detail = $sel === null ? ['checked' => 'context'] : ['honeypot' => self::ascii($sel, 100)];
            }
            $out[] = $this->finding($h['id'], $rel, $st, $sha, $line, $excerpt, $detail);
        }
        return $out;
    }

    /**
     * @param array<string|int,mixed> $st
     * @param array<string,mixed>|null $detail
     * @return array<string,mixed>
     */
    public function finding(string $rule, string $rel, array $st, ?string $sha, ?int $line, ?string $excerpt, ?array $detail): array
    {
        $r = $this->rules->has($rule) ? $this->rules->rule($rule) : ['layer' => 'struct'];
        return ['rule' => $rule, 'layer' => (string) $r['layer']] + self::pathField($rel, 'path') + [
            'line' => $line, 'excerpt' => $excerpt, 'sha256' => $sha, 'size' => (int) $st['size'], 'mtime' => (int) $st['mtime'],
            'ctime' => (int) $st['ctime'], 'mode' => sprintf('%04o', (int) $st['mode'] & 07777), 'uid' => (int) $st['uid'],
            'detail' => $detail,
        ];
    }

    /** {"p": path} or {"pb": b64u} for a name that is not valid UTF-8. @return array<string,string> */
    public static function pathField(string $rel, string $key): array
    {
        return preg_match('//u', $rel) === 1 ? [$key => $rel] : ['pb' => Bytes::b64u($rel)];
    }

    /** First and last 4 KiB of a file (media in uploads). */
    private static function headTail(string $abs, int $size): ?string
    {
        $h = @fopen($abs, 'rb');
        if ($h === false) {
            return null;
        }
        $head = (string) fread($h, self::HEAD);
        $tail = '';
        if ($size > 2 * self::HEAD) {
            fseek($h, -self::HEAD, SEEK_END);
            $tail = "\n" . (string) fread($h, self::HEAD);
        } elseif ($size > self::HEAD) {
            $tail = (string) fread($h, self::HEAD);
        }
        fclose($h);
        return $head . $tail;
    }

    /**
     * Excerpt ≤ 160 bytes around a match (§4.5): control and bidi characters escaped, invalid UTF-8 escaped, base64/hex runs
     * of 64+ characters shortened (…[2048 B base64]…), e-mail local parts removed.
     */
    public static function excerpt(string $data, int $off, int $len): string
    {
        $len = max(1, min($len, 100));
        $ls = max(0, $off - 512);
        $left = self::tokens(self::shorten(substr($data, $ls, $off - $ls)));
        $mid = self::tokens(self::shorten(substr($data, $off, $len)));
        $right = self::tokens(self::shorten((string) substr($data, $off + $len, 512)));
        $out = '';
        foreach ($mid as $t) {
            if (strlen($out) + strlen($t) > 100) {
                break;
            }
            $out .= $t;
        }
        $pre = '';
        for ($i = count($left) - 1; $i >= 0 && strlen($pre) + strlen($left[$i]) <= 40; $i--) {
            $pre = $left[$i] . $pre;
        }
        $out = $pre . $out;
        foreach ($right as $t) {
            if (strlen($out) + strlen($t) > self::EXCERPT) {
                break;
            }
            $out .= $t;
        }
        return $out;
    }

    private static function shorten(string $raw): string
    {
        $raw = (string) preg_replace_callback('~[A-Za-z0-9+/=_-]{64,}~', static function (array $m): string {
            return '…[' . strlen($m[0]) . ' B ' . (ctype_xdigit($m[0]) ? 'hex' : 'base64') . ']…';
        }, $raw);
        return (string) preg_replace('/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/', '…@$1', $raw);
    }

    /** Escape control characters (\xNN), invalid UTF-8 bytes (\xNN) and bidi controls (\u{NNNN}); keeps \t. */
    public static function escape(string $s): string
    {
        return implode('', self::tokens($s));
    }

    /** @return string[] characters and escapes */
    private static function tokens(string $s): array
    {
        $out = [];
        $n = strlen($s);
        for ($i = 0; $i < $n;) {
            $c = ord($s[$i]);
            if ($c < 0x80) {
                $out[] = ($c < 0x20 && $c !== 0x09) || $c === 0x7f ? sprintf('\\x%02x', $c) : ($c === 0x5c ? '\\\\' : $s[$i]);
                $i++;
                continue;
            }
            $len = $c >= 0xf0 && $c <= 0xf4 ? 4 : ($c >= 0xe0 && $c <= 0xef ? 3 : ($c >= 0xc2 && $c <= 0xdf ? 2 : 0));
            $ch = $len > 0 ? substr($s, $i, $len) : '';
            if ($len === 0 || strlen($ch) !== $len || preg_match('//u', $ch) !== 1) {
                $out[] = sprintf('\\x%02x', $c);
                $i++;
                continue;
            }
            $cp = self::codepoint($ch);
            if (($cp >= 0x202a && $cp <= 0x202e) || ($cp >= 0x2066 && $cp <= 0x2069) || $cp === 0x200e || $cp === 0x200f || $cp === 0x061c
                || $cp === 0xfeff || ($cp >= 0x80 && $cp <= 0x9f) || $cp === 0x2028 || $cp === 0x2029) {
                $out[] = sprintf('\\u{%04x}', $cp);
            } else {
                $out[] = $ch;
            }
            $i += $len;
        }
        return $out;
    }

    private static function codepoint(string $ch): int
    {
        $b = array_values(unpack('C*', $ch));
        switch (count($b)) {
            case 2:
                return (($b[0] & 0x1f) << 6) | ($b[1] & 0x3f);
            case 3:
                return (($b[0] & 0x0f) << 12) | (($b[1] & 0x3f) << 6) | ($b[2] & 0x3f);
            default:
                return (($b[0] & 0x07) << 18) | (($b[1] & 0x3f) << 12) | (($b[2] & 0x3f) << 6) | ($b[3] & 0x3f);
        }
    }

    /** Printable ASCII, at most $max bytes. */
    public static function ascii(string $s, int $max): string
    {
        return substr((string) preg_replace('/[^\x20-\x7e]/', '?', $s), 0, $max);
    }

    /**
     * Findings of a database value (option, snippet, post, trigger): content rules for subject "value" plus a layer's own
     * rules. DB evidence = ref, length, SHA-256 of the value, line; an excerpt unless the value looks secret.
     * @return array<int,array<string,mixed>>
     */
    public function value(string $ref, string $value, ?string $layer, bool $content, bool $secret, int &$errors, ?array $detail = null): array
    {
        $hits = [];
        if ($content) {
            $hits = $this->rules->content('value', $value, $errors);
        }
        if ($layer !== null) {
            foreach ($this->rules->match($layer, $value, $errors) as $h) {
                $hits[] = $h;
            }
        }
        $out = [];
        $seen = [];
        $sha = hash('sha256', $value);
        foreach ($hits as $h) {
            if (isset($seen[$h['id']])) {
                continue;
            }
            $seen[$h['id']] = true;
            $out[] = self::dbFinding($this->rules, $h['id'], $ref, $sha, strlen($value), substr_count($value, "\n", 0, $h['off']) + 1,
                $secret ? null : self::excerpt($value, $h['off'], $h['len']), $detail);
        }
        return $out;
    }

    /** @param array<string,mixed>|null $detail @return array<string,mixed> */
    public static function dbFinding(ScanRuleSet $rules, string $rule, string $ref, ?string $sha, ?int $size, ?int $line, ?string $excerpt, ?array $detail): array
    {
        $layer = $rules->has($rule) ? (string) $rules->rule($rule)['layer'] : 'struct';
        return ['rule' => $rule, 'layer' => $layer, 'ref' => self::refField($ref), 'line' => $line, 'excerpt' => $excerpt, 'sha256' => $sha,
            'size' => $size, 'mtime' => null, 'ctime' => null, 'mode' => null, 'uid' => null, 'detail' => $detail];
    }

    /** A ref as valid UTF-8 (≤ 300 bytes; invalid bytes escaped). */
    public static function refField(string $ref): string
    {
        $r = preg_match('//u', $ref) === 1 ? $ref : self::escape($ref);
        if (strlen($r) > 300) {
            $r = substr($r, 0, 300);
            while ($r !== '' && preg_match('//u', $r) !== 1) {
                $r = substr($r, 0, -1);
            }
        }
        return $r;
    }
}
