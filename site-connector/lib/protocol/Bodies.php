<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Command bodies of slice 2 (SLICE-2 §2.1): builders (canonical JSON bytes, for the
 * Validator, which builds every R2 body) and strict parsers (for the connector, check 19).
 * Parsers throw ProtocolException on anything that does not match exactly; the connector
 * answers that with a signed E_SCHEMA.
 *
 * Field rules:
 *  - plan_id        "plan_" + canonical UUID (lower case), as the App's public ids
 *  - component      Grant::isComponent(); plugin.update needs "plugin:", theme.update "theme:"
 *  - versions       1–64 chars of [0-9A-Za-z.+_~-], starting with a letter or digit
 *  - package_url    scheme://host[:port] must be one of the allowed origins of the build profile,
 *                   no user info, query or fragment, path ends in ".zip"
 *  - source         "wordpress.org" for https://downloads.wordpress.org, "local-dev" for the dev package host
 *  - size           bytes, 1 .. MAX_PACKAGE (D57: 512 MiB; connectors before 0.9.0 refuse more than MAX_PACKAGE_BEFORE_090)
 *  - hashes / keys  lower-case hex (sha256: 64, probe_key: 64)
 *  - auto_rollback  true  → "grant" {msg, sig} and "guard" {interval_s 10..120, visitor_503 bool} required
 *                   false → "grant" and "guard" absent
 *  - snapshot_op_id / snapshot_sha256  both present, or (slice 2c, D27 "update without a copy") both absent —
 *                   allowed only with auto_rollback false
 *  - reinstall      (slice 4) optional, only `true`: the same version again (from_version == to_version required);
 *                   without it from_version must differ from to_version
 */
final class Bodies
{
    public const MAX_PACKAGE = 536870912;
    /** Connectors before 0.9.0 refuse a larger package; whoever builds a command for them keeps to this. */
    public const MAX_PACKAGE_BEFORE_090 = 104857600;
    public const WPORG_ORIGIN = 'https://downloads.wordpress.org';
    public const DEV_ORIGIN = 'http://127.0.0.1:8130';
    public const SOURCES = [self::WPORG_ORIGIN => 'wordpress.org', self::DEV_ORIGIN => 'local-dev'];
    /**
     * D55 (connector 0.9.0): the package comes from the site's own update mechanism (a paid plugin or theme with its own
     * licence and update server), exactly as with „Aktualizuj” in wp-admin. The body then names no URL, hash or size: the
     * panel cannot choose what is installed, only confirm the version the site itself offers.
     */
    public const SOURCE_SITE = 'site';
    public const REASONS = ['verification_failed', 'guard', 'person'];

    private const VERSION = '/\A[0-9A-Za-z][0-9A-Za-z.+_~-]{0,63}\z/';

    /* ------------------------------------------------------------ builders */

    public static function snapshotCreate(string $planId, string $component, string $expectVersion): string
    {
        $b = ['plan_id' => $planId, 'component' => $component, 'expect_version' => $expectVersion];
        self::checkSnapshotCreate($b);
        return Json::canonical($b);
    }

    /**
     * @param array<string,mixed> $f keys as in the JSON body; grant = ['msg' => b64u, 'sig' => b64u],
     *        guard = ['interval_s' => 20, 'visitor_503' => true]
     */
    public static function update(string $opKind, array $f, array $allowedOrigins = [self::WPORG_ORIGIN]): string
    {
        self::checkUpdate($opKind, $f, $allowedOrigins);
        return Json::canonical($f);
    }

    public static function rollback(string $updateOpId, string $component, string $snapshotSha256Hex, string $reason): string
    {
        $b = ['update_op_id' => $updateOpId, 'component' => $component, 'snapshot_sha256' => $snapshotSha256Hex, 'reason' => $reason];
        self::checkRollback($b);
        return Json::canonical($b);
    }

    /* ------------------------------------------------- slice 3 (SLICE-3 §3) */

    public const BACKUP_KEYS = ['cpu_limit_pct', 'exclude', 'org_pub', 'plan_id', 'prev_set_no', 'scope', 'set_no', 'storage'];
    public const RESTORE_KEYS = ['keep', 'plan_id', 'pre_restore_set_no', 'pre_restore_set_root', 'set_no', 'set_root', 'storage', 'ticket'];
    public const DEFAULT_KEEP = ['wp-config.php', '.htaccess', '.user.ini'];
    public const MAX_LIST = 100;

    /** restore.full ticket.sealed_dek_for_site, base64url: the sealed DekBundle of up to DekBundle::MAX (10000) DEKs. */
    public const SEALED_DEK_B64_MAX = 1400000;

    /** Ticket of restore.full lives at most 15 minutes. */
    public const TICKET_TTL = 900;

    /**
     * backup.run (R2). $f keys exactly BACKUP_KEYS: plan_id, set_no (int ≥ 1), prev_set_no (int < set_no or null),
     * org_pub (b64u X25519, 32 B), storage {host, prefix}, scope {files, db} (at least one true),
     * exclude [patterns, ≤ 100], cpu_limit_pct (5..100).
     * @param array<string,mixed> $f
     * @param string[]|null $storageHosts allow-list of the build (null: not checked)
     */
    public static function backupRun(array $f, ?array $storageHosts = null): string
    {
        self::checkBackupRun($f, $storageHosts, null, null);
        return Json::canonical($f);
    }

    /**
     * @param string[] $storageHosts allow-list of the connector build
     * @return array<string,mixed>
     */
    public static function parseBackupRun(string $body, array $storageHosts, ?string $orgId = null, ?string $siteId = null): array
    {
        $b = self::objectWithLists($body, 4);
        self::checkBackupRun($b, $storageHosts, $orgId, $siteId);
        return $b;
    }

    /** Pull mode: at most this many pre-signed URLs per job.tick, each URL at most URL_MAX bytes, valid ≤ URL_TTL s. */
    public const MAX_TRANSFERS = 32;
    public const URL_MAX = 4096;
    public const URL_TTL = 900;
    /** Header names an upload entry may carry (what the URL is signed for); values ≤ 128 bytes. */
    public const UPLOAD_HEADERS = ['Content-Length', 'If-None-Match', 'x-amz-checksum-sha256'];

    /**
     * job.tick (R0): {"job_op_id": uuid of the backup.run or restore.full}, plus in pull mode (README slice 3 §13) the
     * pre-signed URLs the App hands over for what the previous tick listed in uploads_needed / downloads_needed:
     *   "uploads":   [{"exp": unix, "headers": {"If-None-Match":"*","x-amz-checksum-sha256":"<b64>","Content-Length":"<n>"},
     *                  "name": "o/<hex>"|"sets/<n>.json", "url": "<pre-signed PUT>"}]
     *   "downloads": [{"exp": unix, "name": "…", "url": "<pre-signed GET>"}]
     * Both lists optional (absent = none; an empty list is refused), ≤ MAX_TRANSFERS entries each, one entry per name.
     * The connector still checks every URL against its storage host allow-list and the job's prefix (Storage::checkUrl).
     * @param array<int,array<string,mixed>> $uploads
     * @param array<int,array<string,mixed>> $downloads
     */
    public static function jobTick(string $jobOpId, array $uploads = [], array $downloads = [], ?int $ack = null, bool $cancel = false): string
    {
        $b = ['job_op_id' => $jobOpId];
        if ($uploads !== []) {
            $b['uploads'] = array_values($uploads);
        }
        if ($downloads !== []) {
            $b['downloads'] = array_values($downloads);
        }
        if ($ack !== null) {
            $b['ack'] = $ack;
        }
        if ($cancel) {
            $b['cancel'] = true;
        }
        self::checkJobTick($b);
        return Json::canonical($b);
    }

    /**
     * Slice 4: "ack" (int ≥ 0, highest page seq the App stored) and "cancel": true only for scan jobs; never together
     * with uploads/downloads (those only exist for backup/restore jobs). Absent ack → null, absent cancel → false.
     * @return array{job_op_id:string,uploads:array<int,array<string,mixed>>,downloads:array<int,array<string,mixed>>,ack:int|null,cancel:bool}
     */
    public static function parseJobTick(string $body): array
    {
        if (strlen($body) > 2 * self::MAX_TRANSFERS * (self::URL_MAX + 1024) + 1024) {
            throw new ProtocolException('body: too large');
        }
        $v = Json::decode($body, 6);
        if (!($v instanceof \stdClass)) {
            throw new ProtocolException('body: JSON object');
        }
        $b = json_decode((string) json_encode($v), true);
        if (!is_array($b) || self::isList($b) && $b !== []) {
            throw new ProtocolException('body: JSON object');
        }
        self::checkJobTick($b);
        return ['job_op_id' => $b['job_op_id'], 'uploads' => $b['uploads'] ?? [], 'downloads' => $b['downloads'] ?? [],
            'ack' => $b['ack'] ?? null, 'cancel' => ($b['cancel'] ?? false) === true];
    }

    /* ------------------------------------------------- slice 4 (SLICE-4 §4, SLICE-4-INTERFACES §2) */

    /** Scopes of the immediate diagnose answer (slice 1) and of the scan job (slice 4); never mixed. */
    public const DIAGNOSE_SCOPES = ['inventory', 'environment'];
    public const SCAN_SCOPES = ['db_scan', 'integrity', 'malware_scan'];
    public const SCAN_KEYS = ['cpu_limit_pct', 'max_file_bytes', 'mode', 'rules', 'rules_digest', 'scan_id'];
    public const SCAN_MODES = ['quick', 'full'];
    public const MIN_FILE_BYTES = 65536;
    public const MAX_FILE_BYTES = 16777216;
    /** file.quarantine: at most this many items per command (D57); connectors before 0.9.0 take 50. */
    public const MAX_QUARANTINE = 500;
    public const MAX_QUARANTINE_BEFORE_090 = 50;
    public const QUARANTINE_KEYS = ['items', 'org_pub', 'plan_id', 'scan_id'];
    public const QUARANTINE_ITEM_KEYS = ['finding_id', 'path', 'sha256', 'size'];
    public const FILE_RESTORE_KEYS = ['path', 'plan_id', 'qid', 'reason', 'sha256'];
    public const FILE_RESTORE_REASONS = ['person', 'auto_undo'];

    /**
     * diagnose with a scan (R0, A only): {"scan":{cpu_limit_pct, max_file_bytes, mode, rules, rules_digest, scan_id},
     * "scopes":[subset of SCAN_SCOPES]} (scopes sorted). rules = a scan-rules/1 document, rules_digest = its digest.
     * @param array<string,mixed> $scan
     * @param string[] $scopes
     */
    public static function diagnoseScan(array $scan, array $scopes): string
    {
        $scopes = array_values($scopes);
        sort($scopes, SORT_STRING);
        $b = ['scan' => $scan, 'scopes' => $scopes];
        self::checkDiagnose($b);
        return Json::canonical($b);
    }

    /**
     * Strict parser of every diagnose body. Old bodies {"scopes":[inventory|environment…]} give
     * {scopes (in the fixed order inventory, environment), scan: null, db: null, profile: null}; scan bodies give
     * {scopes (sorted), scan}; slice 5: {"db":{…},"scopes":["db_health"]} gives db, {"profile":{…},"scopes":["profile"]}
     * gives profile (each alone, never mixed with another scope); slice 6: {"scopes":["seo"],"seo":{"urls":[…]}} gives seo (alone too).
     * Slice 10: exactly {"scopes":["login"]} gives scopes ['login'] and null for the rest (login alone, no other key).
     * Every answer has the five keys scopes, scan, db, profile, seo (null when the body has no such object).
     * @return array{scopes:string[],scan:array<string,mixed>|null,db:array<string,mixed>|null,profile:array<string,mixed>|null,seo:array{urls:string[]}|null}
     */
    public static function parseDiagnose(string $body): array
    {
        if (strlen($body) > 1048576) {
            throw new ProtocolException('body: too large');
        }
        $b = ScanRules::plain(Json::decode($body, 10));
        if (!is_array($b) || ($b !== [] && array_keys($b) === range(0, count($b) - 1))) {
            throw new ProtocolException('body: JSON object');
        }
        if (array_key_exists('seo', $b)) {
            return self::checkDiagnoseSeo($b);
        }
        // SLICE-15 (D75): one page of comments or accounts, or the settings the panel can change
        if (array_key_exists('manage', $b)) {
            return ['scopes' => [SiteAction::SCOPE], 'scan' => null, 'db' => null, 'profile' => null, 'seo' => null, 'manage' => SiteAction::parseDiagnose($b)];
        }
        if (array_key_exists('db', $b) || array_key_exists('profile', $b)) {
            return self::checkDiagnoseFive($b) + ['seo' => null];
        }
        // slice 10: {"scopes":["login"]} exactly; login mixed with another scope or field is refused
        if (isset($b['scopes']) && is_array($b['scopes']) && in_array('login', $b['scopes'], true)) {
            self::keys($b, ['scopes'], []);
            if ($b['scopes'] !== ['login']) {
                throw new ProtocolException('scopes: login comes alone');
            }
            return ['scopes' => ['login'], 'scan' => null, 'db' => null, 'profile' => null, 'seo' => null];
        }
        foreach ((array) ($b['scopes'] ?? []) as $s) {
            if ($s === 'db_health' || $s === 'profile' || $s === 'seo') {
                throw new ProtocolException('scopes: ' . (is_string($s) ? $s : '?') . ' needs its own object and comes alone');
            }
        }
        return self::checkDiagnose($b) + ['db' => null, 'profile' => null, 'seo' => null];
    }

    /* ------------------------------------------------- slice 5 (SLICE-5 §2–§6, SLICE-5-INTERFACES §3) */

    public const DB_KEYS = ['audit_id', 'cpu_limit_pct', 'keep_revisions', 'owners', 'owners_digest'];
    public const PROFILE_ARM_KEYS = ['action', 'key', 'profile_id', 'requests', 'ttl_s'];
    public const PROFILE_READ_KEYS = ['action', 'profile_id'];
    /** Cleanup categories (SLICE-5-INTERFACES §3.2); the first six are the "safe" group (may run automatically). */
    public const CLEANUP_SAFE = ['expired_transients', 'auto_drafts', 'revisions', 'spam_comments', 'as_completed', 'as_orphan_logs'];
    public const CLEANUP_CONFIRM = ['trash_posts', 'trash_comments', 'orphan_postmeta', 'orphan_commentmeta', 'orphan_termmeta', 'as_failed',
        'autoload_off'];
    public const CLEANUP_KEYS = ['audit_id', 'categories', 'cpu_limit_pct', 'plan_id', 'undo'];
    public const UNDO_KEYS = ['plan_id', 'undo_id'];
    public const OPTIMIZE_KEYS = ['audit_id', 'plan_id', 'tables'];
    /** db.optimize: at most this many tables per command (D57); connectors before 0.9.0 take 10. */
    public const MAX_OPTIMIZE = 100;
    public const MAX_OPTIMIZE_BEFORE_090 = 10;
    public const MAX_AUTOLOAD_NAMES = 500;
    public const MAX_ID = 9007199254740991;

    /** Every cleanup category name. @return string[] */
    public static function cleanupCategories(): array
    {
        return array_merge(self::CLEANUP_SAFE, self::CLEANUP_CONFIRM);
    }

    /** "safe" or "confirm" (null: unknown category). */
    public static function cleanupGroup(string $category): ?string
    {
        return in_array($category, self::CLEANUP_SAFE, true) ? 'safe' : (in_array($category, self::CLEANUP_CONFIRM, true) ? 'confirm' : null);
    }

    /**
     * diagnose scope db_health (R0, job): {"db":{audit_id, cpu_limit_pct 5..100, keep_revisions 1..100, owners (db-owners/1),
     * owners_digest (= DbOwners::digest(owners))},"scopes":["db_health"]}.
     * @param array<string,mixed> $db
     */
    public static function diagnoseDbHealth(array $db): string
    {
        $b = ['db' => $db, 'scopes' => ['db_health']];
        self::checkDiagnoseFive($b);
        return Json::canonical($b);
    }

    /**
     * diagnose scope profile (R0): arm {"profile":{"action":"arm","key":"<64 hex>","profile_id":"<uuid>","requests":1..3,
     * "ttl_s":60..300},"scopes":["profile"]} or read {"profile":{"action":"read","profile_id"},"scopes":["profile"]}.
     * @param array<string,mixed> $p
     */
    public static function diagnoseProfile(array $p): string
    {
        $b = ['profile' => $p, 'scopes' => ['profile']];
        self::checkDiagnoseFive($b);
        return Json::canonical($b);
    }

    /**
     * db.cleanup (R2, job): {"audit_id","categories":{"<category>":{"count":n,"max_id":m, …extras}},"cpu_limit_pct",
     * "plan_id":"plan_<uuid>","undo":bool}. Per category: count ≥ 1; max_id 0..2^53−1 (not for autoload_off);
     * revisions + keep 1..100; as_completed / as_failed + max_log_id; autoload_off {count, names (1..500, unique, count = number
     * of names)}. 1..13 categories, unknown → exception.
     * @param array<string,mixed> $c
     */
    public static function dbCleanup(array $c): string
    {
        self::checkDbCleanup($c);
        return Json::canonical($c);
    }

    /** @return array<string,mixed> */
    public static function parseDbCleanup(string $body): array
    {
        $b = self::plainObject($body, 262144, 5);
        self::checkDbCleanup($b);
        return $b;
    }

    /** db.cleanup_undo (R2, job): {"plan_id","undo_id":"<op_id of the db.cleanup>"}. @param array<string,mixed> $u */
    public static function dbCleanupUndo(array $u): string
    {
        self::checkDbCleanupUndo($u);
        return Json::canonical($u);
    }

    /** @return array{plan_id:string,undo_id:string} */
    public static function parseDbCleanupUndo(string $body): array
    {
        $b = self::plainObject($body, 4096, 2);
        self::checkDbCleanupUndo($b);
        return $b;
    }

    /** db.optimize (R3, job): {"audit_id","plan_id","tables":[1..10 unique table names]}. @param array<string,mixed> $o */
    public static function dbOptimize(array $o): string
    {
        if (isset($o['tables']) && is_array($o['tables'])) {
            $o['tables'] = array_values($o['tables']);
        }
        self::checkDbOptimize($o);
        return Json::canonical($o);
    }

    /** @return array{audit_id:string,plan_id:string,tables:string[]} */
    public static function parseDbOptimize(string $body): array
    {
        $b = self::plainObject($body, 8192, 3);
        self::checkDbOptimize($b);
        return $b;
    }

    /** cron.spawn (R1, synchronous): {"reason":"person"}. */
    public static function cronSpawn(string $reason = 'person'): string
    {
        $b = ['reason' => $reason];
        self::checkCronSpawn($b);
        return Json::canonical($b);
    }

    /** @return array{reason:string} */
    public static function parseCronSpawn(string $body): array
    {
        $b = self::plainObject($body, 1024, 2);
        self::checkCronSpawn($b);
        return $b;
    }

    /** Table name as MySQL allows it unquoted in our tools: [A-Za-z0-9_$], 1..64. */
    public static function isTableName(string $t): bool
    {
        return preg_match('/\A[A-Za-z0-9_$]{1,64}\z/', $t) === 1;
    }

    /* ------------------------------------------------- slice 6 (SLICE-6 §3, SLICE-6-INTERFACES §1.1–1.2) */

    /** diagnose scope seo: at most this many key URLs. */
    public const MAX_SEO_URLS = 30;
    public const MAX_SEO_URL_BYTES = 2048;
    public const OPTION_SET_KEYS = ['expect', 'name', 'plan_id', 'reason', 'value'];
    public const OPTION_SET_REASONS = ['seo_fix', 'undo'];

    /**
     * diagnose scope seo (R0, A only, synchronous): {"scopes":["seo"],"seo":{"urls":[0..30 unique absolute http(s) URLs]}}.
     * Each URL ≤ 2048 bytes of printable ASCII, scheme http or https (lower case), a host, no user/password, no fragment.
     * @param string[] $urls
     */
    public static function diagnoseSeo(array $urls): string
    {
        $b = ['scopes' => ['seo'], 'seo' => ['urls' => array_values($urls)]];
        self::checkDiagnoseSeo($b);
        return Json::canonical($b);
    }

    /**
     * option.set (R2, synchronous; SLICE-6 builds it only for blog_public):
     *   fix  {"expect":"0","name","plan_id":"plan_<uuid>","reason":"seo_fix","value":"1"}
     *   undo {"expect":"1","fix_op_id":"<uuid of the fix's op>","name","plan_id","reason":"undo","value":"0"}
     * name ^[a-z0-9_]{1,64}$ (which names run is the connector's policy: anything but blog_public → E_POLICY).
     * @param array<string,mixed> $o
     */
    public static function optionSet(array $o): string
    {
        self::checkOptionSet($o);
        return Json::canonical($o);
    }

    /** @return array{expect:string,name:string,plan_id:string,reason:string,value:string,fix_op_id?:string} */
    public static function parseOptionSet(string $body): array
    {
        $b = self::plainObject($body, 4096, 2);
        self::checkOptionSet($b);
        return $b;
    }

    /** site.login (slice 10): exactly these keys. */
    public const SITE_LOGIN_KEYS = ['actor_label', 'consent', 'login', 'target', 'ttl_s', 'user_id', 'verifier_sha256'];
    /** site.login target → path under admin_url() (no secret, no query). */
    public const SITE_LOGIN_TARGETS = ['dashboard' => '', 'updates' => 'update-core.php', 'plugins' => 'plugins.php', 'site_health' => 'site-health.php'];
    public const SITE_LOGIN_TTL_MIN = 10;
    public const SITE_LOGIN_TTL_MAX = 60;

    /**
     * site.login (R3, A+B, synchronous; SLICE-10 §4.2, INTERFACES §1.1):
     *   {"actor_label","consent":"su_<uuid>"|"lw_<uuid>","login","target","ttl_s":10..60,"user_id":1..2^31-1,"verifier_sha256":"<64 lower hex>"}
     * login: 1..60 bytes, no control characters, compared byte for byte with user_login on the site.
     * actor_label: 1..80 UTF-8 characters, no control or bidi-override characters (shown escaped in wp-admin).
     * There is no default account: user_id and login are both required and must name the same WordPress user.
     * @param array<string,mixed> $o
     */
    public static function siteLogin(array $o): string
    {
        self::checkSiteLogin($o);
        return Json::canonical($o);
    }

    /** @return array{actor_label:string,consent:string,login:string,target:string,ttl_s:int,user_id:int,verifier_sha256:string} */
    public static function parseSiteLogin(string $body): array
    {
        $b = self::plainObject($body, 2048, 1);
        self::checkSiteLogin($b);
        return $b;
    }

    /** diagnose scope login: at most this many accounts in the answer. */
    public const LOGIN_MAX_ACCOUNTS = 50;
    /** diagnose scope login: two_factor.plugin values (null: none detected). */
    public const LOGIN_TWO_FACTOR = ['two-factor', 'wordfence-ls', 'wp-2fa', 'other'];
    public const LOGIN_RESULT_KEYS = ['accounts', 'enabled', 'https', 'locked_until', 'logins_24h', 'sessions_active', 'two_factor'];
    public const LOGIN_ACCOUNT_KEYS = ['code_ack', 'code_capable', 'display_name', 'enabled_at', 'last_login_at', 'login', 'role', 'user_id'];
    /** Refusal details of site.login (unsigned "reason" next to the signed E_POLICY). */
    public const SITE_LOGIN_DETAILS = ['login_off', 'login_http', 'login_account', 'login_account_off', 'login_code_ack'];

    /** diagnose scope login (R0, A only, synchronous, reads only; SLICE-10-INTERFACES §1.2): {"scopes":["login"]}. */
    public static function diagnoseLogin(): string
    {
        return '{"scopes":["login"]}';
    }

    /**
     * Strict check of the `result` of diagnose scope login (as decoded JSON arrays, e.g. json_decode(…, true)):
     * {"login":{accounts:[≤ 50 {code_ack, code_capable, display_name, enabled_at, last_login_at, login, role, user_id}],
     * enabled, https, locked_until, logins_24h, sessions_active, two_factor:{plugin, require_site_2fa}}}. Exactly these keys
     * (an e-mail or any other field is refused); times "YYYY-MM-DDTHH:MM:SSZ". Extra top-level keys (e.g. "vector") are
     * not allowed either. Throws ProtocolException.
     * @param array<string,mixed> $r
     */
    public static function checkLoginResult(array $r): void
    {
        self::keys($r, ['login'], []);
        $l = $r['login'];
        if (!is_array($l) || self::isList($l)) {
            throw new ProtocolException('login: object');
        }
        self::keys($l, self::LOGIN_RESULT_KEYS, []);
        foreach (['enabled', 'https'] as $k) {
            if (!is_bool($l[$k])) {
                throw new ProtocolException($k . ': bool');
            }
        }
        foreach (['logins_24h', 'sessions_active'] as $k) {
            if (!is_int($l[$k]) || $l[$k] < 0) {
                throw new ProtocolException($k . ': integer ≥ 0');
            }
        }
        if ($l['locked_until'] !== null && !self::isIsoZ($l['locked_until'])) {
            throw new ProtocolException('locked_until: null or ISO time');
        }
        $tf = $l['two_factor'];
        if (!is_array($tf) || self::isList($tf)) {
            throw new ProtocolException('two_factor: object');
        }
        self::keys($tf, ['plugin', 'require_site_2fa'], []);
        if ($tf['plugin'] !== null && !in_array($tf['plugin'], self::LOGIN_TWO_FACTOR, true)) {
            throw new ProtocolException('two_factor.plugin: unknown');
        }
        if (!is_bool($tf['require_site_2fa'])) {
            throw new ProtocolException('two_factor.require_site_2fa: bool');
        }
        $acc = $l['accounts'];
        if (!is_array($acc) || !self::isList($acc) || count($acc) > self::LOGIN_MAX_ACCOUNTS) {
            throw new ProtocolException('accounts: list of 0..' . self::LOGIN_MAX_ACCOUNTS);
        }
        foreach ($acc as $a) {
            if (!is_array($a) || self::isList($a)) {
                throw new ProtocolException('accounts: objects');
            }
            self::keys($a, self::LOGIN_ACCOUNT_KEYS, []);
            if (!is_int($a['user_id']) || $a['user_id'] < 1 || $a['user_id'] > 2147483647) {
                throw new ProtocolException('accounts.user_id: integer 1..2^31-1');
            }
            if (!is_string($a['login']) || $a['login'] === '' || strlen($a['login']) > 60 || preg_match('/[\x00-\x1f\x7f]/', $a['login']) === 1) {
                throw new ProtocolException('accounts.login: 1..60 bytes without control characters');
            }
            if (!is_string($a['display_name']) || strlen($a['display_name']) > 250 || preg_match('//u', $a['display_name']) !== 1
                || preg_match('/[\x00-\x1f\x7f]/', $a['display_name']) === 1) {
                throw new ProtocolException('accounts.display_name: UTF-8 ≤ 250 bytes without control characters');
            }
            if (!is_string($a['role']) || preg_match('/\A[a-z0-9_-]{0,64}\z/', $a['role']) !== 1) {
                throw new ProtocolException('accounts.role: [a-z0-9_-]{0,64}');
            }
            foreach (['code_ack', 'code_capable'] as $k) {
                if (!is_bool($a[$k])) {
                    throw new ProtocolException('accounts.' . $k . ': bool');
                }
            }
            if (!self::isIsoZ($a['enabled_at']) || ($a['last_login_at'] !== null && !self::isIsoZ($a['last_login_at']))) {
                throw new ProtocolException('accounts: enabled_at ISO time, last_login_at null or ISO time');
            }
        }
    }

    /** "YYYY-MM-DDTHH:MM:SSZ". @param mixed $s */
    private static function isIsoZ($s): bool
    {
        return is_string($s) && preg_match('/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\z/', $s) === 1;
    }

    /**
     * Login verifier (SLICE-10-INTERFACES "Zmiany"): raw = 32 random bytes; v = base64url without padding (43 characters);
     * h = verifier_sha256 = lower-case hex SHA-256 of the 32 raw bytes.
     * @return array{v:string,h:string}
     */
    public static function loginVerifier(string $raw): array
    {
        if (strlen($raw) !== 32) {
            throw new ProtocolException('login verifier: 32 bytes');
        }
        return ['v' => Bytes::b64u($raw), 'h' => hash('sha256', $raw)];
    }

    /** h of a received v (43 canonical base64url characters of 32 bytes), or null when v is not exactly that. */
    public static function loginVerifierHash(string $v): ?string
    {
        if (strlen($v) !== 43 || preg_match('/\A[A-Za-z0-9_-]{43}\z/', $v) !== 1) {
            return null;
        }
        try {
            $raw = Bytes::fromB64u($v);
        } catch (ProtocolException $e) {
            return null;
        }
        return strlen($raw) === 32 ? hash('sha256', $raw) : null;
    }

    /** UTF-8 label without control, bidi-override or invisible direction marks; 1..$max characters. */
    public static function isSafeLabel($s, int $max): bool
    {
        if (!is_string($s) || $s === '' || preg_match('//u', $s) !== 1) {
            return false;
        }
        $n = preg_match_all('/./us', $s);
        if ($n < 1 || $n > $max) {
            return false;
        }
        return preg_match('/[\x00-\x1f\x7f\x{0080}-\x{009f}\x{061c}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2066}-\x{2069}\x{feff}]/u', $s) !== 1;
    }

    /** @param array<string,mixed> $b */
    private static function checkSiteLogin(array $b): void
    {
        self::keys($b, self::SITE_LOGIN_KEYS, []);
        $uid = $b['user_id'];
        if (!is_int($uid) || $uid < 1 || $uid > 2147483647) {
            throw new ProtocolException('user_id: integer 1..2^31-1');
        }
        $login = $b['login'];
        if (!is_string($login) || $login === '' || strlen($login) > 60 || preg_match('/[\x00-\x1f\x7f]/', $login) === 1) {
            throw new ProtocolException('login: 1..60 bytes without control characters');
        }
        if (!self::isSafeLabel($b['actor_label'], 80)) {
            throw new ProtocolException('actor_label: 1..80 UTF-8 characters without control or bidi characters');
        }
        if (!is_string($b['consent']) || preg_match('/\A(su|lw)_[0-9a-f-]{36}\z/', $b['consent']) !== 1) {
            throw new ProtocolException('consent: su_<uuid> or lw_<uuid>');
        }
        if (!is_string($b['target']) || !array_key_exists($b['target'], self::SITE_LOGIN_TARGETS)) {
            throw new ProtocolException('target: dashboard, updates, plugins or site_health');
        }
        $ttl = $b['ttl_s'];
        if (!is_int($ttl) || $ttl < self::SITE_LOGIN_TTL_MIN || $ttl > self::SITE_LOGIN_TTL_MAX) {
            throw new ProtocolException('ttl_s: integer 10..60');
        }
        if (!is_string($b['verifier_sha256']) || preg_match('/\A[0-9a-f]{64}\z/', $b['verifier_sha256']) !== 1) {
            throw new ProtocolException('verifier_sha256: 64 lower-case hex');
        }
    }

    /** Absolute http(s) URL as diagnose seo accepts it. */
    public static function isSeoUrl(string $u): bool
    {
        if ($u === '' || strlen($u) > self::MAX_SEO_URL_BYTES || preg_match('/\A[\x21-\x7e]+\z/', $u) !== 1
            || preg_match('#\Ahttps?://[^/?\#@]#', $u) !== 1 || strpos($u, '#') !== false) {
            return false;
        }
        $p = parse_url($u);
        if (!is_array($p) || !isset($p['scheme'], $p['host']) || ($p['scheme'] !== 'http' && $p['scheme'] !== 'https') || $p['host'] === ''
            || isset($p['user']) || isset($p['pass']) || isset($p['fragment'])) {
            return false;
        }
        return true;
    }

    /** @param array<string,mixed> $b @return array{scopes:string[],scan:null,db:null,profile:null,seo:array{urls:string[]}} */
    private static function checkDiagnoseSeo(array $b): array
    {
        self::keys($b, ['scopes', 'seo'], []);
        if ($b['scopes'] !== ['seo']) {
            throw new ProtocolException('scopes: seo comes alone');
        }
        $s = $b['seo'];
        if (!is_array($s) || $s === [] || self::isList($s)) {
            throw new ProtocolException('seo: object');
        }
        self::keys($s, ['urls'], []);
        $urls = $s['urls'];
        if (!is_array($urls) || !self::isList($urls) || count($urls) > self::MAX_SEO_URLS) {
            throw new ProtocolException('seo.urls: list of 0..' . self::MAX_SEO_URLS);
        }
        foreach ($urls as $u) {
            if (!is_string($u) || !self::isSeoUrl($u)) {
                throw new ProtocolException('seo.urls: absolute http(s) URLs without user, password or fragment, ≤ ' . self::MAX_SEO_URL_BYTES . ' B');
            }
        }
        if (count(array_unique($urls)) !== count($urls)) {
            throw new ProtocolException('seo.urls: duplicate entry');
        }
        return ['scopes' => ['seo'], 'scan' => null, 'db' => null, 'profile' => null, 'seo' => ['urls' => array_values($urls)]];
    }

    /** @param array<string,mixed> $b */
    private static function checkOptionSet(array $b): void
    {
        $undo = ($b['reason'] ?? null) === 'undo';
        self::keys($b, $undo ? array_merge(self::OPTION_SET_KEYS, ['fix_op_id']) : self::OPTION_SET_KEYS, []);
        if (!is_string($b['name']) || preg_match('/\A[a-z0-9_]{1,64}\z/', $b['name']) !== 1) {
            throw new ProtocolException('name: ^[a-z0-9_]{1,64}$');
        }
        if (!is_string($b['plan_id']) || !self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        foreach (['value', 'expect'] as $k) {
            if ($b[$k] !== '0' && $b[$k] !== '1') {
                throw new ProtocolException($k . ': "0" or "1"');
            }
        }
        if (!in_array($b['reason'], self::OPTION_SET_REASONS, true)) {
            throw new ProtocolException('reason: seo_fix or undo');
        }
        if ($undo) {
            if ($b['value'] !== '0' || $b['expect'] !== '1') {
                throw new ProtocolException('undo: value "0", expect "1"');
            }
            if (!is_string($b['fix_op_id']) || !Uuid::isCanonical($b['fix_op_id'])) {
                throw new ProtocolException('fix_op_id: uuid');
            }
        } elseif ($b['value'] !== '1' || $b['expect'] !== '0') {
            throw new ProtocolException('seo_fix: value "1", expect "0"');
        }
    }

    /** @return array<string,mixed> */
    private static function plainObject(string $body, int $max, int $depth): array
    {
        if (strlen($body) > $max) {
            throw new ProtocolException('body: too large');
        }
        $b = ScanRules::plain(Json::decode($body, $depth + 1));
        if (!is_array($b) || $b === [] || array_keys($b) === range(0, count($b) - 1)) {
            throw new ProtocolException('body: JSON object');
        }
        return $b;
    }

    /** @param array<string,mixed> $b @return array{scopes:string[],scan:null,db:array<string,mixed>|null,profile:array<string,mixed>|null} */
    private static function checkDiagnoseFive(array $b): array
    {
        $db = array_key_exists('db', $b);
        self::keys($b, [$db ? 'db' : 'profile', 'scopes'], []);
        $scope = $db ? 'db_health' : 'profile';
        if ($b['scopes'] !== [$scope]) {
            throw new ProtocolException('scopes: ' . $scope . ' comes alone');
        }
        if ($db) {
            $d = $b['db'];
            if (!is_array($d) || $d === [] || self::isList($d)) {
                throw new ProtocolException('db: object');
            }
            self::keys($d, self::DB_KEYS, []);
            if (!is_string($d['audit_id']) || !Uuid::isCanonical($d['audit_id'])) {
                throw new ProtocolException('db.audit_id: uuid');
            }
            if (!is_int($d['cpu_limit_pct']) || $d['cpu_limit_pct'] < 5 || $d['cpu_limit_pct'] > 100) {
                throw new ProtocolException('db.cpu_limit_pct: 5..100');
            }
            if (!is_int($d['keep_revisions']) || $d['keep_revisions'] < 1 || $d['keep_revisions'] > 100) {
                throw new ProtocolException('db.keep_revisions: 1..100');
            }
            if (!is_array($d['owners'])) {
                throw new ProtocolException('db.owners: object');
            }
            DbOwners::validate($d['owners']);
            if (!is_string($d['owners_digest']) || preg_match('/\A[0-9a-f]{64}\z/', $d['owners_digest']) !== 1
                || !hash_equals(DbOwners::digest($d['owners']), $d['owners_digest'])) {
                throw new ProtocolException('db.owners_digest does not match the owners');
            }
            return ['scopes' => ['db_health'], 'scan' => null, 'db' => $d, 'profile' => null];
        }
        $p = $b['profile'];
        if (!is_array($p) || $p === [] || self::isList($p)) {
            throw new ProtocolException('profile: object');
        }
        $action = $p['action'] ?? null;
        if ($action === 'arm') {
            self::keys($p, self::PROFILE_ARM_KEYS, []);
            if (!is_string($p['key']) || preg_match('/\A[0-9a-f]{64}\z/', $p['key']) !== 1) {
                throw new ProtocolException('profile.key: 64 lower-case hex');
            }
            if (!is_int($p['requests']) || $p['requests'] < 1 || $p['requests'] > 3) {
                throw new ProtocolException('profile.requests: 1..3');
            }
            if (!is_int($p['ttl_s']) || $p['ttl_s'] < 60 || $p['ttl_s'] > 300) {
                throw new ProtocolException('profile.ttl_s: 60..300');
            }
        } elseif ($action === 'read') {
            self::keys($p, self::PROFILE_READ_KEYS, []);
        } else {
            throw new ProtocolException('profile.action: arm or read');
        }
        if (!is_string($p['profile_id']) || !Uuid::isCanonical($p['profile_id'])) {
            throw new ProtocolException('profile.profile_id: uuid');
        }
        return ['scopes' => ['profile'], 'scan' => null, 'db' => null, 'profile' => $p];
    }

    /** @param array<string,mixed> $b */
    private static function checkDbCleanup(array $b): void
    {
        self::keys($b, self::CLEANUP_KEYS, []);
        if (!is_string($b['audit_id']) || !Uuid::isCanonical($b['audit_id'])) {
            throw new ProtocolException('audit_id: uuid');
        }
        if (!is_string($b['plan_id']) || !self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        if (!is_int($b['cpu_limit_pct']) || $b['cpu_limit_pct'] < 5 || $b['cpu_limit_pct'] > 100) {
            throw new ProtocolException('cpu_limit_pct: 5..100');
        }
        if (!is_bool($b['undo'])) {
            throw new ProtocolException('undo: boolean');
        }
        $cats = $b['categories'];
        if (!is_array($cats) || $cats === [] || self::isList($cats) || count($cats) > count(self::cleanupCategories())) {
            throw new ProtocolException('categories: object of 1..13 categories');
        }
        foreach ($cats as $name => $c) {
            $name = (string) $name;
            if (self::cleanupGroup($name) === null) {
                throw new ProtocolException('categories: unknown category ' . substr($name, 0, 40));
            }
            if (!is_array($c) || $c === [] || self::isList($c)) {
                throw new ProtocolException('categories.' . $name . ': object');
            }
            $required = ['count', 'max_id'];
            if ($name === 'revisions') {
                $required[] = 'keep';
            } elseif ($name === 'as_completed' || $name === 'as_failed') {
                $required[] = 'max_log_id';
            } elseif ($name === 'autoload_off') {
                $required = ['count', 'names'];
            }
            self::keys($c, $required, []);
            if (!is_int($c['count']) || $c['count'] < 1 || $c['count'] > self::MAX_ID) {
                throw new ProtocolException('categories.' . $name . '.count: 1..2^53-1');
            }
            foreach (['max_id', 'max_log_id'] as $k) {
                if (array_key_exists($k, $c) && (!is_int($c[$k]) || $c[$k] < 0 || $c[$k] > self::MAX_ID)) {
                    throw new ProtocolException('categories.' . $name . '.' . $k . ': 0..2^53-1');
                }
            }
            if ($name === 'revisions' && (!is_int($c['keep']) || $c['keep'] < 1 || $c['keep'] > 100)) {
                throw new ProtocolException('categories.revisions.keep: 1..100');
            }
            if ($name === 'autoload_off') {
                $names = $c['names'];
                if (!is_array($names) || $names === [] || !self::isList($names) || count($names) > self::MAX_AUTOLOAD_NAMES) {
                    throw new ProtocolException('categories.autoload_off.names: list of 1..' . self::MAX_AUTOLOAD_NAMES);
                }
                foreach ($names as $n) {
                    if (!is_string($n) || $n === '' || strlen($n) > 191 || preg_match('//u', $n) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $n) === 1) {
                        throw new ProtocolException('categories.autoload_off.names: option names');
                    }
                }
                if (count(array_unique($names)) !== count($names) || $c['count'] !== count($names)) {
                    throw new ProtocolException('categories.autoload_off: unique names, count = number of names');
                }
            }
        }
    }

    /** @param array<string,mixed> $b */
    private static function checkDbCleanupUndo(array $b): void
    {
        self::keys($b, self::UNDO_KEYS, []);
        if (!is_string($b['plan_id']) || !self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        if (!is_string($b['undo_id']) || !Uuid::isCanonical($b['undo_id'])) {
            throw new ProtocolException('undo_id: uuid');
        }
    }

    /** @param array<string,mixed> $b */
    private static function checkDbOptimize(array $b): void
    {
        self::keys($b, self::OPTIMIZE_KEYS, []);
        if (!is_string($b['audit_id']) || !Uuid::isCanonical($b['audit_id'])) {
            throw new ProtocolException('audit_id: uuid');
        }
        if (!is_string($b['plan_id']) || !self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        $t = $b['tables'];
        if (!is_array($t) || $t === [] || !self::isList($t) || count($t) > self::MAX_OPTIMIZE) {
            throw new ProtocolException('tables: list of 1..' . self::MAX_OPTIMIZE);
        }
        foreach ($t as $n) {
            if (!is_string($n) || !self::isTableName($n)) {
                throw new ProtocolException('tables: table names');
            }
        }
        if (count(array_unique($t)) !== count($t)) {
            throw new ProtocolException('tables: duplicate entry');
        }
    }

    /** @param array<string,mixed> $b */
    private static function checkCronSpawn(array $b): void
    {
        self::keys($b, ['reason'], []);
        if ($b['reason'] !== 'person') {
            throw new ProtocolException('reason: person');
        }
    }

    /**
     * file.quarantine (R3): {"items":[{finding_id, path, sha256, size}] (1..50, unique paths), "org_pub":"<b64u 32 B>",
     * "plan_id":"plan_<uuid>", "scan_id":"<uuid>"}.
     * @param array<string,mixed> $f
     */
    public static function fileQuarantine(array $f): string
    {
        if (isset($f['items']) && is_array($f['items'])) {
            $f['items'] = array_values($f['items']);
        }
        self::checkFileQuarantine($f);
        return Json::canonical($f);
    }

    /** @return array{items:array<int,array{finding_id:string,path:string,sha256:string,size:int}>,org_pub:string,plan_id:string,scan_id:string} */
    public static function parseFileQuarantine(string $body): array
    {
        if (strlen($body) > 262144) {
            throw new ProtocolException('body: too large');
        }
        $b = ScanRules::plain(Json::decode($body, 5));
        if (!is_array($b) || ($b !== [] && array_keys($b) === range(0, count($b) - 1))) {
            throw new ProtocolException('body: JSON object');
        }
        self::checkFileQuarantine($b);
        return $b;
    }

    /**
     * file.restore (R3): {"path","plan_id","qid":"<uuid>","reason":"person"|"auto_undo","sha256":"<hex>"}.
     * @param array<string,mixed> $f
     */
    public static function fileRestore(array $f): string
    {
        self::checkFileRestore($f);
        return Json::canonical($f);
    }

    /** @return array{path:string,plan_id:string,qid:string,reason:string,sha256:string} */
    public static function parseFileRestore(string $body): array
    {
        $b = self::object($body, 2);
        self::checkFileRestore($b);
        return $b;
    }

    /**
     * Path of a scanned file relative to the WordPress root: "/"-separated, no leading "/", no empty, "." or ".."
     * segment, no NUL, valid UTF-8, at most 1024 bytes.
     */
    public static function isScanPath(string $p): bool
    {
        if ($p === '' || strlen($p) > 1024 || $p[0] === '/' || strpos($p, "\0") !== false || preg_match('//u', $p) !== 1) {
            return false;
        }
        foreach (explode('/', $p) as $seg) {
            if ($seg === '' || $seg === '.' || $seg === '..') {
                return false;
            }
        }
        return true;
    }

    /** @param array<string,mixed> $b @return array{scopes:string[],scan:array<string,mixed>|null} */
    private static function checkDiagnose(array $b): array
    {
        $hasScan = array_key_exists('scan', $b);
        self::keys($b, $hasScan ? ['scan', 'scopes'] : ['scopes'], []);
        $scopes = $b['scopes'];
        if (!is_array($scopes) || $scopes === [] || array_keys($scopes) !== range(0, count($scopes) - 1)) {
            throw new ProtocolException('scopes: non-empty list');
        }
        $seen = [];
        foreach ($scopes as $s) {
            if (!is_string($s) || isset($seen[$s])) {
                throw new ProtocolException('scopes: unique strings');
            }
            $seen[$s] = true;
        }
        $allowed = $hasScan ? self::SCAN_SCOPES : self::DIAGNOSE_SCOPES;
        foreach (array_keys($seen) as $s) {
            if (!in_array($s, $allowed, true)) {
                throw new ProtocolException('scopes: ' . $s . ' not allowed ' . ($hasScan ? 'with a scan' : 'without a scan'));
            }
        }
        $ordered = array_values(array_filter($allowed, static function ($s) use ($seen) {
            return isset($seen[$s]);
        }));
        if (!$hasScan) {
            return ['scopes' => $ordered, 'scan' => null];
        }
        $s = $b['scan'];
        if (!is_array($s) || ($s !== [] && array_keys($s) === range(0, count($s) - 1))) {
            throw new ProtocolException('scan: object');
        }
        self::keys($s, self::SCAN_KEYS, []);
        if (!is_string($s['scan_id']) || !Uuid::isCanonical($s['scan_id'])) {
            throw new ProtocolException('scan.scan_id: uuid');
        }
        if (!in_array($s['mode'], self::SCAN_MODES, true)) {
            throw new ProtocolException('scan.mode: quick or full');
        }
        if (!is_int($s['cpu_limit_pct']) || $s['cpu_limit_pct'] < 5 || $s['cpu_limit_pct'] > 100) {
            throw new ProtocolException('scan.cpu_limit_pct: 5..100');
        }
        if (!is_int($s['max_file_bytes']) || $s['max_file_bytes'] < self::MIN_FILE_BYTES || $s['max_file_bytes'] > self::MAX_FILE_BYTES) {
            throw new ProtocolException('scan.max_file_bytes: 65536..16777216');
        }
        if (!is_array($s['rules'])) {
            throw new ProtocolException('scan.rules: object');
        }
        ScanRules::validate($s['rules']);
        if (!is_string($s['rules_digest']) || preg_match('/\A[0-9a-f]{64}\z/', $s['rules_digest']) !== 1
            || !hash_equals(ScanRules::digest($s['rules']), $s['rules_digest'])) {
            throw new ProtocolException('scan.rules_digest does not match the rules');
        }
        return ['scopes' => $ordered, 'scan' => $s];
    }

    /** @param array<string,mixed> $b */
    private static function checkFileQuarantine(array $b): void
    {
        self::keys($b, self::QUARANTINE_KEYS, []);
        if (!is_string($b['plan_id']) || !self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        if (!is_string($b['scan_id']) || !Uuid::isCanonical($b['scan_id'])) {
            throw new ProtocolException('scan_id: uuid');
        }
        if (!is_string($b['org_pub']) || strlen($b['org_pub']) > 64 || strlen(Bytes::fromB64u($b['org_pub'])) !== 32) {
            throw new ProtocolException('org_pub: 32 bytes');
        }
        $items = $b['items'];
        if (!is_array($items) || $items === [] || array_keys($items) !== range(0, count($items) - 1) || count($items) > self::MAX_QUARANTINE) {
            throw new ProtocolException('items: list of 1..' . self::MAX_QUARANTINE);
        }
        $paths = [];
        foreach ($items as $it) {
            if (!is_array($it)) {
                throw new ProtocolException('items: objects');
            }
            self::keys($it, self::QUARANTINE_ITEM_KEYS, []);
            if (!is_string($it['finding_id']) || !ScanFinding::isId($it['finding_id'])) {
                throw new ProtocolException('items: finding_id 64 hex');
            }
            if (!is_string($it['path']) || !self::isScanPath($it['path'])) {
                throw new ProtocolException('items: path');
            }
            if (!is_string($it['sha256']) || preg_match('/\A[0-9a-f]{64}\z/', $it['sha256']) !== 1) {
                throw new ProtocolException('items: sha256 64 lower-case hex');
            }
            if (!is_int($it['size']) || $it['size'] < 0 || $it['size'] > 9007199254740991) {
                throw new ProtocolException('items: size');
            }
            if (isset($paths[$it['path']])) {
                throw new ProtocolException('items: duplicate path');
            }
            $paths[$it['path']] = true;
        }
    }

    /** @param array<string,mixed> $b */
    private static function checkFileRestore(array $b): void
    {
        self::keys($b, self::FILE_RESTORE_KEYS, []);
        foreach (self::FILE_RESTORE_KEYS as $k) {
            if (!is_string($b[$k])) {
                throw new ProtocolException($k . ': string');
            }
        }
        if (!self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        if (!Uuid::isCanonical($b['qid'])) {
            throw new ProtocolException('qid: uuid');
        }
        if (!self::isScanPath($b['path'])) {
            throw new ProtocolException('path');
        }
        if (preg_match('/\A[0-9a-f]{64}\z/', $b['sha256']) !== 1) {
            throw new ProtocolException('sha256: 64 lower-case hex');
        }
        if (!in_array($b['reason'], self::FILE_RESTORE_REASONS, true)) {
            throw new ProtocolException('reason: person or auto_undo');
        }
    }

    /**
     * restore.full (R3). $f keys exactly RESTORE_KEYS: plan_id, set_no, set_root (hex), pre_restore_set_no,
     * pre_restore_set_root (hex), storage {host, prefix}, ticket {sealed_dek_for_site: b64u, exp: unix}, keep [paths].
     * @param array<string,mixed> $f
     * @param string[]|null $storageHosts
     */
    public static function restoreFull(array $f, ?array $storageHosts = null): string
    {
        self::checkRestoreFull($f, $storageHosts, null, null);
        return Json::canonical($f);
    }

    /**
     * @param string[] $storageHosts
     * @return array<string,mixed>
     */
    public static function parseRestoreFull(string $body, array $storageHosts, ?string $orgId = null, ?string $siteId = null): array
    {
        $b = self::objectWithLists($body, 4);
        self::checkRestoreFull($b, $storageHosts, $orgId, $siteId);
        return $b;
    }

    /** Body of POST /connector/v1/uploads: {"name","op_id","sha256","size"} (sha256 = hex of the object bytes). */
    public static function uploadRequest(string $opId, string $name, int $size, string $sha256Hex): string
    {
        $b = ['op_id' => $opId, 'name' => $name, 'size' => $size, 'sha256' => $sha256Hex];
        self::checkUploadRequest($b);
        return Json::canonical($b);
    }

    /** @return array{op_id:string,name:string,size:int,sha256:string} */
    public static function parseUploadRequest(string $body): array
    {
        $b = self::object($body, 2);
        self::checkUploadRequest($b);
        return $b;
    }

    /** Body of POST /connector/v1/downloads: {"name","op_id"}. */
    public static function downloadRequest(string $opId, string $name): string
    {
        $b = ['op_id' => $opId, 'name' => $name];
        self::checkDownloadRequest($b);
        return Json::canonical($b);
    }

    /** @return array{op_id:string,name:string} */
    public static function parseDownloadRequest(string $body): array
    {
        $b = self::object($body, 2);
        self::checkDownloadRequest($b);
        return $b;
    }

    /**
     * Exclude pattern: path relative to the WordPress root, "/"-separated, segments of [A-Za-z0-9._@+~ -] and "*"
     * (any run of characters inside one segment); a trailing "/" means a directory and everything below it.
     */
    public static function isExcludePattern(string $p): bool
    {
        if ($p === '' || strlen($p) > 255 || $p[0] === '/' || strpos($p, '//') !== false) {
            return false;
        }
        foreach (explode('/', rtrim($p, '/')) as $seg) {
            if ($seg === '' || $seg === '.' || $seg === '..' || preg_match('/\A[A-Za-z0-9._@+~* -]+\z/', $seg) !== 1) {
                return false;
            }
        }
        return true;
    }

    /** Does a relative path match an exclude/keep pattern (the path itself or, for "dir/", anything below)? */
    public static function matchesPattern(string $path, string $pattern): bool
    {
        $dir = substr($pattern, -1) === '/';
        $pat = rtrim($pattern, '/');
        $re = '#\A' . str_replace('\*', '[^/]*', preg_quote($pat, '#')) . ($dir ? '(?:/.*)?' : '') . '\z#s';
        return preg_match($re, $path) === 1;
    }

    /** Keep entry: an exact relative path (file or directory, a trailing "/" allowed), no wildcards. */
    public static function isKeepPath(string $p): bool
    {
        return strpos($p, '*') === false && self::isExcludePattern($p);
    }

    /* ------------------------------------------------------------- parsers */

    /** @return array{plan_id:string,component:string,expect_version:string} */
    public static function parseSnapshotCreate(string $body): array
    {
        $b = self::object($body, 3);
        self::checkSnapshotCreate($b);
        return $b;
    }

    /**
     * @param string[] $allowedOrigins e.g. [Bodies::WPORG_ORIGIN] (release) or both origins (dev)
     * @return array<string,mixed> grant and guard as arrays when present
     */
    public static function parseUpdate(string $opKind, string $body, array $allowedOrigins): array
    {
        $b = self::object($body, 4);
        self::checkUpdate($opKind, $b, $allowedOrigins);
        return $b;
    }

    /** @return array{update_op_id:string,component:string,snapshot_sha256:string,reason:string} */
    public static function parseRollback(string $body): array
    {
        $b = self::object($body, 3);
        self::checkRollback($b);
        return $b;
    }

    /** The grant carried in an update body, decoded (signature not verified here). */
    public static function grantOf(array $update): ?Grant
    {
        if (!isset($update['grant'])) {
            return null;
        }
        return Grant::decode(Bytes::fromB64u($update['grant']['msg']));
    }

    public static function isPlanId(string $s): bool
    {
        return strncmp($s, 'plan_', 5) === 0 && Uuid::isCanonical(substr($s, 5));
    }

    public static function isVersion(string $s): bool
    {
        return preg_match(self::VERSION, $s) === 1;
    }

    /**
     * Origin "scheme://host[:port]" of an allowed package URL, or null.
     * @param string[] $allowedOrigins
     */
    public static function packageOrigin(string $url, array $allowedOrigins): ?string
    {
        if (strlen($url) > 2048 || preg_match('#\A(https?)://([a-z0-9.-]+)(?::([0-9]{1,5}))?(/[A-Za-z0-9._~%/+-]*\.zip)\z#', $url, $m) !== 1) {
            return null;
        }
        if (strpos($m[4], '/../') !== false || strpos($m[4], '//') !== false) {
            return null;
        }
        $origin = $m[1] . '://' . $m[2] . ($m[3] !== '' ? ':' . $m[3] : '');
        return in_array($origin, $allowedOrigins, true) ? $origin : null;
    }

    /* ------------------------------------------------------------- checks */

    /** @param array<string,mixed> $b */
    private static function checkSnapshotCreate(array $b): void
    {
        self::keys($b, ['component', 'expect_version', 'plan_id'], []);
        self::str($b, 'plan_id');
        self::str($b, 'component');
        self::str($b, 'expect_version');
        if (!self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        if (!Grant::isComponent($b['component'])) {
            throw new ProtocolException('component: bad syntax');
        }
        if (!self::isVersion($b['expect_version'])) {
            throw new ProtocolException('expect_version: bad syntax');
        }
    }

    /**
     * @param array<string,mixed> $b
     * @param string[] $allowedOrigins
     */
    private static function checkUpdate(string $opKind, array $b, array $allowedOrigins): void
    {
        if ($opKind !== 'plugin.update' && $opKind !== 'theme.update') {
            throw new ProtocolException('op_kind: plugin.update or theme.update');
        }
        $auto = $b['auto_rollback'] ?? null;
        if (!is_bool($auto)) {
            throw new ProtocolException('auto_rollback: boolean');
        }
        // Slice 2c (D27): an update without a copy carries neither snapshot field; only without auto_rollback.
        $withSnapshot = array_key_exists('snapshot_op_id', $b) || array_key_exists('snapshot_sha256', $b);
        if (!$withSnapshot && $auto) {
            throw new ProtocolException('auto_rollback needs snapshot_op_id and snapshot_sha256');
        }
        $fromSite = ($b['source'] ?? null) === self::SOURCE_SITE;
        $package = $fromSite ? [] : ['package_sha256', 'package_url'];
        $required = array_merge(['auto_rollback', 'component', 'from_version', 'plan_id', 'probe_key', 'source', 'to_version'],
            $package, $fromSite ? [] : ['size']);
        if ($withSnapshot) {
            $required = array_merge($required, ['snapshot_op_id', 'snapshot_sha256']);
        }
        // Slice 4 (D30 "Przywróć oryginał"): "reinstall": true (present only when true) = the same version again.
        $reinstall = array_key_exists('reinstall', $b);
        if ($reinstall && $b['reinstall'] !== true) {
            throw new ProtocolException('reinstall: only true (absent = an update)');
        }
        if ($reinstall && $fromSite) {
            throw new ProtocolException('reinstall: not with source "site" (the site offers only newer versions)');
        }
        if ($reinstall) {
            $required[] = 'reinstall';
        }
        self::keys($b, $auto ? array_merge($required, ['grant', 'guard']) : $required, []);
        foreach (array_merge(['component', 'from_version', 'plan_id', 'probe_key', 'source', 'to_version'], $package) as $k) {
            self::str($b, $k);
        }
        if ($withSnapshot) {
            self::str($b, 'snapshot_op_id');
            self::str($b, 'snapshot_sha256');
        }
        if (!self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        if (!Grant::isComponent($b['component']) || strpos($b['component'], $opKind === 'plugin.update' ? 'plugin:' : 'theme:') !== 0) {
            throw new ProtocolException('component does not fit op_kind');
        }
        if (!self::isVersion($b['from_version']) || !self::isVersion($b['to_version'])) {
            throw new ProtocolException('versions: bad syntax');
        }
        if ($reinstall !== ($b['from_version'] === $b['to_version'])) {
            throw new ProtocolException($reinstall ? 'reinstall: to_version must equal from_version' : 'versions: equal (only with reinstall)');
        }
        if (!$fromSite) {
            $origin = self::packageOrigin($b['package_url'], $allowedOrigins);
            if ($origin === null) {
                throw new ProtocolException('package_url: host not allowed by this build profile');
            }
            if (!isset(self::SOURCES[$origin]) || self::SOURCES[$origin] !== $b['source']) {
                throw new ProtocolException('source does not match package_url');
            }
            if (!is_int($b['size']) || $b['size'] < 1 || $b['size'] > self::MAX_PACKAGE) {
                throw new ProtocolException('size: 1 .. ' . intdiv(self::MAX_PACKAGE, 1048576) . ' MiB');
            }
        }
        foreach (array_merge($fromSite ? [] : ['package_sha256'], $withSnapshot ? ['snapshot_sha256'] : [], ['probe_key']) as $k) {
            if (preg_match('/\A[0-9a-f]{64}\z/', $b[$k]) !== 1) {
                throw new ProtocolException($k . ': 64 lower-case hex');
            }
        }
        if ($withSnapshot && !Uuid::isCanonical($b['snapshot_op_id'])) {
            throw new ProtocolException('snapshot_op_id: uuid');
        }
        if ($auto) {
            $g = $b['grant'];
            if (!is_array($g)) {
                throw new ProtocolException('grant: object');
            }
            self::keys($g, ['msg', 'sig'], []);
            self::str($g, 'msg');
            self::str($g, 'sig');
            if (strlen($g['msg']) > 1024 || strlen(Bytes::fromB64u($g['sig'])) !== Crypto::SIG_BYTES) {
                throw new ProtocolException('grant: msg/sig');
            }
            $grant = Grant::decode(Bytes::fromB64u($g['msg']));
            if ($grant->component !== $b['component'] || $grant->snapshotHex() !== $b['snapshot_sha256']) {
                throw new ProtocolException('grant does not match component or snapshot');
            }
            $gd = $b['guard'];
            if (!is_array($gd)) {
                throw new ProtocolException('guard: object');
            }
            self::keys($gd, ['interval_s', 'visitor_503'], []);
            if (!is_int($gd['interval_s']) || $gd['interval_s'] < 10 || $gd['interval_s'] > 120 || !is_bool($gd['visitor_503'])) {
                throw new ProtocolException('guard: interval_s 10..120, visitor_503 boolean');
            }
        }
    }

    /** @param array<string,mixed> $b */
    private static function checkRollback(array $b): void
    {
        self::keys($b, ['component', 'reason', 'snapshot_sha256', 'update_op_id'], []);
        foreach (['component', 'reason', 'snapshot_sha256', 'update_op_id'] as $k) {
            self::str($b, $k);
        }
        if (!Uuid::isCanonical($b['update_op_id'])) {
            throw new ProtocolException('update_op_id: uuid');
        }
        if (!Grant::isComponent($b['component'])) {
            throw new ProtocolException('component: bad syntax');
        }
        if (preg_match('/\A[0-9a-f]{64}\z/', $b['snapshot_sha256']) !== 1) {
            throw new ProtocolException('snapshot_sha256: 64 lower-case hex');
        }
        if (!in_array($b['reason'], self::REASONS, true)) {
            throw new ProtocolException('reason: unknown');
        }
    }

    /**
     * @param array<string,mixed> $b
     * @param string[]|null $hosts
     */
    private static function checkBackupRun(array $b, ?array $hosts, ?string $orgId, ?string $siteId): void
    {
        self::keys($b, self::BACKUP_KEYS, []);
        self::str($b, 'plan_id');
        if (!self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        self::setNo($b['set_no'], 'set_no');
        if ($b['prev_set_no'] !== null) {
            self::setNo($b['prev_set_no'], 'prev_set_no');
            if ($b['prev_set_no'] >= $b['set_no']) {
                throw new ProtocolException('prev_set_no must be below set_no');
            }
        }
        self::str($b, 'org_pub');
        if (strlen(Bytes::fromB64u($b['org_pub'])) !== 32) {
            throw new ProtocolException('org_pub: 32 bytes');
        }
        self::storage($b['storage'], $hosts, $orgId, $siteId);
        $s = $b['scope'];
        if (!is_array($s) || self::isList($s)) {
            throw new ProtocolException('scope: object');
        }
        self::keys($s, ['db', 'files'], []);
        if (!is_bool($s['db']) || !is_bool($s['files']) || (!$s['db'] && !$s['files'])) {
            throw new ProtocolException('scope: files/db booleans, at least one true');
        }
        self::patterns($b['exclude'], 'exclude', false);
        if (!is_int($b['cpu_limit_pct']) || $b['cpu_limit_pct'] < 5 || $b['cpu_limit_pct'] > 100) {
            throw new ProtocolException('cpu_limit_pct: 5..100');
        }
    }

    /** @param array<string,mixed> $b */
    private static function checkJobTick(array $b): void
    {
        self::keys($b, ['job_op_id'], ['ack', 'cancel', 'downloads', 'uploads']);
        self::str($b, 'job_op_id');
        if (!Uuid::isCanonical($b['job_op_id'])) {
            throw new ProtocolException('job_op_id: uuid');
        }
        // slice 4: ack / cancel (scan jobs only) never together with transfer URLs (backup / restore jobs only)
        if (array_key_exists('ack', $b) && (!is_int($b['ack']) || $b['ack'] < 0 || $b['ack'] > Bytes::U32_MAX)) {
            throw new ProtocolException('ack: integer 0 .. 2^32-1');
        }
        if (array_key_exists('cancel', $b) && $b['cancel'] !== true) {
            throw new ProtocolException('cancel: only true (absent = no cancel)');
        }
        if ((array_key_exists('ack', $b) || array_key_exists('cancel', $b)) && (array_key_exists('uploads', $b) || array_key_exists('downloads', $b))) {
            throw new ProtocolException('ack/cancel (scan jobs) and uploads/downloads (backup/restore jobs) never together');
        }
        foreach (['uploads', 'downloads'] as $k) {
            if (!array_key_exists($k, $b)) {
                continue;
            }
            $list = $b[$k];
            if (!is_array($list) || $list === [] || !self::isList($list) || count($list) > self::MAX_TRANSFERS) {
                throw new ProtocolException($k . ': list of 1..' . self::MAX_TRANSFERS);
            }
            $seen = [];
            foreach ($list as $e) {
                if (!is_array($e) || ($e !== [] && self::isList($e))) {
                    throw new ProtocolException($k . ': entries are objects');
                }
                self::keys($e, $k === 'uploads' ? ['exp', 'headers', 'name', 'url'] : ['exp', 'name', 'url'], []);
                if (!is_string($e['name']) || !Storage::isName($e['name'])) {
                    throw new ProtocolException($k . ': name o/<hex> or sets/<n>.json');
                }
                if (isset($seen[$e['name']])) {
                    throw new ProtocolException($k . ': duplicate name');
                }
                $seen[$e['name']] = true;
                if (!is_string($e['url']) || $e['url'] === '' || strlen($e['url']) > self::URL_MAX || preg_match('/[\x00-\x20\x7f-\xff]/', $e['url']) === 1) {
                    throw new ProtocolException($k . ': url');
                }
                if (!is_int($e['exp']) || $e['exp'] < 1 || $e['exp'] > Bytes::U32_MAX) {
                    throw new ProtocolException($k . ': exp');
                }
                if ($k === 'uploads') {
                    $h = $e['headers'];
                    if (!is_array($h) || $h === [] || self::isList($h)) {
                        throw new ProtocolException('uploads: headers object');
                    }
                    foreach ($h as $hn => $hv) {
                        if (!in_array((string) $hn, self::UPLOAD_HEADERS, true) || !is_string($hv) || $hv === '' || strlen($hv) > 128
                            || preg_match('/[\x00-\x1f\x7f-\xff]/', $hv) === 1) {
                            throw new ProtocolException('uploads: header ' . $hn);
                        }
                    }
                    if (($h['If-None-Match'] ?? null) !== '*' || !isset($h['x-amz-checksum-sha256'])) {
                        throw new ProtocolException('uploads: If-None-Match "*" and x-amz-checksum-sha256 required');
                    }
                }
            }
        }
    }

    /**
     * @param array<string,mixed> $b
     * @param string[]|null $hosts
     */
    private static function checkRestoreFull(array $b, ?array $hosts, ?string $orgId, ?string $siteId): void
    {
        self::keys($b, self::RESTORE_KEYS, []);
        self::str($b, 'plan_id');
        if (!self::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        self::setNo($b['set_no'], 'set_no');
        self::setNo($b['pre_restore_set_no'], 'pre_restore_set_no');
        if ($b['pre_restore_set_no'] === $b['set_no']) {
            throw new ProtocolException('pre_restore_set_no must differ from set_no');
        }
        foreach (['set_root', 'pre_restore_set_root'] as $k) {
            if (!is_string($b[$k]) || preg_match('/\A[0-9a-f]{64}\z/', $b[$k]) !== 1) {
                throw new ProtocolException($k . ': 64 lower-case hex');
            }
        }
        self::storage($b['storage'], $hosts, $orgId, $siteId);
        $t = $b['ticket'];
        if (!is_array($t) || self::isList($t)) {
            throw new ProtocolException('ticket: object');
        }
        self::keys($t, ['exp', 'sealed_dek_for_site'], []);
        // not str(): its 2048 characters hold the sealed DEKs of at most 34 sets, and a set's dek_ids name every older set
        // its objects come from (DekBundle allows 10000); real e2e 2026-12-11: a site with 38 such sets could not be restored
        if (!is_string($t['sealed_dek_for_site']) || $t['sealed_dek_for_site'] === '' || strlen($t['sealed_dek_for_site']) > self::SEALED_DEK_B64_MAX) {
            throw new ProtocolException('ticket: sealed_dek_for_site');
        }
        $sealed = Bytes::fromB64u($t['sealed_dek_for_site']);
        if (strlen($sealed) < 48 + 4 + 13) {
            throw new ProtocolException('ticket: sealed_dek_for_site');
        }
        if (!is_int($t['exp']) || $t['exp'] < 1) {
            throw new ProtocolException('ticket: exp');
        }
        self::patterns($b['keep'], 'keep', true);
    }

    /** @param array<string,mixed> $b */
    private static function checkUploadRequest(array $b): void
    {
        self::keys($b, ['name', 'op_id', 'sha256', 'size'], []);
        self::checkDownloadRequest(['name' => $b['name'], 'op_id' => $b['op_id']]);
        if (!is_string($b['sha256']) || preg_match('/\A[0-9a-f]{64}\z/', $b['sha256']) !== 1) {
            throw new ProtocolException('sha256: 64 lower-case hex');
        }
        if (!is_int($b['size']) || $b['size'] < 1 || $b['size'] > 64 * 1048576) {
            throw new ProtocolException('size: 1 .. 64 MiB');
        }
        if (Storage::isObjectName($b['name']) && substr($b['name'], 2) !== $b['sha256']) {
            throw new ProtocolException('object name must be the SHA-256 of its bytes');
        }
    }

    /** @param array<string,mixed> $b */
    private static function checkDownloadRequest(array $b): void
    {
        self::keys($b, ['name', 'op_id'], []);
        if (!is_string($b['op_id']) || !Uuid::isCanonical($b['op_id'])) {
            throw new ProtocolException('op_id: uuid');
        }
        if (!is_string($b['name']) || !Storage::isName($b['name'])) {
            throw new ProtocolException('name: o/<hex> or sets/<n>.json');
        }
    }

    /**
     * @param mixed $s
     * @param string[]|null $hosts
     */
    private static function storage($s, ?array $hosts, ?string $orgId, ?string $siteId): void
    {
        if (!is_array($s) || self::isList($s)) {
            throw new ProtocolException('storage: object');
        }
        self::keys($s, ['host', 'prefix'], []);
        if (!is_string($s['host']) || !Storage::isHost($s['host']) || ($hosts !== null && !Storage::hostAllowed($s['host'], $hosts))) {
            throw new ProtocolException('storage.host: not allowed by this build');
        }
        if (!is_string($s['prefix']) || !Storage::isPrefix($s['prefix'], $orgId, $siteId)) {
            throw new ProtocolException('storage.prefix: "<path>/<org_id>/<site_id>/"');
        }
    }

    /** @param mixed $n */
    private static function setNo($n, string $k): void
    {
        if (!is_int($n) || $n < 1 || $n > Bytes::U32_MAX) {
            throw new ProtocolException($k . ': 1 .. 2^32-1');
        }
    }

    /** @param mixed $list */
    private static function patterns($list, string $k, bool $keep): void
    {
        if (!is_array($list) || !self::isList($list) || count($list) > self::MAX_LIST) {
            throw new ProtocolException($k . ': list of at most 100');
        }
        foreach ($list as $p) {
            if (!is_string($p) || !($keep ? self::isKeepPath($p) : self::isExcludePattern($p))) {
                throw new ProtocolException($k . ': bad entry');
            }
        }
        if (count(array_unique($list)) !== count($list)) {
            throw new ProtocolException($k . ': duplicate entry');
        }
    }

    /** @param array<mixed> $a */
    private static function isList(array $a): bool
    {
        return $a === [] || array_keys($a) === range(0, count($a) - 1);
    }

    /**
     * Object whose values may also be lists (of strings) and null (slice-3 bodies).
     * @return array<string,mixed>
     */
    private static function objectWithLists(string $body, int $depth): array
    {
        $v = Json::decode($body, $depth + 1);
        if (!($v instanceof \stdClass)) {
            throw new ProtocolException('body: JSON object');
        }
        return self::toArrayWithLists($v);
    }

    /** @return array<string,mixed> */
    private static function toArrayWithLists(\stdClass $o): array
    {
        $out = [];
        foreach (get_object_vars($o) as $k => $v) {
            if ($v instanceof \stdClass) {
                $v = self::toArrayWithLists($v);
                if ($v === []) {
                    throw new ProtocolException('body: empty object');
                }
            } elseif (is_array($v)) {
                foreach ($v as $x) {
                    if (!is_string($x)) {
                        throw new ProtocolException('body: lists hold strings only');
                    }
                }
            } elseif (is_float($v)) {
                throw new ProtocolException('body: floats are not allowed');
            }
            $out[(string) $k] = $v;
        }
        return $out;
    }

    /** @return array<string,mixed> object as nested arrays */
    private static function object(string $body, int $depth): array
    {
        $v = Json::decode($body, $depth + 1);
        if (!($v instanceof \stdClass)) {
            throw new ProtocolException('body: JSON object');
        }
        return self::toArray($v);
    }

    /** @return array<string,mixed> */
    private static function toArray(\stdClass $o): array
    {
        $out = [];
        foreach (get_object_vars($o) as $k => $v) {
            if ($v instanceof \stdClass) {
                $v = self::toArray($v);
            } elseif (is_array($v) || is_float($v) || $v === null) {
                throw new ProtocolException('body: lists, floats and null are not allowed');
            }
            $out[(string) $k] = $v;
        }
        return $out;
    }

    /**
     * @param array<string,mixed> $b
     * @param string[] $required
     * @param string[] $optional
     */
    private static function keys(array $b, array $required, array $optional): void
    {
        $have = array_keys($b);
        foreach ($required as $k) {
            if (!array_key_exists($k, $b)) {
                throw new ProtocolException('missing ' . $k);
            }
        }
        foreach ($have as $k) {
            if (!in_array($k, $required, true) && !in_array($k, $optional, true)) {
                throw new ProtocolException('unknown field ' . $k);
            }
        }
    }

    /** @param array<string,mixed> $b */
    private static function str(array $b, string $k): void
    {
        if (!is_string($b[$k]) || $b[$k] === '' || strlen($b[$k]) > 2048) {
            throw new ProtocolException($k . ': non-empty string');
        }
    }
}
