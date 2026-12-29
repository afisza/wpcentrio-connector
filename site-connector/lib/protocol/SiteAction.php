<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * SLICE-15 (D75, connector 0.10.0): the everyday jobs inside WordPress that a person does from the panel. Five small commands
 * (A+B, synchronous) with a closed list of actions each, and one reading (`diagnose` scope "manage", R0). There is no free
 * command, no SQL, no path and no PHP in any of them: a value outside these lists is refused by B, by A and by the connector.
 *
 *   comment.moderate   R2  {"action":"approve"|"hold"|"spam"|"trash"|"restore"|"delete","ids":[1..100 ids],"plan_id"}
 *                          {"action":"empty_spam"|"empty_trash","plan_id"}
 *   user.manage        R3  {"action":"create","email","login","plan_id","role"}
 *                          {"action":"role","login","plan_id","role","user_id"}
 *                          {"action":"delete","login","plan_id","reassign":id|null,"user_id"}
 *                          {"action":"logout","login","plan_id","user_id"}
 *   plugin.activate    R2  {"component":"plugin:dir/file.php","plan_id"}
 *   plugin.deactivate  R2  the same
 *   config.set         R3  {"name":"WP_DEBUG"|"WP_DEBUG_DISPLAY"|"WP_DEBUG_LOG","plan_id","value":bool}
 *                          {"name":"WP_MEMORY_LIMIT","plan_id","value":one of MEMORY}
 *                          {"name":"keys","plan_id"}   new security keys, made on the site and never sent anywhere
 *   db.repair          R3  {"plan_id","tables":[1..50 table names]}
 *   translation.update R2  {"action":"update","plan_id"}   (D85, connector 0.11.0) every language pack the site itself offers
 *
 * comment.moderate, user.manage and config.set are new in registry 1.7, translation.update in 1.8; the other kinds were
 * reserved in CONTRACT 1.4.
 */
final class SiteAction
{
    public const COMMENTS = 'comment.moderate';
    public const USERS = 'user.manage';
    public const ACTIVATE = 'plugin.activate';
    public const DEACTIVATE = 'plugin.deactivate';
    public const CONFIG = 'config.set';
    public const REPAIR = 'db.repair';
    public const TRANSLATIONS = 'translation.update';

    /** op_kind => class */
    public const KINDS = [self::COMMENTS => 'R2', self::USERS => 'R3', self::ACTIVATE => 'R2', self::DEACTIVATE => 'R2', self::CONFIG => 'R3', self::REPAIR => 'R3',
        self::TRANSLATIONS => 'R2'];

    public const COMMENT_ACTIONS = ['approve', 'hold', 'spam', 'trash', 'restore', 'delete'];
    public const COMMENT_EMPTY = ['empty_spam', 'empty_trash'];
    public const MAX_COMMENTS = 100;
    public const USER_ACTIONS = ['create', 'role', 'delete', 'logout'];
    public const FLAGS = ['WP_DEBUG', 'WP_DEBUG_DISPLAY', 'WP_DEBUG_LOG'];
    public const MEMORY = ['128M', '256M', '512M', '768M', '1024M'];
    public const KEYS = 'keys';
    public const MAX_TABLES = 50;
    public const MAX_FAILED = 50;

    /** The reading: diagnose {"manage":{"view",…},"scopes":["manage"]}. */
    public const SCOPE = 'manage';
    public const VIEWS = ['comments', 'users', 'settings'];
    public const COMMENT_STATUSES = ['hold', 'spam', 'approved', 'trash'];
    public const PAGE = 50;
    public const MAX_PAGE = 2000;

    private const MAX_ID = 9007199254740991;

    /** @param array<string,mixed> $b */
    public static function body(string $kind, array $b): string
    {
        self::check($kind, $b);
        return Json::canonical($b);
    }

    /** @return array<string,mixed> */
    public static function parse(string $kind, string $body): array
    {
        if (strlen($body) > 16384) {
            throw new ProtocolException('body: too large');
        }
        $b = self::plain($body, 3);
        self::check($kind, $b);
        return $b;
    }

    /** @param array<string,mixed> $b */
    private static function check(string $kind, array $b): void
    {
        if (!isset(self::KINDS[$kind])) {
            throw new ProtocolException('unknown kind');
        }
        if (!is_string($b['plan_id'] ?? null) || !Bodies::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        unset($b['plan_id']);
        switch ($kind) {
            case self::COMMENTS:
                self::comments($b);
                return;
            case self::USERS:
                self::users($b);
                return;
            case self::CONFIG:
                self::config($b);
                return;
            case self::TRANSLATIONS:
                self::keys($b, ['action']);
                if ($b['action'] !== 'update') {
                    throw new ProtocolException('action');
                }
                return;
            case self::REPAIR:
                self::keys($b, ['tables']);
                self::listOf($b['tables'], self::MAX_TABLES, 'tables');
                foreach ($b['tables'] as $t) {
                    if (!is_string($t) || preg_match('/\A[A-Za-z0-9_$-]{1,64}\z/', $t) !== 1) {
                        throw new ProtocolException('tables: table names');
                    }
                }
                return;
            default:
                self::keys($b, ['component']);
                if (!is_string($b['component']) || strncmp($b['component'], 'plugin:', 7) !== 0 || strpos($b['component'], '/') === false
                    || !Grant::isComponent($b['component'])) {
                    throw new ProtocolException('component: plugin:<dir>/<file>.php');
                }
        }
    }

    /** @param array<string,mixed> $b */
    private static function comments(array $b): void
    {
        $a = $b['action'] ?? null;
        if (in_array($a, self::COMMENT_EMPTY, true)) {
            self::keys($b, ['action']);
            return;
        }
        if (!in_array($a, self::COMMENT_ACTIONS, true)) {
            throw new ProtocolException('action');
        }
        self::keys($b, ['action', 'ids']);
        self::listOf($b['ids'], self::MAX_COMMENTS, 'ids');
        foreach ($b['ids'] as $id) {
            self::id($id, 'ids');
        }
    }

    /** @param array<string,mixed> $b */
    private static function users(array $b): void
    {
        $a = $b['action'] ?? null;
        $fields = ['create' => ['action', 'email', 'login', 'role'], 'role' => ['action', 'login', 'role', 'user_id'],
            'delete' => ['action', 'login', 'reassign', 'user_id'], 'logout' => ['action', 'login', 'user_id']];
        if (!is_string($a) || !isset($fields[$a])) {
            throw new ProtocolException('action');
        }
        self::keys($b, $fields[$a]);
        if (!is_string($b['login']) || $b['login'] === '' || strlen($b['login']) > 60 || preg_match('/[\x00-\x1f\x7f]/', $b['login']) === 1) {
            throw new ProtocolException('login: 1..60 bytes without control characters');
        }
        // a new account gets a plain name, the same one WordPress takes in its strict mode
        if ($a === 'create' && preg_match('/\A[A-Za-z0-9_.@-]{3,60}\z/', $b['login']) !== 1) {
            throw new ProtocolException('login: 3..60 of A-Z a-z 0-9 _ . @ -');
        }
        if (isset($b['email']) && (!is_string($b['email']) || strlen($b['email']) > 100 || filter_var($b['email'], FILTER_VALIDATE_EMAIL) === false)) {
            throw new ProtocolException('email');
        }
        if ($a === 'create' && !isset($b['email'])) {
            throw new ProtocolException('email');
        }
        if (array_key_exists('role', $b) && (!is_string($b['role']) || preg_match('/\A[a-z0-9_-]{1,60}\z/', $b['role']) !== 1)) {
            throw new ProtocolException('role');
        }
        if (array_key_exists('user_id', $b)) {
            self::id($b['user_id'], 'user_id');
        }
        if (array_key_exists('reassign', $b) && $b['reassign'] !== null) {
            self::id($b['reassign'], 'reassign');
            if ($b['reassign'] === $b['user_id']) {
                throw new ProtocolException('reassign: another account');
            }
        }
    }

    /** @param array<string,mixed> $b */
    private static function config(array $b): void
    {
        $n = $b['name'] ?? null;
        if ($n === self::KEYS) {
            self::keys($b, ['name']);
            return;
        }
        self::keys($b, ['name', 'value']);
        if (!(in_array($n, self::FLAGS, true) && is_bool($b['value'])) && !($n === 'WP_MEMORY_LIMIT' && in_array($b['value'], self::MEMORY, true))) {
            throw new ProtocolException('name, value');
        }
    }

    // ------------------------------------------------------------------ the reading

    /** @param array<string,mixed> $view */
    public static function diagnose(array $view): string
    {
        self::checkView($view);
        return Json::canonical(['manage' => $view, 'scopes' => [self::SCOPE]]);
    }

    /** @param array<string,mixed> $b the decoded diagnose body @return array<string,mixed> the view */
    public static function parseDiagnose(array $b): array
    {
        self::keys($b, ['manage', 'scopes']);
        if ($b['scopes'] !== [self::SCOPE] || !is_array($b['manage'])) {
            throw new ProtocolException('scopes: manage comes alone, with its object');
        }
        self::checkView($b['manage']);
        return $b['manage'];
    }

    /** @param array<string,mixed> $v */
    private static function checkView(array $v): void
    {
        $view = $v['view'] ?? null;
        if (!in_array($view, self::VIEWS, true)) {
            throw new ProtocolException('view');
        }
        if ($view === 'settings') {
            self::keys($v, ['view']);
            return;
        }
        self::keys($v, $view === 'comments' ? ['page', 'status', 'view'] : ['page', 'view']);
        if (!is_int($v['page']) || $v['page'] < 1 || $v['page'] > self::MAX_PAGE) {
            throw new ProtocolException('page: 1..' . self::MAX_PAGE);
        }
        if ($view === 'comments' && !in_array($v['status'], self::COMMENT_STATUSES, true)) {
            throw new ProtocolException('status');
        }
    }

    /**
     * The site's answer. Comments and accounts are personal data of other people: no e-mail address and no IP address leaves
     * the site, and an answer that carries any other field is refused.
     *
     * @param mixed $r decoded JSON (arrays)
     */
    public static function checkReading(string $view, $r): void
    {
        if (!is_array($r) || ($r['view'] ?? null) !== $view) {
            throw new ProtocolException('view');
        }
        if ($view === 'settings') {
            self::keys($r, ['config', 'tables', 'view']);
            $c = $r['config'];
            if (!is_array($c)) {
                throw new ProtocolException('config');
            }
            self::keys($c, ['admin_memory', 'debug', 'debug_display', 'debug_log', 'editable', 'keys_ok', 'memory', 'php_memory']);
            foreach (['debug', 'debug_display', 'debug_log', 'editable', 'keys_ok'] as $k) {
                if (!is_bool($c[$k])) {
                    throw new ProtocolException('config.' . $k);
                }
            }
            foreach (['admin_memory', 'memory', 'php_memory'] as $k) {
                self::text($c[$k], 20, 'config.' . $k);
            }
            $t = $r['tables'];
            if (!is_array($t)) {
                throw new ProtocolException('tables');
            }
            self::keys($t, ['checked', 'damaged', 'total']);
            self::count($t['checked'], 'tables.checked');
            self::count($t['total'], 'tables.total');
            self::rows($t['damaged'], self::MAX_TABLES, 'tables.damaged');
            foreach ($t['damaged'] as $x) {
                self::keys($x, ['message', 'name', 'repairable']);
                self::text($x['name'], 64, 'name');
                self::text($x['message'], 300, 'message');
                if (!is_bool($x['repairable'])) {
                    throw new ProtocolException('repairable');
                }
            }
            return;
        }
        self::count($r['page'] ?? null, 'page');
        self::count($r['total'] ?? null, 'total');
        self::rows($r['items'] ?? null, self::PAGE, 'items');
        if ($view === 'comments') {
            self::keys($r, ['counts', 'items', 'page', 'status', 'total', 'view']);
            if (!in_array($r['status'], self::COMMENT_STATUSES, true) || !is_array($r['counts'])) {
                throw new ProtocolException('status, counts');
            }
            self::keys($r['counts'], self::COMMENT_STATUSES);
            foreach ($r['counts'] as $n) {
                self::count($n, 'counts');
            }
            foreach ($r['items'] as $i) {
                self::keys($i, ['at', 'author', 'id', 'links', 'post', 'reply', 'text', 'type']);
                self::id($i['id'], 'id');
                self::iso($i['at'], 'at');
                self::count($i['links'], 'links');
                self::text($i['author'], 200, 'author');
                self::text($i['post'], 300, 'post');
                self::text($i['text'], 2000, 'text');
                self::text($i['type'], 20, 'type');
                if (!is_bool($i['reply'])) {
                    throw new ProtocolException('reply');
                }
            }
            return;
        }
        self::keys($r, ['items', 'others', 'page', 'roles', 'total', 'view']);
        self::count($r['others'], 'others');
        self::rows($r['roles'], 100, 'roles');
        foreach ($r['roles'] as $x) {
            self::keys($x, ['name', 'slug']);
            self::text($x['name'], 100, 'name');
            self::text($x['slug'], 60, 'slug');
        }
        foreach ($r['items'] as $i) {
            self::keys($i, ['admin', 'id', 'login', 'name', 'registered_at', 'roles', 'sessions']);
            self::id($i['id'], 'id');
            self::text($i['login'], 60, 'login');
            self::text($i['name'], 250, 'name');
            self::iso($i['registered_at'], 'registered_at');
            self::count($i['sessions'], 'sessions');
            if (!is_bool($i['admin']) || !is_array($i['roles']) || count($i['roles']) > 20) {
                throw new ProtocolException('admin, roles');
            }
            foreach ($i['roles'] as $x) {
                self::text($x, 60, 'roles');
            }
        }
    }

    /**
     * The done result of a command: {"action", "done", "left", …}. `done` = how many things changed, `left` = how many still
     * wait (an emptied folder works in portions).
     *
     * @param mixed $r decoded JSON (arrays)
     */
    public static function checkResult(string $kind, $r): void
    {
        if (!is_array($r)) {
            throw new ProtocolException('result: object');
        }
        self::keys($r, in_array($kind, [self::REPAIR, self::TRANSLATIONS], true) ? ['action', 'done', 'failed', 'left'] : ['action', 'done', 'left']);
        self::text($r['action'], 40, 'action');
        self::count($r['done'], 'done');
        self::count($r['left'], 'left');
        if ($kind === self::REPAIR) {
            self::rows($r['failed'], self::MAX_TABLES, 'failed', false);
            foreach ($r['failed'] as $t) {
                self::text($t, 64, 'failed');
            }
        }
        if ($kind === self::TRANSLATIONS) {   // type:slug:language of the packs WordPress could not install
            self::rows($r['failed'], self::MAX_FAILED, 'failed', false);
            foreach ($r['failed'] as $t) {
                self::text($t, 200, 'failed');
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    /** @return array<string,mixed> */
    private static function plain(string $json, int $depth): array
    {
        $v = Json::decode($json, $depth);
        if (!$v instanceof \stdClass) {
            throw new ProtocolException('body: JSON object');
        }
        $b = json_decode((string) json_encode($v), true);
        return is_array($b) ? $b : [];
    }

    /** @param array<string,mixed> $b @param string[] $want */
    private static function keys(array $b, array $want): void
    {
        $have = array_map('strval', array_keys($b));
        sort($have, SORT_STRING);
        sort($want, SORT_STRING);
        if ($have !== $want) {
            throw new ProtocolException('fields: ' . implode(', ', $want));
        }
    }

    /** @param mixed $v */
    private static function listOf($v, int $max, string $name): void
    {
        if (!is_array($v) || $v === [] || count($v) > $max || array_keys($v) !== range(0, count($v) - 1) || count(array_unique($v, SORT_REGULAR)) !== count($v)) {
            throw new ProtocolException($name . ': 1..' . $max . ' different values');
        }
    }

    /** @param mixed $v */
    private static function rows($v, int $max, string $name, bool $objects = true): void
    {
        if (!is_array($v) || count($v) > $max || ($v !== [] && array_keys($v) !== range(0, count($v) - 1))) {
            throw new ProtocolException($name . ': list of 0..' . $max);
        }
        foreach ($v as $x) {
            if ($objects && !is_array($x)) {
                throw new ProtocolException($name . ': objects');
            }
        }
    }

    /** @param mixed $v */
    private static function id($v, string $name): void
    {
        if (!is_int($v) || $v < 1 || $v > self::MAX_ID) {
            throw new ProtocolException($name . ': integer ≥ 1');
        }
    }

    /** @param mixed $v */
    private static function count($v, string $name): void
    {
        if (!is_int($v) || $v < 0 || $v > self::MAX_ID) {
            throw new ProtocolException($name . ': integer ≥ 0');
        }
    }

    /** @param mixed $v */
    private static function text($v, int $max, string $name): void
    {
        if (!is_string($v) || strlen($v) > $max) {
            throw new ProtocolException($name . ': text of at most ' . $max . ' bytes');
        }
    }

    /** @param mixed $v */
    private static function iso($v, string $name): void
    {
        if (!is_string($v) || preg_match('/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/', $v) !== 1) {
            throw new ProtocolException($name . ': ISO time');
        }
    }
}
