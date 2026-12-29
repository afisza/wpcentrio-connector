<?php
/**
 * Plugin Name: WPCentrio Connector update guard
 * Description: Undoes a plugin or theme update that breaks the front page, without the panel (SLICE-2 §2, D23). Installed and armed by the Site Connector for one update at a time.
 * Version:     0.12.0
 *
 * Must-use file shipped inside the connector package and copied byte for byte (its SHA-256 is in the
 * build manifest). Port of prototype P6 (tested on real hosting 2026-12-04, with the cache-bypass fix).
 *
 * While disarmed it costs one lookup in the autoloaded options. While armed:
 *  - runner:  a request with a valid {prefix}-Guard-Run header is served here, before regular plugins load,
 *             so a broken plugin cannot stop it. Every `gap` seconds (20 s, D23) it sends its OWN marked
 *             request to the front page and reads how that request ended;
 *  - probe:   a request with a valid {prefix}-Guard-Probe header records how it ended (fatal error, file,
 *             attribution to the component, status, body length). Visitor requests never record anything;
 *  - decides: rollback only when two of its own front-page requests, at least `gap` seconds apart, end with a
 *             fatal error attributed to the updated component; visitors get a short 503 after the first such
 *             confirmation until the rollback is done (visitor_503); success = healthy for HEALTHY_SPAN seconds;
 *  - acts:    verifies the rollback grant (Ed25519 signature of key B, site, component, snapshot, not_after),
 *             marks it used in the connector's grant table (single use shared with the command route),
 *             puts the verified snapshot back, moves the broken copy to quarantine, invalidates OPcache,
 *             flushes the object cache and purges the page cache, then checks the front page again;
 *  - disarms at not_after, on success, after the rollback, or after OBSERVE_MAX without a decision.
 * Errors in visitors' requests never count; silence of the platform never counts.
 *
 * Profile mode (SLICE-5 §6.5, connector 0.6.0), independent of the update guard: a request with a valid {prefix}-Profile
 * header (see profileBoot) is measured — load time per component, self time of hook callbacks, query count per component —
 * and the numbers go into the option {key}_profile (≤ 64 KiB), never into the response. Visitors are never profiled.
 *
 * PHP 7.4 – 8.5. No dependency on the connector plugin's code.
 */

namespace Platform\X5f273c5d8f\Guard;

defined('ABSPATH') || exit;

// Loaded once per request (WordPress includes it; the connector may require it when arming). Not class_exists():
// the class below is declared at compile time, before this line runs.
if (\defined(__NAMESPACE__ . '\\LOADED')) {
    return;
}
\define(__NAMESPACE__ . '\\LOADED', true);

final class Guard
{
    const SLUG = 'site-connector';
    const HEADER_PREFIX = 'X-Site-Connector';
    const VERSION = '0.12.0';

    const HEAD = "<?php exit; ?>\n";
    const FATALS = array(1, 4, 16, 64, 256, 4096); // E_ERROR E_PARSE E_CORE_ERROR E_COMPILE_ERROR E_USER_ERROR E_RECOVERABLE_ERROR
    const SLICE = 240.0;        // wall seconds one runner request lives before it hands over to a fresh one
    const HTTP_TO = 30.0;       // probe HTTP timeout; a slower answer is resolved by its record
    const MAX_HOPS = 5;
    const HEALTHY_SPAN = 90.0;  // healthy front page for this long after the update = success
    const OBSERVE_MAX = 900.0;  // no decision after this long = disarm (the App's verification decides)
    const PRE_APPLY_MAX = 120.0;

    public static $dir = null;
    public static $state = null;
    public static $probe = null;
    public static $written = false;
    public static $reserve = null;
    public static $bodyLen = 0;
    public static $depth = 0;
    public static $lastExc = null;
    public static $lastLoaded = null;
    public static $wrapped = array();
    public static $sliceOk = false;
    public static $cpu0 = null;
    public static $wall0 = null;

    /* ------------------------------------------------------------------ boot */

    public static function key($suffix = '')
    {
        $k = str_replace('-', '_', self::SLUG);
        return $suffix === '' ? $k : $k . '_' . $suffix;
    }

    public static function header($suffix)
    {
        return self::HEADER_PREFIX . '-' . $suffix;
    }

    /** $_SERVER name of a request header. */
    public static function serverKey($suffix)
    {
        return 'HTTP_' . strtoupper(str_replace('-', '_', self::header($suffix)));
    }

    public static function boot()
    {
        self::rescue();
        $pf = self::serverKey('Profile');
        if (isset($_SERVER[$pf]) && is_string($_SERVER[$pf])) {
            self::profileBoot($_SERVER[$pf]);
        }
        $opt = get_option(self::key('guard'));
        if (!is_array($opt) || empty($opt['armed']) || !isset($opt['dir']) || !is_string($opt['dir'])) {
            return; // disarmed
        }
        self::$dir = $opt['dir'];
        $s = self::readState();
        if (!$s || empty($s['armed'])) {
            return;
        }
        self::$state = $s;
        $run = self::serverKey('Guard-Run');
        if (isset($_SERVER[$run])) {
            if (hash_equals(self::mac('run', $s['op_id']), (string) $_SERVER[$run])) {
                self::runnerRequest();
                exit;
            }
            return;
        }
        $pk = self::serverKey('Guard-Probe');
        if (isset($_SERVER[$pk])) {
            $p = explode('.', (string) $_SERVER[$pk], 2);
            if (count($p) === 2 && preg_match('/\A[a-f0-9]{16}\z/', $p[0]) === 1 && hash_equals(self::mac('probe', $p[0]), $p[1])) {
                self::probeMode($p[0]);
            }
            return;
        }
        // A visitor's request: never evidence; it may only wake the runner.
        if ($s['phase'] === 'baseline' && microtime(true) - $s['armed_at'] > 180) {
            self::disarm($s, 'arm_aborted');
            return;
        }
        if (!empty($s['shed']) && !empty($s['visitor_503']) && in_array($s['phase'], array('observing', 'restoring'), true)
            && !self::exempt()) {
            self::maintenancePage();
            self::maybeWake();
            exit;
        }
        register_shutdown_function(array(__CLASS__, 'maybeWake'));
    }

    /**
     * Rescue boot for the command route: a component that dies while it loads would also kill the request that
     * carries the repair. Nothing is stored: the active plugins and the theme options are filtered for this request only,
     * and only for a POST to exactly the connector's command route (the connector still checks every signature).
     *  - Grant header (only update.rollback may carry one; every other use is refused by the connector): WordPress loads
     *    without the components of the updates whose grants are still valid (option {key}_rescue, written by the
     *    connector before it installs).
     *  - Rescue header "restore" (only file.restore may carry it; every other use is refused by the connector): a file
     *    taken to quarantine may be required by the theme or a plugin, so WordPress loads with the connector only and
     *    without the theme, and the file can come back (automatic undo, SLICE-4 §4.4).
     */
    public static function rescue()
    {
        $grant = isset($_SERVER[self::serverKey('Grant')]);
        $restore = isset($_SERVER[self::serverKey('Rescue')]) && $_SERVER[self::serverKey('Rescue')] === 'restore';
        if ((!$grant && !$restore) || !isset($_SERVER['REQUEST_METHOD']) || $_SERVER['REQUEST_METHOD'] !== 'POST' || !self::commandRoute()) {
            return;
        }
        $plugins = array();
        $themes = array();
        if ($grant) {
            $list = get_option(self::key('rescue'));
            foreach (is_array($list) ? $list : array() as $e) {
                if (!is_array($e) || !isset($e['component'], $e['until']) || (int) $e['until'] < time()) {
                    continue;
                }
                $p = explode(':', (string) $e['component'], 2);
                if (count($p) === 2 && $p[0] === 'plugin') {
                    $plugins[] = $p[1];
                } elseif (count($p) === 2 && $p[0] === 'theme') {
                    $themes[] = $p[1];
                }
            }
        }
        if ($restore) {
            $only = function ($v) {
                if (!is_array($v)) {
                    return $v;
                }
                $keep = array();
                foreach ($v as $k => $file) {
                    $f = is_string($k) ? $k : (string) $file; // active_sitewide_plugins: file => time
                    if (strpos($f, self::SLUG . '/') === 0) {
                        $keep[$k] = $file;
                    }
                }
                return is_string(key($v)) ? $keep : array_values($keep);
            };
            add_filter('option_active_plugins', $only, PHP_INT_MAX);
            add_filter('site_option_active_sitewide_plugins', $only, PHP_INT_MAX);
        } elseif ($plugins) {
            add_filter('option_active_plugins', function ($v) use ($plugins) {
                return is_array($v) ? array_values(array_diff($v, $plugins)) : $v;
            }, PHP_INT_MAX);
        }
        if ($themes || $restore) {
            $none = self::key('rescue_none');
            $f = function ($v) use ($themes, $none, $restore) {
                return $restore || in_array($v, $themes, true) ? $none : $v; // no such directory: its functions.php is not loaded
            };
            add_filter('template', $f, PHP_INT_MAX);
            add_filter('stylesheet', $f, PHP_INT_MAX);
        }
    }

    /**
     * The request goes to exactly the connector's command route: the path /wp-json/<slug>/v1/command with no other
     * rest_route, or a rest_route of exactly /<slug>/v1/command (WordPress lets rest_route of the query win).
     */
    public static function commandRoute()
    {
        $route = '/' . self::SLUG . '/v1/command';
        if (isset($_POST['rest_route'])) {
            return false;
        }
        if (isset($_GET['rest_route'])) {
            return is_string($_GET['rest_route']) && rtrim($_GET['rest_route'], '/') === $route;
        }
        $path = (string) parse_url(isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '', PHP_URL_PATH);
        $path = rtrim(rawurldecode($path), '/');
        return substr($path, -strlen('/wp-json' . $route)) === '/wp-json' . $route;
    }

    /** Requests that never get the maintenance page: the connector's own routes and the App's probe. */
    public static function exempt()
    {
        $uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
        if (strpos($uri, '/wp-json/' . self::SLUG . '/') !== false || strpos(rawurldecode($uri), 'rest_route=/' . self::SLUG . '/') !== false) {
            return true;
        }
        return isset($_GET[self::key('probe')]);
    }

    public static function maintenancePage()
    {
        $pl = function_exists('get_locale') && strpos((string) get_locale(), 'pl') === 0;
        if (!headers_sent()) {
            header('HTTP/1.1 503 Service Unavailable', true, 503);
            header('Retry-After: 60');
            header('Cache-Control: no-store');
            header('X-LiteSpeed-Cache-Control: no-cache');
            header('Content-Type: text/html; charset=utf-8');
        }
        $msg = $pl ? 'Trwa aktualizacja, wróć za minutę.' : 'An update is in progress. Please come back in a minute.';
        echo '<!DOCTYPE html><html lang="' . ($pl ? 'pl' : 'en') . '"><head><meta charset="utf-8"><title>503</title>'
            . '<meta name="robots" content="noindex"></head><body><p>' . htmlspecialchars($msg, ENT_QUOTES, 'UTF-8') . '</p></body></html>';
    }

    /* ------------------------------------------------------------- helpers */

    public static function mac($kind, $id, $secret = null)
    {
        $secret = $secret !== null ? $secret : self::$state['secret'];
        return hash_hmac('sha256', $kind . '|' . $id, $secret);
    }

    public static function fnOk($fn)
    {
        if (!function_exists($fn)) {
            return false;
        }
        $dis = array_map('trim', explode(',', (string) ini_get('disable_functions')));
        return !in_array($fn, $dis, true);
    }

    public static function readFile($file)
    {
        $raw = @file_get_contents($file);
        if (!is_string($raw) || strncmp($raw, self::HEAD, strlen(self::HEAD)) !== 0) {
            return null;
        }
        $json = base64_decode(trim(substr($raw, strlen(self::HEAD))), true);
        $v = is_string($json) ? json_decode($json, true) : null;
        return is_array($v) ? $v : null;
    }

    public static function writeFile($file, $data)
    {
        $json = json_encode($data, JSON_UNESCAPED_SLASHES);
        if (!is_string($json)) {
            return false;
        }
        $tmp = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $old = umask(077);
        $ok = @file_put_contents($tmp, self::HEAD . base64_encode($json) . "\n") !== false;
        umask($old);
        if (!$ok) {
            return false;
        }
        return @rename($tmp, $file);
    }

    public static function readState()
    {
        return self::readFile(self::$dir . '/state.php');
    }

    public static function writeState($s)
    {
        self::$state = $s;
        return self::writeFile(self::$dir . '/state.php', $s);
    }

    /** Runner writes: only while the state file still exists (the connector may have stopped the guard meanwhile). */
    public static function runnerWrite($s)
    {
        if (!is_file(self::$dir . '/state.php')) {
            return false;
        }
        return self::writeState($s);
    }

    public static function log($msg)
    {
        $f = self::$dir . '/guard.log';
        if (@filesize($f) > 262144) {
            @rename($f, $f . '.1');
        }
        @file_put_contents($f, sprintf("%s %s\n", gmdate('Y-m-d\TH:i:s\Z'), $msg), FILE_APPEND);
    }

    public static function norm($p)
    {
        return str_replace('\\', '/', (string) $p);
    }

    public static function inComp($file)
    {
        if (!$file || !self::$state) {
            return false;
        }
        return strpos(self::norm($file), rtrim(self::norm(self::$state['comp_dir']), '/') . '/') === 0;
    }

    public static function rmTree($p)
    {
        if (is_link($p) || is_file($p)) {
            return @unlink($p);
        }
        if (!is_dir($p)) {
            return true;
        }
        foreach (scandir($p) ?: array() as $e) {
            if ($e !== '.' && $e !== '..') {
                self::rmTree($p . '/' . $e);
            }
        }
        return @rmdir($p);
    }

    /** Regular files below $dir, sorted; null on a symbolic link. */
    public static function files($dir)
    {
        if (!is_dir($dir) || is_link($dir)) {
            return null;
        }
        $out = array();
        $stack = array('');
        while ($stack) {
            $rel = array_pop($stack);
            $abs = $rel === '' ? $dir : $dir . '/' . $rel;
            foreach (scandir($abs) ?: array() as $e) {
                if ($e === '.' || $e === '..') {
                    continue;
                }
                $r = $rel === '' ? $e : $rel . '/' . $e;
                if (is_link($dir . '/' . $r)) {
                    return null;
                }
                if (is_dir($dir . '/' . $r)) {
                    $stack[] = $r;
                } elseif (is_file($dir . '/' . $r)) {
                    $out[] = $r;
                }
            }
        }
        sort($out, SORT_STRING);
        return $out;
    }

    public static function opcacheInvalidate($dir)
    {
        if (!self::fnOk('opcache_invalidate')) {
            return 0;
        }
        $n = 0;
        foreach (self::files($dir) ?: array() as $r) {
            if (substr($r, -4) === '.php') {
                @opcache_invalidate($dir . '/' . $r, true);
                $n++;
            }
        }
        return $n;
    }

    /* ------------------------------------------------------------------ HTTP */

    public static function http($url, array $headers, $timeout)
    {
        $t0 = microtime(true);
        $res = array('ok' => false, 'status' => 0, 'loc' => null, 'err' => null);
        $hdr = array();
        if (self::fnOk('curl_init') && self::fnOk('curl_exec')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, array(
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_TIMEOUT_MS => (int) ($timeout * 1000),
                CURLOPT_CONNECTTIMEOUT_MS => 2000,
                CURLOPT_NOSIGNAL => true,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_SSL_VERIFYPEER => false, // our own site over loopback
                CURLOPT_SSL_VERIFYHOST => 0,
                CURLOPT_HEADERFUNCTION => function ($c, $line) use (&$hdr) {
                    $hdr[] = trim($line);
                    return strlen($line);
                },
            ));
            $body = curl_exec($ch);
            if ($body === false) {
                $res['err'] = curl_errno($ch) . ' ' . curl_error($ch);
            } else {
                $res['ok'] = true;
                $res['status'] = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            }
            curl_close($ch);
        } elseif (ini_get('allow_url_fopen') && self::fnOk('stream_context_create')) {
            $ctx = stream_context_create(array(
                'http' => array('method' => 'GET', 'header' => implode("\r\n", $headers), 'timeout' => $timeout,
                    'follow_location' => 0, 'max_redirects' => 1, 'ignore_errors' => true),
                'ssl' => array('verify_peer' => false, 'verify_peer_name' => false),
            ));
            $http_response_header = null;
            $body = @file_get_contents($url, false, $ctx);
            $hdr = is_array($http_response_header) ? $http_response_header : array();
            if ($body === false && !$hdr) {
                $e = error_get_last();
                $res['err'] = $e ? $e['message'] : 'stream failed';
            } else {
                $res['ok'] = true;
                if ($hdr && preg_match('#^HTTP/\S+\s+(\d{3})#', $hdr[0], $m) === 1) {
                    $res['status'] = (int) $m[1];
                }
            }
        } else {
            $res['err'] = 'no_http_client';
        }
        foreach ($hdr as $h) {
            if (stripos($h, 'location:') === 0) {
                $res['loc'] = trim(substr($h, 9));
            }
        }
        $res['ms'] = (int) round((microtime(true) - $t0) * 1000);
        return $res;
    }

    /**
     * 2026-12-04 staging finding: LiteSpeed Cache answered the front-page probe from its cache in 3 ms (no PHP ran),
     * so a unique query argument forces a miss; probe responses are DONOTCACHEPAGE + no-store, so they are never cached.
     */
    public static function nocacheUrl($url, $id)
    {
        return $url . (strpos($url, '?') === false ? '?' : '&') . self::key('nc') . '=' . rawurlencode($id);
    }

    public static function triggerRunner($s)
    {
        $r = self::http(self::nocacheUrl($s['home'] . '/', bin2hex(random_bytes(6))),
            array(self::header('Guard-Run') . ': ' . self::mac('run', $s['op_id'], $s['secret']), 'Cache-Control: no-cache'), 1.5);
        return $r['ok'];
    }

    public static function probeLimit($s)
    {
        $me = (int) $s['max_exec'];
        return min($me > 0 ? $me : 30, 15);
    }

    /** CPU limits stretch in wall time on a busy host: allow four times the probe limit plus a margin. */
    public static function recordWait($s)
    {
        return 4 * self::probeLimit($s) + 15;
    }

    /* ------------------------------------------------------- arming (called by the connector) */

    /**
     * Arm for one update. Writes the state, then one baseline round of its own: the front page must be
     * healthy now and our marked request must come back, otherwise nothing could be attributed later.
     * $a: op_id component type comp_dir snap_dir snapshot_sha256 quarantine grant grant_sig b_pub site_id org_id
     *     not_after gap visitor_503 grant_table home site
     * @return array{ok:bool,reason:string}
     */
    public static function arm(array $a, $guardDir)
    {
        $t0 = microtime(true);
        self::$dir = $guardDir;
        foreach (array('', '/probes', '/history') as $sub) {
            if (!is_dir(self::$dir . $sub) && !@mkdir(self::$dir . $sub, 0700, true)) {
                return array('ok' => false, 'reason' => 'guard_dir_not_writable');
            }
        }
        $cur = self::readState();
        if ($cur && !empty($cur['armed']) && microtime(true) < $cur['not_after'] && $cur['op_id'] !== $a['op_id']) {
            self::disarm($cur, 'superseded');
        }
        $canExtend = self::fnOk('set_time_limit') && @set_time_limit(150);
        $me = (int) ini_get('max_execution_time');
        $budgetEnd = $t0 + ($canExtend ? 140 : max(5, ($me > 0 ? $me : 30) - 5));
        $s = $a + array(
            'armed' => true,
            'phase' => 'baseline',
            'secret' => bin2hex(random_bytes(16)),
            'armed_at' => microtime(true),
            'max_exec' => (int) ini_get('max_execution_time'),
            'rounds' => array(),
            'restores_done' => 0,
            'hb' => 0,
            'shed' => false,
            'guard_version' => self::VERSION,
        );
        if (!self::writeState($s)) {
            return array('ok' => false, 'reason' => 'state_write_failed');
        }
        update_option(self::key('guard'), array('dir' => self::$dir, 'armed' => true), true);
        $s['rounds'][] = self::newRound('baseline');
        $idx = count($s['rounds']) - 1;
        $deadline = min(microtime(true) + self::recordWait($s) + 2, $budgetEnd);
        while (true) {
            self::advanceRound($s, $idx);
            if ($s['rounds'][$idx]['verdict'] !== 'pending' || microtime(true) > $deadline) {
                break;
            }
            usleep(200000);
        }
        $v = $s['rounds'][$idx]['verdict'];
        if ($v !== 'healthy') {
            $why = 'baseline_' . ($v === 'broken_attr' || $v === 'broken_unattr' ? 'broken' : $v);
            foreach ($s['rounds'][$idx]['hops'] as $h) {
                if (!empty($h['res']['err']) && empty($h['pending'])) {
                    $why = 'no_loopback';
                }
            }
            self::disarm($s, 'refused:' . $why);
            return array('ok' => false, 'reason' => $why);
        }
        $s['phase'] = 'armed_pre_apply';
        $s['arm_ms'] = (int) round((microtime(true) - $t0) * 1000);
        self::writeState($s);
        return array('ok' => true, 'reason' => 'armed');
    }

    /** Called by the connector after the new files are in place: start observing. */
    public static function applied($opId, $guardDir)
    {
        self::$dir = $guardDir;
        $s = self::readState();
        if (!$s || empty($s['armed']) || $s['op_id'] !== $opId) {
            return false;
        }
        $s['phase'] = 'observing';
        $s['applied_at'] = microtime(true);
        $s['next_round_at'] = $s['applied_at'];
        self::writeState($s);
        return self::triggerRunner($s);
    }

    /** Called by the connector (rollback by command, unpair): stop without acting. */
    public static function stop($guardDir, $outcome)
    {
        self::$dir = $guardDir;
        $s = self::readState();
        if ($s && !empty($s['armed'])) {
            self::disarm($s, $outcome);
            return true;
        }
        return false;
    }

    /* ------------------------------------------------------------- probing */

    public static function newRound($kind)
    {
        return array('kind' => $kind, 'start' => microtime(true), 'hops' => array(), 'verdict' => 'pending', 'end' => null);
    }

    public static function sendProbe($s, $url)
    {
        $id = bin2hex(random_bytes(8));
        $res = self::http(self::nocacheUrl($url, $id),
            array(self::header('Guard-Probe') . ': ' . $id . '.' . self::mac('probe', $id, $s['secret']), 'Cache-Control: no-cache'), self::HTTP_TO);
        return array($id, $res);
    }

    public static function readRecord($id)
    {
        return self::readFile(self::$dir . '/probes/' . $id . '.php');
    }

    public static function waitRecord($id)
    {
        $wait = microtime(true) + 1.0;
        do {
            $rec = self::readRecord($id);
            if (!$rec) {
                usleep(50000);
            }
        } while (!$rec && microtime(true) < $wait);
        return $rec;
    }

    public static function timedOut($res)
    {
        $err = (string) $res['err'];
        return strpos($err, '28 ') === 0 || stripos($err, 'timed out') !== false || stripos($err, 'timeout') !== false
            || $res['ms'] >= self::HTTP_TO * 1000 - 200;
    }

    /** Advance one round (the front page, following own redirects) as far as possible without waiting. */
    public static function advanceRound(array &$s, $idx)
    {
        $r = &$s['rounds'][$idx];
        while ($r['verdict'] === 'pending') {
            $n = count($r['hops']);
            if ($n > 0 && !empty($r['hops'][$n - 1]['pending'])) {
                $h = &$r['hops'][$n - 1];
                $rec = self::readRecord($h['id']);
                if ($rec) {
                    $h['rec'] = $rec;
                    $h['pending'] = false;
                } elseif (microtime(true) - $h['sent'] > self::recordWait($s)) {
                    $h['hang'] = true;
                    $h['pending'] = false;
                } else {
                    unset($h, $r);
                    return;
                }
                unset($h);
            }
            if ($n === 0) {
                self::hop($s, $r, $s['home'] . '/');
                continue;
            }
            $last = $r['hops'][count($r['hops']) - 1];
            $v = self::classifyHop($last);
            if ($v === 'redirect') {
                $next = self::absolute($s, !empty($last['rec']['loc']) ? $last['rec']['loc'] : $last['res']['loc']);
                $seen = array();
                foreach ($r['hops'] as $hp) {
                    $seen[] = $hp['url'];
                }
                if ($next === null) {
                    $v = 'undetermined'; // off-site redirect: not ours to judge
                } elseif (in_array($next, $seen, true) || count($r['hops']) >= self::MAX_HOPS) {
                    $v = 'broken_unattr'; // redirect loop: not a fatal error, never acted on
                } else {
                    self::hop($s, $r, $next);
                    continue;
                }
            }
            $r['verdict'] = $v;
            $r['end'] = microtime(true);
        }
        unset($r);
    }

    private static function hop(array $s, array &$r, $url)
    {
        list($id, $res) = self::sendProbe($s, $url);
        $hop = array('id' => $id, 'url' => $url, 'sent' => microtime(true), 'res' => $res, 'rec' => null, 'pending' => false);
        if ($res['ok']) {
            $hop['rec'] = self::waitRecord($id);
        } elseif (self::timedOut($res)) {
            $hop['pending'] = true; // slow or hanging request: its record will tell
        }
        $r['hops'][] = $hop;
    }

    public static function absolute($s, $loc)
    {
        if (!$loc) {
            return null;
        }
        if (strpos($loc, '/') === 0 && strpos($loc, '//') !== 0) {
            $p = parse_url($s['home']);
            return $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '') . $loc;
        }
        $h = parse_url($s['home'], PHP_URL_HOST);
        return parse_url($loc, PHP_URL_HOST) === $h ? $loc : null;
    }

    /** healthy | broken_attr (fatal error attributed to the component) | broken_unattr | hang | undetermined | redirect */
    public static function classifyHop($hop)
    {
        if (!empty($hop['hang'])) {
            return 'hang';
        }
        $rec = $hop['rec'];
        $res = $hop['res'];
        if (!$rec) {
            return 'undetermined'; // no proof that OUR request was served by PHP (cache, firewall, other host)
        }
        $status = $res['ok'] ? $res['status'] : (int) $rec['status'];
        if ($rec['fatal']) {
            return $rec['attr'] ? 'broken_attr' : 'broken_unattr';
        }
        if ($status >= 300 && $status < 400 && ($rec['loc'] || $res['loc'])) {
            return 'redirect';
        }
        if ((int) $rec['body_len'] === 0) {
            return 'broken_unattr'; // white screen: the App's verification decides, the guard does not act
        }
        if ($status === 200) {
            return 'healthy';
        }
        return $status >= 500 ? 'broken_unattr' : 'undetermined';
    }

    /* --------------------------------------------------------- the runner */

    public static function runnerRequest()
    {
        if (self::fnOk('ignore_user_abort')) {
            ignore_user_abort(true);
        }
        if (self::fnOk('set_time_limit')) {
            self::$sliceOk = (bool) @set_time_limit(300);
        }
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        header('Content-Type: text/plain');
        header('Content-Length: 2');
        header('Connection: close');
        header('Cache-Control: no-store');
        echo 'ok';
        flush();
        if (self::fnOk('fastcgi_finish_request')) {
            fastcgi_finish_request();
        } elseif (self::fnOk('litespeed_finish_request')) {
            litespeed_finish_request();
        }
        self::runnerLoop();
    }

    public static function runnerLoop()
    {
        $me = (int) self::$state['max_exec'];
        $slice = self::$sliceOk ? self::SLICE : max(10, ($me > 0 ? $me : 30) - 8);
        $tEnd = microtime(true) + $slice;
        $lock = @fopen(self::$dir . '/runner.lock', 'c');
        if (!$lock) {
            return;
        }
        // Another runner may be about to leave (e.g. it saw "armed_pre_apply" a moment ago): wait a little.
        $got = false;
        for ($i = 0; $i < 25 && !$got; $i++) {
            $got = flock($lock, LOCK_EX | LOCK_NB);
            if (!$got) {
                usleep(200000);
            }
        }
        if (!$got) {
            fclose($lock);
            return;
        }
        while (true) {
            $s = self::readState();
            if (!$s || empty($s['armed'])) {
                break;
            }
            $now = microtime(true);
            $s['hb'] = $now;
            if ($s['phase'] === 'armed_pre_apply') {
                if ($now - $s['armed_at'] < self::PRE_APPLY_MAX) {
                    break; // the connector has not reported "applied" yet (it starts a runner then)
                }
                $s['phase'] = 'observing'; // the connector died during the update: observe anyway
                $s['applied_at'] = $now;
                $s['next_round_at'] = $now;
            }
            if ($now > $s['not_after']) {
                self::disarm($s, $s['phase'] === 'verify' ? 'restored_unverified' : 'expired');
                break;
            }
            if ($s['phase'] === 'observing' && $now - (float) $s['applied_at'] > self::OBSERVE_MAX) {
                self::disarm($s, 'no_decision');
                break;
            }
            foreach ($s['rounds'] as $i => $r) {
                if ($r['verdict'] === 'pending' && $r['kind'] !== 'baseline') {
                    self::advanceRound($s, $i);
                }
            }
            if ($s['phase'] === 'observing') {
                $d = self::decide($s);
                if ($d === 'restore') {
                    $s['phase'] = 'restoring';
                    if (!self::runnerWrite($s)) {
                        break;
                    }
                    if (!self::restore($s)) {
                        break; // restore() disarmed with the reason
                    }
                    $s['phase'] = 'verify';
                    $s['shed'] = false;
                    $s['next_round_at'] = microtime(true);
                } elseif ($d === 'healthy') {
                    self::disarm($s, 'healthy');
                    break;
                }
            } elseif ($s['phase'] === 'verify') {
                $done = array();
                foreach ($s['rounds'] as $r) {
                    if ($r['kind'] === 'verify' && $r['verdict'] !== 'pending') {
                        $done[] = $r;
                    }
                }
                if ($done) {
                    $last = end($done);
                    if ($last['verdict'] === 'healthy') {
                        self::disarm($s, 'restored');
                        break;
                    }
                    if (in_array($last['verdict'], array('broken_attr', 'broken_unattr', 'hang'), true) || count($done) >= 3) {
                        self::disarm($s, $last['verdict'] === 'undetermined' ? 'restored_unverified' : 'restored_unhealed');
                        break;
                    }
                }
            }
            $open = 0;
            foreach ($s['rounds'] as $r) {
                $open += ($r['verdict'] === 'pending' && $r['kind'] !== 'baseline') ? 1 : 0;
            }
            if (microtime(true) >= $s['next_round_at'] && $open < 2) {
                $kind = $s['phase'] === 'verify' ? 'verify' : 'observe';
                $s['rounds'][] = self::newRound($kind);
                $i = count($s['rounds']) - 1;
                $s['next_round_at'] = $s['rounds'][$i]['start'] + ($kind === 'verify' ? 3 : $s['gap']);
                if (count($s['rounds']) > 60) {
                    $s['rounds'] = array_slice($s['rounds'], -40); // keep the state file small
                    $i = count($s['rounds']) - 1;
                }
                if (!self::runnerWrite($s)) {
                    break;
                }
                self::advanceRound($s, $i);
                if (!self::runnerWrite($s)) {
                    break;
                }
                continue; // decide right away
            }
            if (!self::runnerWrite($s)) {
                break;
            }
            if (microtime(true) > $tEnd) {
                flock($lock, LOCK_UN);
                $ok = self::triggerRunner($s); // chain: next slice in a fresh request
                if ($ok || !self::$sliceOk || !flock($lock, LOCK_EX | LOCK_NB)) {
                    fclose($lock);
                    return;
                }
                @set_time_limit(300); // no free worker for the next slice: keep running here
                $tEnd = microtime(true) + $slice;
                self::log('runner chain failed, continuing in the same request');
            }
            usleep(200000);
        }
        flock($lock, LOCK_UN);
        fclose($lock);
    }

    /**
     * D23 on the contiguous finished prefix of observe rounds:
     *  - restore: the last two rounds are both broken_attr and started >= gap apart;
     *  - first confirmation (one broken_attr round): visitors get the 503 page (shed) until a later round differs;
     *  - healthy: the trailing run of healthy rounds spans >= HEALTHY_SPAN and nothing is pending.
     */
    public static function decide(array &$s)
    {
        $obs = array();
        foreach ($s['rounds'] as $r) {
            if ($r['kind'] === 'observe') {
                $obs[] = $r;
            }
        }
        $fin = array();
        foreach ($obs as $r) {
            if ($r['verdict'] === 'pending') {
                break;
            }
            $fin[] = $r;
        }
        $n = count($fin);
        if ($n === 0) {
            return null;
        }
        $b = $fin[$n - 1];
        if ($b['verdict'] === 'broken_attr') {
            if ($n >= 2 && $fin[$n - 2]['verdict'] === 'broken_attr' && $b['start'] - $fin[$n - 2]['start'] >= $s['gap'] - 0.05) {
                return 'restore';
            }
            if (empty($s['shed'])) {
                $s['shed'] = true;
                $s['shed_since'] = microtime(true);
                self::log('first confirmation: fatal error attributed to ' . $s['component'] . '; visitors get 503');
            }
            return null;
        }
        if (!empty($s['shed'])) {
            $s['shed'] = false;
            self::log('second round differs (' . $b['verdict'] . '); 503 off');
        }
        if ($b['verdict'] === 'healthy' && $n === count($obs)) {
            $first = $b;
            for ($i = $n - 1; $i >= 0 && $fin[$i]['verdict'] === 'healthy'; $i--) {
                $first = $fin[$i];
            }
            if ($b['start'] - $first['start'] >= self::HEALTHY_SPAN - 0.05) {
                return 'healthy';
            }
        }
        return null;
    }

    /* --------------------------------------------------------- the rollback */

    /** Grant of key B: same bytes the update carried, for this site, component, snapshot, still valid. */
    public static function grantOk(array $s)
    {
        $msg = self::b64u($s['grant']);
        $sig = self::b64u($s['grant_sig']);
        $pub = @hex2bin((string) $s['b_pub']);
        if ($msg === null || $sig === null || strlen($sig) !== 64 || !is_string($pub) || strlen($pub) !== 32) {
            return false;
        }
        if (!self::ed25519Verify($sig, $msg, $pub)) {
            return false;
        }
        $f = self::parseGrant($msg);
        return $f !== null && $f['site_id'] === $s['site_id'] && $f['org_id'] === $s['org_id'] && $f['update_op_id'] === $s['op_id']
            && $f['component'] === $s['component'] && hash_equals((string) $s['snapshot_sha256'], bin2hex($f['snapshot']))
            && time() <= $f['not_after'];
    }

    public static function b64u($t)
    {
        if (!is_string($t) || preg_match('/\A[A-Za-z0-9_-]+\z/', $t) !== 1) {
            return null;
        }
        $raw = base64_decode(strtr($t, '-_', '+/'), true);
        return is_string($raw) ? $raw : null;
    }

    /** NWP-GRANT/1 = LP(type) LP(site) LP(org) LP(op) LP(component) LP(snapshot 32) U32(gen_b) U64(not_after) */
    public static function parseGrant($b)
    {
        $pos = 0;
        $len = strlen($b);
        $lp = function () use ($b, &$pos, $len) {
            if ($len - $pos < 4) {
                return null;
            }
            $n = unpack('N', substr($b, $pos, 4));
            $n = (int) $n[1];
            $pos += 4;
            if ($n > 65535 || $len - $pos < $n) {
                return null;
            }
            $v = (string) substr($b, $pos, $n);
            $pos += $n;
            return $v;
        };
        $f = array();
        foreach (array('type', 'site_id', 'org_id', 'update_op_id', 'component', 'snapshot') as $k) {
            $f[$k] = $lp();
            if ($f[$k] === null) {
                return null;
            }
        }
        if ($f['type'] !== 'NWP-GRANT/1' || strlen($f['snapshot']) !== 32 || $len - $pos !== 12) {
            return null;
        }
        $g = unpack('N', substr($b, $pos, 4));
        $hi = unpack('N', substr($b, $pos + 4, 4));
        $lo = unpack('N', substr($b, $pos + 8, 4));
        if ((int) $hi[1] & 0x80000000) {
            return null;
        }
        $f['generation_b'] = (int) $g[1];
        $f['not_after'] = ((int) $hi[1] << 32) | (int) $lo[1];
        return $f;
    }

    public static function ed25519Verify($sig, $msg, $pub)
    {
        try {
            if (extension_loaded('sodium')) {
                return \sodium_crypto_sign_verify_detached($sig, $msg, $pub);
            }
            if (!class_exists('ParagonIE_Sodium_Compat', false) && is_file(ABSPATH . WPINC . '/sodium_compat/autoload.php')) {
                require_once ABSPATH . WPINC . '/sodium_compat/autoload.php';
            }
            if (class_exists('ParagonIE_Sodium_Compat', false)) {
                return (bool) \ParagonIE_Sodium_Compat::crypto_sign_verify_detached($sig, $msg, $pub);
            }
        } catch (\Throwable $e) {
            return false;
        }
        return false;
    }

    /** Mark the grant used in the connector's table (the command route checks the same table). */
    public static function useGrant(array $s)
    {
        global $wpdb;
        $t = (string) $s['grant_table'];
        if (!is_object($wpdb) || preg_match('/\A[A-Za-z0-9_]{1,64}\z/', $t) !== 1) {
            return 'no_db';
        }
        $hash = hash('sha256', (string) self::b64u($s['grant']));
        $suppress = $wpdb->suppress_errors(true);
        $ok = $wpdb->query($wpdb->prepare(
            "INSERT INTO `{$t}` (grant_hash, op_id, used_by, used_at) VALUES (%s, %s, 'guard', %d)",
            $hash, $s['op_id'], time()
        ));
        $err = (string) $wpdb->last_error;
        $wpdb->suppress_errors($suppress);
        if ($ok === 1) {
            return 'ok';
        }
        return stripos($err, 'duplicate') !== false ? 'used' : 'db_error';
    }

    public static function restore(array &$s)
    {
        if (microtime(true) > $s['not_after'] || !empty($s['restores_done'])) {
            self::disarm($s, 'restore_refused_deadline_or_done');
            return false;
        }
        if (!self::grantOk($s)) {
            self::disarm($s, 'grant_invalid_no_action');
            return false;
        }
        $man = self::loadManifest($s['snap_dir'], $s['snapshot_sha256']);
        if ($man === null) {
            self::disarm($s, 'snapshot_corrupt_no_action');
            return false;
        }
        $used = self::useGrant($s);
        if ($used !== 'ok') {
            self::disarm($s, $used === 'used' ? 'grant_already_used' : 'grant_store_failed_no_action');
            return false;
        }
        $s['restores_done'] = 1; // once per update, even if what follows fails
        $s['restore_start'] = microtime(true);
        self::writeState($s);
        $target = rtrim(self::norm($s['comp_dir']), '/');
        $parent = dirname($target);
        $name = basename($target);
        $rand = bin2hex(random_bytes(4));
        $tmp = $parent . '/.' . $name . '.' . self::key() . '-restore-' . $rand;
        if (!@mkdir($tmp, 0755, true)) {
            self::disarm($s, 'restore_failed_write');
            return false;
        }
        foreach ($man as $e) {
            $dst = $tmp . '/' . $e['path'];
            $blob = $s['snap_dir'] . '/blobs/' . substr($e['sha256'], 0, 2) . '/' . $e['sha256'];
            if ((!is_dir(dirname($dst)) && !@mkdir(dirname($dst), 0755, true)) || !@copy($blob, $dst)
                || !hash_equals($e['sha256'], (string) hash_file('sha256', $dst))) {
                self::rmTree($tmp);
                self::disarm($s, 'restore_failed_copy');
                return false;
            }
            @chmod($dst, $e['mode']);
        }
        $old = null;
        if (file_exists($target)) {
            $old = $parent . '/.' . $name . '.' . self::key() . '-old-' . $rand;
            if (!@rename($target, $old)) {
                self::rmTree($tmp);
                self::disarm($s, 'restore_failed_move');
                return false;
            }
        }
        if (!@rename($tmp, $target)) {
            if ($old !== null) {
                @rename($old, $target);
            }
            self::rmTree($tmp);
            self::disarm($s, 'restore_failed_swap');
            return false;
        }
        $inv = self::opcacheInvalidate($target);
        if ($old !== null) {
            $q = rtrim((string) $s['quarantine'], '/');
            if ((is_dir($q) || @mkdir($q, 0700, true)) && @rename($old, $q . '/' . $name)) {
                $inv += self::opcacheInvalidate($q . '/' . $name);
            } else {
                $inv += self::opcacheInvalidate($old);
            }
        }
        if (function_exists('wp_cache_flush')) {
            wp_cache_flush();
        }
        $s['restored_at'] = microtime(true);
        $s['opcache_invalidated'] = $inv;
        $s['manifest_ok'] = self::manifestOf($target) === self::encodeManifest($man);
        $s['purge_pending'] = true;
        self::log('restored ' . $s['component'] . ' op=' . $s['op_id'] . ' in ' . round(($s['restored_at'] - $s['restore_start']) * 1000) . ' ms');
        self::writeState($s);
        return true;
    }

    public static function loadManifest($snapDir, $expectedHex)
    {
        $raw = @file_get_contents($snapDir . '/manifest.json');
        if (!is_string($raw) || !hash_equals((string) $expectedHex, hash('sha256', $raw))) {
            return null;
        }
        $list = json_decode($raw, true);
        if (!is_array($list)) {
            return null;
        }
        foreach ($list as $e) {
            if (!is_array($e) || !isset($e['path'], $e['mode'], $e['size'], $e['sha256']) || !is_string($e['path'])
                || preg_match('/\A[0-9a-f]{64}\z/', (string) $e['sha256']) !== 1 || $e['path'] === '' || $e['path'][0] === '/'
                || preg_match('#(^|/)\.\.?(/|$)#', $e['path']) === 1 || strpos($e['path'], '\\') !== false) {
                return null;
            }
            $blob = $snapDir . '/blobs/' . substr($e['sha256'], 0, 2) . '/' . $e['sha256'];
            if (!is_file($blob) || !hash_equals($e['sha256'], (string) hash_file('sha256', $blob))) {
                return null;
            }
        }
        return $list;
    }

    /** Same encoding as the connector's manifest (canonical JSON, keys sorted, sorted by path). */
    public static function encodeManifest(array $entries)
    {
        usort($entries, function ($a, $b) {
            return strcmp($a['path'], $b['path']);
        });
        $parts = array();
        foreach ($entries as $e) {
            $parts[] = '{"mode":' . (int) $e['mode'] . ',"path":' . self::jsonString($e['path']) . ',"sha256":"' . $e['sha256'] . '","size":' . (int) $e['size'] . '}';
        }
        return '[' . implode(',', $parts) . ']';
    }

    public static function jsonString($s)
    {
        $out = '"';
        $len = strlen($s);
        for ($i = 0; $i < $len; $i++) {
            $c = $s[$i];
            $o = ord($c);
            if ($c === '"') {
                $out .= '\\"';
            } elseif ($c === '\\') {
                $out .= '\\\\';
            } elseif ($o < 0x20) {
                $map = array(8 => '\\b', 9 => '\\t', 10 => '\\n', 12 => '\\f', 13 => '\\r');
                $out .= isset($map[$o]) ? $map[$o] : sprintf('\\u%04x', $o);
            } else {
                $out .= $c;
            }
        }
        return $out . '"';
    }

    public static function manifestOf($dir)
    {
        $files = self::files($dir);
        if ($files === null) {
            return null;
        }
        $e = array();
        foreach ($files as $r) {
            $p = $dir . '/' . $r;
            $e[] = array('path' => $r, 'mode' => ((int) @fileperms($p)) & 0777, 'size' => (int) filesize($p), 'sha256' => (string) hash_file('sha256', $p));
        }
        return self::encodeManifest($e);
    }

    public static function disarm(array $s, $outcome)
    {
        $s['armed'] = false;
        $s['shed'] = false;
        $s['outcome'] = $outcome;
        $s['ended_at'] = microtime(true);
        foreach ($s['rounds'] as $r) {
            foreach ($r['hops'] as $h) {
                @unlink(self::$dir . '/probes/' . $h['id'] . '.php');
            }
        }
        unset($s['secret']);
        if (!is_dir(self::$dir . '/history')) {
            @mkdir(self::$dir . '/history', 0700, true);
        }
        self::writeFile(self::$dir . '/history/' . preg_replace('/[^a-f0-9-]/', '', (string) $s['op_id']) . '.php', $s);
        @unlink(self::$dir . '/state.php');
        self::$state = null;
        if (function_exists('update_option')) {
            update_option(self::key('guard'), array('dir' => self::$dir, 'armed' => false), true);
        }
        self::log('disarmed op=' . $s['op_id'] . ' outcome=' . $outcome);
    }

    public static function maybeWake()
    {
        $s = self::$state;
        if (!$s || !in_array($s['phase'], array('observing', 'verify', 'armed_pre_apply', 'restoring'), true)) {
            return;
        }
        if (microtime(true) - (float) $s['hb'] > 45) {
            if (self::fnOk('fastcgi_finish_request')) {
                fastcgi_finish_request();
            }
            self::triggerRunner($s);
        }
    }

    /* ------------------------------------------------- probe-request side */

    public static function probeMode($id)
    {
        self::$probe = $id;
        self::$cpu0 = self::cpu();
        self::$wall0 = microtime(true);
        self::$reserve = str_repeat('r', 1024 * 1024); // freed before recording after memory exhaustion
        if (self::fnOk('set_time_limit')) {
            @set_time_limit(self::probeLimit(self::$state)); // a looping component is caught after <= 15 CPU seconds
        }
        header('Cache-Control: no-store');
        header('X-LiteSpeed-Cache-Control: no-cache');
        if (!defined('DONOTCACHEPAGE')) {
            define('DONOTCACHEPAGE', true);
        }
        if (!empty(self::$state['purge_pending'])) {
            // After a rollback: purge the page cache from a request that loads every plugin.
            header('X-LiteSpeed-Purge: *', false);
            add_action('init', function () {
                do_action('litespeed_purge_all');
            }, PHP_INT_MAX);
        }
        ob_start(function ($buf) {
            Guard::$bodyLen += strlen($buf);
            return $buf;
        });
        add_action('plugin_loaded', function ($f) {
            Guard::$lastLoaded = $f;
        }, -1000);
        // WordPress' own fatal handler ends with wp_die(), so a later shutdown function may never run:
        // record from the first filter that handler passes.
        $catch = function ($v) {
            $e = error_get_last();
            if ($e && in_array($e['type'], Guard::FATALS, true)) {
                Guard::record($e);
            }
            return $v;
        };
        foreach (array('pre_determine_locale', 'recovery_mode_email_rate_limit', 'wp_php_error_args', 'wp_php_error_message') as $f) {
            add_filter($f, $catch, -PHP_INT_MAX);
        }
        foreach (array('plugins_loaded', 'after_setup_theme', 'init', 'wp_loaded', 'parse_request', 'template_redirect', 'wp_head', 'wp_footer') as $hook) {
            add_action($hook, array(__CLASS__, 'wrapComponentCallbacks'), -PHP_INT_MAX);
        }
        register_shutdown_function(array(__CLASS__, 'recordShutdown'));
    }

    /** Probe requests only: wrap every callback that lives in the component so that a death inside it is attributable. */
    public static function wrapComponentCallbacks()
    {
        global $wp_filter;
        foreach ((array) $wp_filter as $hook => $h) {
            if (!($h instanceof \WP_Hook)) {
                continue;
            }
            foreach ($h->callbacks as $prio => $cbs) {
                foreach ($cbs as $cid => $cb) {
                    if (isset(self::$wrapped[$hook][$cid])) {
                        continue;
                    }
                    $f = self::callbackFile($cb['function']);
                    if ($f && self::inComp($f)) {
                        $orig = $cb['function'];
                        $h->callbacks[$prio][$cid]['function'] = function (...$args) use ($orig) {
                            Guard::$depth++;
                            try {
                                $ret = call_user_func_array($orig, $args);
                            } catch (\Throwable $e) {
                                Guard::$lastExc = $e->getMessage();
                                Guard::$depth--;
                                throw $e;
                            }
                            Guard::$depth--;
                            return $ret;
                        };
                        self::$wrapped[$hook][$cid] = 1;
                    }
                }
            }
        }
    }

    public static function callbackFile($fn)
    {
        try {
            if ($fn instanceof \Closure) {
                return (new \ReflectionFunction($fn))->getFileName();
            }
            if (is_string($fn) && strpos($fn, '::') !== false) {
                return (new \ReflectionMethod($fn))->getFileName();
            }
            if (is_string($fn) && function_exists($fn)) {
                return (new \ReflectionFunction($fn))->getFileName();
            }
            if (is_array($fn) && count($fn) === 2) {
                return (new \ReflectionMethod($fn[0], $fn[1]))->getFileName();
            }
            if (is_object($fn) && method_exists($fn, '__invoke')) {
                return (new \ReflectionMethod($fn, '__invoke'))->getFileName();
            }
        } catch (\Throwable $e) {
            return null;
        }
        return null;
    }

    public static function cpu()
    {
        if (!self::fnOk('getrusage')) {
            return null;
        }
        $u = getrusage();
        return $u['ru_utime.tv_sec'] + $u['ru_utime.tv_usec'] / 1e6 + $u['ru_stime.tv_sec'] + $u['ru_stime.tv_usec'] / 1e6;
    }

    public static function recordShutdown()
    {
        $e = error_get_last();
        self::record($e && in_array($e['type'], self::FATALS, true) ? $e : null);
    }

    public static function record($err)
    {
        if (self::$written || !self::$probe) {
            return;
        }
        self::$written = true;
        self::$reserve = null;
        $r = array(
            'id' => self::$probe,
            't' => microtime(true),
            'status' => http_response_code(),
            'body_len' => self::$bodyLen + (ob_get_level() > 0 ? (int) ob_get_length() : 0),
            'fatal' => null,
            'attr' => null,
            'loc' => null,
            'depth' => self::$depth,
            'cpu_s' => self::$cpu0 === null ? null : round(self::cpu() - self::$cpu0, 2),
            'wall_s' => round(microtime(true) - self::$wall0, 2),
        );
        foreach (headers_list() as $h) {
            if (stripos($h, 'location:') === 0) {
                $r['loc'] = trim(substr($h, 9));
            }
        }
        if ($err && in_array($err['type'], self::FATALS, true)) {
            $r['fatal'] = array('type' => $err['type'], 'msg' => substr((string) $err['message'], 0, 300),
                'file' => $err['file'], 'line' => $err['line']);
        }
        // A time-limit fatal while the request mostly WAITED (wall-clock limit, busy host) does not prove a
        // looping component: never attributed.
        if ($r['fatal'] && strpos($r['fatal']['msg'], 'Maximum execution time') !== false && $r['cpu_s'] !== null
            && $r['cpu_s'] < min(2.0, 0.5 * self::probeLimit(self::$state))) {
            $r['wall_timeout'] = true;
            self::writeFile(self::$dir . '/probes/' . self::$probe . '.php', $r);
            return;
        }
        if ($r['fatal']) {
            // Attribution, strongest first: the file of the fatal error, a death inside a callback of the
            // component, an exception thrown by such a callback, the plugin being loaded when PHP died.
            if (self::inComp($r['fatal']['file'])) {
                $r['attr'] = 'file';
            } elseif (self::$depth > 0) {
                $r['attr'] = 'callback';
            } elseif (self::$lastExc && strpos($r['fatal']['msg'], self::$lastExc) !== false) {
                $r['attr'] = 'exception';
            } elseif (self::$state['type'] === 'plugin' && function_exists('did_action') && did_action('muplugins_loaded')
                && !did_action('plugins_loaded') && function_exists('wp_get_active_and_valid_plugins')) {
                $list = array_values(wp_get_active_and_valid_plugins());
                $i = self::$lastLoaded === null ? 0 : array_search(self::$lastLoaded, $list, true);
                $i = $i === false ? null : (self::$lastLoaded === null ? 0 : $i + 1);
                if ($i !== null && isset($list[$i]) && self::inComp($list[$i])) {
                    $r['attr'] = 'load_order';
                }
            }
        }
        self::writeFile(self::$dir . '/probes/' . self::$probe . '.php', $r);
    }

    /* ------------------------------------------------- profile mode (SLICE-5 §6.5) */

    const PROFILE_MAX = 65536;  // bytes of the option {key}_profile
    const PROFILE_COMPONENTS = 40;

    /** Measurements of a profiled request: comps[component] = [load ns, hooks ns, callbacks, queries]. */
    public static $prof = null;
    public static $pstack = array();
    public static $pseen = array();
    public static $pwrapped = array();

    /**
     * A request is profiled only when its {prefix}-Profile header is "<i>.<hex HMAC-SHA-256(K, "NWP-PROFILE/1\n<profile_id>\n<i>")>"
     * for the armed profile (K = the 32 bytes of the armed key), i ≤ requests, i not used yet, before expires_at. Anything else:
     * a normal request (nothing recorded, nothing answered differently).
     */
    public static function profileBoot($value)
    {
        if (preg_match('/\A([1-3])\.([a-f0-9]{64})\z/', $value, $m) !== 1 || !function_exists('hrtime')) {
            return;
        }
        $opt = self::profileOption();
        if (!is_array($opt) || !isset($opt['state'], $opt['key'], $opt['profile_id'], $opt['requests'], $opt['expires_at'])
            || $opt['state'] !== 'armed' || time() >= (int) $opt['expires_at']) {
            return;
        }
        $i = (int) $m[1];
        $used = isset($opt['used']) && is_array($opt['used']) ? $opt['used'] : array();
        if ($i < 1 || $i > (int) $opt['requests'] || in_array($i, $used, true)) {
            return;
        }
        $key = @hex2bin((string) $opt['key']);
        if (!is_string($key) || strlen($key) !== 32
            || !hash_equals(hash_hmac('sha256', "NWP-PROFILE/1\n" . $opt['profile_id'] . "\n" . $i, $key), $m[2])) {
            return;
        }
        $used[] = $i;
        $opt['used'] = $used;
        self::profileSave($opt);
        $now = hrtime(true);
        self::$prof = array('i' => $i, 'id' => (string) $opt['profile_id'], 'last' => $now, 'theme_mark' => null, 'comps' => array(), 'queries' => 0);
        $first = -PHP_INT_MAX;
        $load = function ($file) {
            Guard::profileLoad(Guard::componentOf((string) $file));
        };
        add_action('mu_plugin_loaded', $load, $first);
        add_action('network_plugin_loaded', $load, $first);
        add_action('plugin_loaded', $load, $first);
        add_action('plugins_loaded', function () {
            Guard::profileLoad('core');
        }, $first);
        add_action('setup_theme', function () {
            Guard::profileLoad('core');
            Guard::$prof['theme_mark'] = true;
        }, PHP_INT_MAX);
        add_action('after_setup_theme', function () {
            if (Guard::$prof['theme_mark'] !== null) {
                $t = function_exists('get_stylesheet') ? (string) get_stylesheet() : '';
                Guard::profileLoad($t !== '' ? 'theme:' . $t : 'other');
                Guard::$prof['theme_mark'] = null;
            }
        }, $first);
        add_action('all', array(__CLASS__, 'profileWrap'), $first);
        add_filter('query', array(__CLASS__, 'profileQuery'), PHP_INT_MAX);
        register_shutdown_function(array(__CLASS__, 'profileShutdown'));
    }

    /** The option as stored now (other profiled requests write it too). */
    public static function profileOption()
    {
        global $wpdb;
        if (!isset($wpdb) || !is_object($wpdb)) {
            return null;
        }
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete(self::key('profile'), 'options');
        }
        $v = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::key('profile')));
        return $v === null ? null : maybe_unserialize($v);
    }

    public static function profileSave(array $opt)
    {
        global $wpdb;
        $wpdb->update($wpdb->options, array('option_value' => maybe_serialize($opt)), array('option_name' => self::key('profile')));
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete(self::key('profile'), 'options');
        }
    }

    /** Load time since the previous mark goes to $comp. */
    public static function profileLoad($comp)
    {
        $now = hrtime(true);
        self::profileAdd($comp, 0, $now - self::$prof['last']);
        self::$prof['last'] = $now;
    }

    public static function profileAdd($comp, $slot, $v)
    {
        if (!isset(self::$prof['comps'][$comp])) {
            self::$prof['comps'][$comp] = array(0, 0, 0, 0);
        }
        self::$prof['comps'][$comp][$slot] += $v;
    }

    /** "core", "plugin:<dir>", "theme:<dir>", "mu", "dropin" or "other" for a file. */
    public static function componentOf($file)
    {
        static $dirs = null;
        if ($dirs === null) {
            $d = function ($p) {
                $r = realpath($p);
                return rtrim(Guard::norm($r !== false ? $r : $p), '/') . '/';
            };
            $dirs = array($d(defined('WP_PLUGIN_DIR') ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins'),
                $d(defined('WPMU_PLUGIN_DIR') ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins'),
                $d(WP_CONTENT_DIR . '/themes'), $d(WP_CONTENT_DIR), $d(ABSPATH));
        }
        $f = self::norm($file);
        list($plugins, $mu, $themes, $content, $abs) = $dirs;
        if (strpos($f, $plugins) === 0) {
            $rest = substr($f, strlen($plugins));
            $p = strpos($rest, '/');
            return 'plugin:' . ($p === false ? basename($rest, '.php') : substr($rest, 0, $p));
        }
        if (strpos($f, $mu) === 0) {
            return 'mu';
        }
        if (strpos($f, $themes) === 0) {
            $rest = substr($f, strlen($themes));
            $p = strpos($rest, '/');
            return 'theme:' . ($p === false ? $rest : substr($rest, 0, $p));
        }
        if (strpos($f, $content) === 0) {
            return strpos(substr($f, strlen($content)), '/') === false ? 'dropin' : 'other';
        }
        if (strpos($f, $abs . 'wp-includes/') === 0 || strpos($f, $abs . 'wp-admin/') === 0 || (strpos($f, $abs) === 0 && strpos(substr($f, strlen($abs)), '/') === false)) {
            return 'core';
        }
        return 'other';
    }

    /** "all" action: wrap the callbacks of the hook about to run (once each) to time them. */
    public static function profileWrap($tag)
    {
        global $wp_filter;
        if (!is_string($tag) || !isset($wp_filter[$tag]) || !($wp_filter[$tag] instanceof \WP_Hook)) {
            return;
        }
        $h = $wp_filter[$tag];
        $n = 0;
        foreach ($h->callbacks as $cbs) {
            $n += count($cbs);
        }
        if (isset(self::$pseen[$tag]) && self::$pseen[$tag] === $n) {
            return;
        }
        self::$pseen[$tag] = $n;
        foreach ($h->callbacks as $prio => $cbs) {
            foreach ($cbs as $cid => $cb) {
                if (isset(self::$pwrapped[$tag][$cid])) {
                    continue;
                }
                self::$pwrapped[$tag][$cid] = 1;
                $file = self::callbackFile($cb['function']);
                if (!$file || self::norm($file) === self::norm(__FILE__)) {
                    continue;
                }
                $comp = self::componentOf($file);
                $orig = $cb['function'];
                $h->callbacks[$prio][$cid]['function'] = function (...$args) use ($orig, $comp) {
                    $t = hrtime(true);
                    Guard::$pstack[] = 0;
                    try {
                        return call_user_func_array($orig, $args);
                    } finally {
                        $el = hrtime(true) - $t;
                        $child = array_pop(Guard::$pstack);
                        Guard::profileAdd($comp, 1, $el - $child);
                        Guard::profileAdd($comp, 2, 1);
                        $k = count(Guard::$pstack);
                        if ($k > 0) {
                            Guard::$pstack[$k - 1] += $el;
                        }
                    }
                };
            }
        }
    }

    /** "query" filter: one query for the first non-core file of the call stack. */
    public static function profileQuery($q)
    {
        self::$prof['queries']++;
        $comp = 'core';
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 40) as $fr) {
            if (!isset($fr['file']) || self::norm($fr['file']) === self::norm(__FILE__)) {
                continue;
            }
            $c = self::componentOf($fr['file']);
            if ($c !== 'core') {
                $comp = $c;
                break;
            }
        }
        self::profileAdd($comp, 3, 1);
        return $q;
    }

    /** Store the request's numbers in the option (≤ PROFILE_MAX); the last slot marks the profile done. */
    public static function profileShutdown()
    {
        global $wpdb;
        $p = self::$prof;
        if ($p === null) {
            return;
        }
        self::$prof = null;
        $start = isset($_SERVER['REQUEST_TIME_FLOAT']) ? (float) $_SERVER['REQUEST_TIME_FLOAT'] : microtime(true);
        $comps = array();
        $attributed = 0;
        foreach ($p['comps'] as $c => $v) {
            $load = (int) round($v[0] / 1e6);
            $hooks = (int) round($v[1] / 1e6);
            if ($c !== 'core') {
                $attributed += (int) round(($v[0] + $v[1]) / 1e6);
            }
            $comps[] = array('component' => substr((string) $c, 0, 120), 'load_ms' => $load, 'hooks_ms' => $hooks, 'callbacks' => (int) $v[2],
                'queries' => (int) $v[3], 'ns' => $v[0] + $v[1]);
        }
        usort($comps, function ($a, $b) {
            return $b['ns'] === $a['ns'] ? strcmp($a['component'], $b['component']) : ($b['ns'] < $a['ns'] ? -1 : 1);
        });
        foreach ($comps as $k => $c) {
            unset($comps[$k]['ns']);
        }
        $path = (string) parse_url(isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '/', PHP_URL_PATH);
        $req = array('i' => $p['i'], 'path' => substr((string) preg_replace('/[^\x20-\x7e]/', '?', $path), 0, 200),
            'total_ms' => (int) round((microtime(true) - $start) * 1000), 'peak_kb' => (int) (memory_get_peak_usage(true) / 1024),
            'queries' => isset($wpdb->num_queries) ? (int) $wpdb->num_queries : (int) $p['queries'], 'attributed_ms' => $attributed,
            'components' => array_slice($comps, 0, self::PROFILE_COMPONENTS));
        try {
            $opt = self::profileOption();
            if (!is_array($opt) || ($opt['profile_id'] ?? '') !== $p['id'] || ($opt['state'] ?? '') !== 'armed') {
                return;
            }
            $results = isset($opt['results']) && is_array($opt['results']) ? $opt['results'] : array();
            $results[] = $req;
            $opt['results'] = $results;
            for ($keep = self::PROFILE_COMPONENTS; strlen(serialize($opt)) > self::PROFILE_MAX && $keep > 0; $keep = intdiv($keep, 2)) {
                foreach ($opt['results'] as $k => $r) {
                    $opt['results'][$k]['components'] = array_slice((array) $r['components'], 0, $keep);
                }
            }
            if (count($results) >= (int) $opt['requests']) {
                $opt['state'] = 'done';
                $opt['finished_at'] = time();
            }
            self::profileSave($opt);
        } catch (\Throwable $e) {
            return;
        }
    }
}

Guard::boot();
