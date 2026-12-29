<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\Cert;
use Platform\X5f273c5d8f\Protocol\ConnectionKey;
use Platform\X5f273c5d8f\Protocol\Crypto;
use Platform\X5f273c5d8f\Protocol\Host;
use Platform\X5f273c5d8f\Protocol\Offer;
use Platform\X5f273c5d8f\Protocol\PairingCode;
use Platform\X5f273c5d8f\Protocol\PairProof;
use Platform\X5f273c5d8f\Protocol\Paired;
use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\Uuid;

/**
 * Pairing (SLICE-1 §5 as changed by D56: one connection key; SECURITY_ARCHITECTURE §4.6). The session lives in the option
 * {key}_pairing; pending S/X keys in the key file. The key = the raw home address + '#' + a one-time code of 120 bits. The
 * settings page of an unpaired site shows it at once and shows the same one while it is valid, so the code is kept here —
 * sealed with a key derived from the pending secret S in the key file, never in clear in the database.
 *
 * States: code (the key waits, 24 h) -> allowed (an offer signed by A and B came with the right code proof; PAIR + proof +
 * sigS were answered; 10 min for pair/finish, then "code" again) -> paired. Nobody confirms anything in wp-admin: copying
 * the key into the panel is the administrator's consent, and the proof shows the site that the panel holds it.
 */
final class Pairing
{
    public const CODE_TTL = 86400;
    public const ALLOWED_TTL = 600;
    /** Wrong code proofs (only offers signed by the platform count) after which the key dies; the page then makes a new one. */
    public const MAX_FAILURES = 20;
    public const MAX_VERIFY_MS = 200;

    private const SEAL = 'NWP-CODE-SEAL/1';

    /** Fields that exist only between an accepted offer and pair/finish. */
    private const OFFER_FIELDS = ['offer', 'offer_hash', 'sig_a', 'sig_b', 'cert_a', 'cert_b', 'cert_a_sig', 'cert_b_sig',
        'pair', 'proof', 'sig_s', 'home_raw', 'siteurl_raw', 'allowed_until'];

    /** Active session, or null (expired sessions, and those of a connector before 0.9.0, are removed here). */
    public static function session(): ?array
    {
        $s = get_option(Config::key('pairing'));
        if (!is_array($s) || !isset($s['state'], $s['deadline'])) {
            return null;
        }
        if (!in_array($s['state'], ['code', 'allowed'], true) || empty($s['code_sealed'])
            || time() > (int) $s['deadline'] || (int) ($s['failures'] ?? 0) >= self::MAX_FAILURES) {
            self::cancel();
            return null;
        }
        if ($s['state'] === 'allowed' && time() > (int) ($s['allowed_until'] ?? 0)) {
            // the panel never finished: the same key waits for its next attempt
            $s = array_diff_key($s, array_flip(self::OFFER_FIELDS));
            $s['state'] = 'code';
            self::save($s);
        }
        return $s;
    }

    /** @param array<string,mixed> $s */
    private static function save(array $s): void
    {
        update_option(Config::key('pairing'), $s, false);
    }

    public static function cancel(): void
    {
        $s = get_option(Config::key('pairing'));
        if (is_array($s) && WpStore::state() === null) {
            (new StateFiles((string) ($s['file_mode'] ?? ''), (string) ($s['file_dir'] ?? '')))->wipe();
        }
        delete_option(Config::key('pairing'));
    }

    /**
     * The connection key of this unpaired site: the one that is waiting, or a new one.
     * @return array{ok:bool,key?:string,expires_at?:int,error?:string,ms?:int}
     */
    public static function connectionKey(\WP_User $user): array
    {
        $s = self::session();
        $code = $s === null ? null : self::code($s);
        if ($s === null || $code === null || self::creator($s) === null) {
            $r = self::start($user);
            if (!$r['ok']) {
                return $r;
            }
            $s = self::session();
            $code = (string) $r['code'];
            if ($s === null) {
                return ['ok' => false, 'error' => 'storage'];
            }
        }
        try {
            return ['ok' => true, 'key' => ConnectionKey::format(WpStore::rawOption('home'), $code), 'expires_at' => (int) $s['deadline']];
        } catch (ProtocolException $e) {
            return ['ok' => false, 'error' => 'home'];
        }
    }

    /**
     * Create S, X, the installation id and the code.
     * @return array{ok:bool,code?:string,error?:string,ms?:int}
     */
    private static function start(\WP_User $user): array
    {
        if (WpStore::state() !== null) {
            return ['ok' => false, 'error' => 'already_paired'];
        }
        if (is_multisite()) {
            return ['ok' => false, 'error' => 'multisite'];
        }
        $ms = self::measureVerify();
        if ($ms > self::MAX_VERIFY_MS) {
            return ['ok' => false, 'error' => 'slow_crypto', 'ms' => $ms];
        }
        self::cancel();
        [$mode, $dir] = StateFiles::choose();
        $files = new StateFiles($mode, $dir);
        [$sSk, $sPub] = Crypto::keypair();
        [$xSk, $xPub] = Crypto::boxKeypair();
        $installationId = Uuid::v4();
        if (!$files->writeKeys([
            'status' => 'pending', 'installation_id' => $installationId,
            's_sk' => base64_encode($sSk), 's_pub' => base64_encode($sPub),
            'x_sk' => base64_encode($xSk), 'x_pub' => base64_encode($xPub),
        ])) {
            return ['ok' => false, 'error' => 'storage'];
        }
        $code = PairingCode::generate();
        $nonce = random_bytes(24);
        $now = time();
        self::save([
            'state' => 'code',
            'code_nonce' => base64_encode($nonce),
            'code_sealed' => base64_encode(Crypto::secretbox(PairingCode::normalize($code), $nonce, self::sealKey($sSk))),
            'failures' => 0,
            'created_at' => $now,
            'deadline' => $now + self::CODE_TTL,
            'installation_id' => $installationId,
            's_pub' => base64_encode($sPub),
            'x_pub' => base64_encode($xPub),
            'file_mode' => $files->mode(),
            'file_dir' => $files->dir(),
            'crypto_ms' => $ms,
            'admin_user_id' => (int) $user->ID,
        ]);
        return ['ok' => true, 'code' => $code];
    }

    /**
     * The pending keys of the session, or null when the key file is gone or belongs to another installation.
     * @param array<string,mixed> $s
     * @return array<string,mixed>|null
     */
    private static function keys(array $s): ?array
    {
        $keys = (new StateFiles((string) ($s['file_mode'] ?? ''), (string) ($s['file_dir'] ?? '')))->readKeys();
        return $keys !== null && !empty($keys['s_sk']) && ($keys['installation_id'] ?? '') === ($s['installation_id'] ?? null) ? $keys : null;
    }

    /** @param array<string,mixed> $s */
    private static function code(array $s): ?string
    {
        $keys = self::keys($s);
        if ($keys === null) {
            return null;
        }
        try {
            return PairingCode::normalize(Crypto::secretboxOpen((string) base64_decode((string) $s['code_sealed'], true),
                (string) base64_decode((string) ($s['code_nonce'] ?? ''), true), self::sealKey((string) base64_decode((string) $keys['s_sk'], true))));
        } catch (ProtocolException $e) {
            return null;
        }
    }

    private static function sealKey(string $sSk): string
    {
        return hash_hmac('sha256', self::SEAL, $sSk, true);
    }

    /**
     * The administrator who was shown the key first; null when that account is gone or no longer manages this site.
     * @param array<string,mixed> $s
     */
    private static function creator(array $s): ?\WP_User
    {
        $u = get_userdata((int) ($s['admin_user_id'] ?? 0));
        return $u instanceof \WP_User && user_can($u, 'manage_options') ? $u : null;
    }

    /**
     * POST pair/offer: the panel's signed offer with the proof that it holds this site's connection key.
     * 200 {state:"allowed", pair, proof, sig_s, fingerprint}; the same answer for the same offer; another offer with the
     * right proof (the panel tries again) replaces the one before. When no key waits here (this site is paired, or its key
     * expired) only a valid offer of the platform for this very host is told so; anybody else gets the 404 of a route that
     * does not exist (CR-01).
     *
     * @param array<string,mixed> $in
     * @return array{0:int,1:array<string,mixed>}
     */
    public static function receiveOffer(array $in): array
    {
        $paired = WpStore::state() !== null;
        $s = $paired ? null : self::session();
        $refuse = static function (string $code) use ($s): array {
            return $s === null ? [404, []] : [400, ['error' => $code]];
        };
        try {
            $raw = [];
            foreach (['offer', 'sig_a', 'sig_b', 'cert_a', 'cert_b', 'cert_a_sig', 'cert_b_sig'] as $k) {
                if (!isset($in[$k]) || !is_string($in[$k]) || strlen($in[$k]) > 4096) {
                    return $refuse('bad_request');
                }
                $raw[$k] = Bytes::fromB64u($in[$k]);
            }
            $offer = Offer::decode($raw['offer']);
            $certA = Cert::decode($raw['cert_a']);
            $certB = Cert::decode($raw['cert_b']);
        } catch (ProtocolException $e) {
            return $refuse('bad_request');
        }
        $now = time();
        $root = Config::rootPub();
        if ($certA->half !== 'A' || $certB->half !== 'B'
            || !$certA->verify($raw['cert_a_sig'], $root) || !$certB->verify($raw['cert_b_sig'], $root)
            || !$certA->isValidAt($now) || !$certB->isValidAt($now)
            || $offer->generationA !== $certA->generation || $offer->generationB !== $certB->generation) {
            return $refuse('E_GEN');
        }
        if (!$offer->verifyA($raw['sig_a'], $certA->pub) || !$offer->verifyB($raw['sig_b'], $raw['sig_a'], $certB->pub)) {
            return $refuse('E_SIG');
        }
        if ($now > $offer->exp || $offer->iat > $now + 60) {
            return $refuse('E_CLOCK');
        }
        try {
            $ownHost = Host::normalize(WpStore::rawOption('home'));
        } catch (ProtocolException $e) {
            $ownHost = '';
        }
        if (!hash_equals($ownHost, $offer->host)) {
            return $refuse('E_HOST');
        }
        if (is_multisite()) {
            return $refuse('E_MULTISITE');
        }
        if ($s === null) {
            return [409, ['error' => $paired ? 'already_paired' : 'no_active_key']];
        }

        // D56: the offer must prove the code; an offer of a panel that waits for "Allow" is refused, nobody can press it any more
        if (!isset($in['code_proof']) || !is_string($in['code_proof']) || strlen($in['code_proof']) > 128) {
            return [400, ['error' => 'code_proof_required']];
        }
        $keys = self::keys($s);
        $code = self::code($s);
        if ($keys === null || $code === null) {
            self::cancel();
            return [409, ['error' => 'no_active_key']];
        }
        try {
            $proofOk = $offer->verifyCodeProof(Bytes::fromB64u($in['code_proof']), $code);
        } catch (ProtocolException $e) {
            $proofOk = false;
        }
        if (!$proofOk) {
            $s['failures'] = (int) ($s['failures'] ?? 0) + 1;
            self::save($s);
            if ($s['failures'] >= self::MAX_FAILURES) {
                self::cancel();
            }
            return [400, ['error' => 'wrong_key']];
        }
        $hash = $offer->hash();
        if ($s['state'] === 'allowed' && hash_equals((string) base64_decode((string) ($s['offer_hash'] ?? ''), true), $hash)) {
            return [200, self::answer($s)];
        }
        $admin = self::creator($s);
        if ($admin === null) {
            return [409, ['error' => 'admin_gone']];
        }
        try {
            $pair = PairProof::fromArray([
                'offerHash' => $hash,
                'sPub' => (string) base64_decode($s['s_pub'], true),
                'xPub' => (string) base64_decode($s['x_pub'], true),
                'installationId' => (string) $s['installation_id'],
                'home' => WpStore::rawOption('home'),
                'siteurl' => WpStore::rawOption('siteurl'),
                'multisite' => false,
                'adminLogin' => (string) $admin->user_login,
                'ts' => $now,
            ]);
            $s['pair'] = Bytes::b64u($pair->encode());
            $s['proof'] = Bytes::b64u($pair->proof($code));
            $s['sig_s'] = Bytes::b64u($pair->sign((string) base64_decode($keys['s_sk'], true)));
        } catch (ProtocolException $e) {
            return [400, ['error' => 'E_ENV']];
        }
        $s['state'] = 'allowed';
        $s['home_raw'] = $pair->home;
        $s['siteurl_raw'] = $pair->siteurl;
        $s['offer_hash'] = base64_encode($hash);
        foreach (['offer', 'sig_a', 'sig_b', 'cert_a', 'cert_b', 'cert_a_sig', 'cert_b_sig'] as $k) {
            $s[$k] = base64_encode($raw[$k]);
        }
        $s['allowed_until'] = $now + self::ALLOWED_TTL;
        $s['deadline'] = max((int) $s['deadline'], $s['allowed_until']);
        self::save($s);
        return [200, self::answer($s)];
    }

    /**
     * @param array<string,mixed> $s
     * @return array<string,mixed>
     */
    private static function answer(array $s): array
    {
        return ['state' => 'allowed', 'pair' => $s['pair'], 'proof' => $s['proof'], 'sig_s' => $s['sig_s']];
    }

    /**
     * POST pair/status {offer_hash}: the same answer again, for a panel that lost it on the way to pair/finish.
     * @param array<string,mixed> $in
     * @return array{0:int,1:array<string,mixed>}
     */
    public static function status(array $in): array
    {
        $s = WpStore::state() === null ? self::session() : null;
        if ($s === null || $s['state'] !== 'allowed' || !isset($in['offer_hash']) || !is_string($in['offer_hash'])) {
            return [404, []];
        }
        try {
            $asked = Bytes::fromB64u($in['offer_hash']);
        } catch (ProtocolException $e) {
            return [404, []];
        }
        return hash_equals((string) base64_decode($s['offer_hash'], true), $asked) ? [200, self::answer($s)] : [404, []];
    }

    /**
     * POST pair/finish: verify PAIRED (A + B), store keys and pairing state.
     * @param array<string,mixed> $in
     * @return array{0:int,1:array<string,mixed>}
     */
    public static function finish(array $in): array
    {
        $s = self::session();
        if ($s === null || $s['state'] !== 'allowed') {
            return [404, []];
        }
        try {
            foreach (['paired', 'sig_a', 'sig_b'] as $k) {
                if (!isset($in[$k]) || !is_string($in[$k]) || strlen($in[$k]) > 4096) {
                    return [400, ['error' => 'bad_request']];
                }
            }
            $pairedBytes = Bytes::fromB64u($in['paired']);
            $sigA = Bytes::fromB64u($in['sig_a']);
            $sigB = Bytes::fromB64u($in['sig_b']);
            $paired = Paired::decode($pairedBytes);
            $offer = Offer::decode((string) base64_decode($s['offer'], true));
            $certA = Cert::decode((string) base64_decode($s['cert_a'], true));
            $certB = Cert::decode((string) base64_decode($s['cert_b'], true));
        } catch (ProtocolException $e) {
            return [400, ['error' => 'bad_request']];
        }
        $now = time();
        if (!$paired->verifyA($sigA, $certA->pub) || !$paired->verifyB($sigB, $sigA, $certB->pub)) {
            return [400, ['error' => 'E_SIG']];
        }
        if (!hash_equals($offer->hash(), $paired->offerHash) || $paired->siteId !== $offer->siteId
            || $paired->orgId !== $offer->orgId || $paired->host !== $offer->host
            || !hash_equals((string) base64_decode($s['s_pub'], true), $paired->sPub)
            || !hash_equals((string) base64_decode($s['x_pub'], true), $paired->xPub)
            || $paired->installationId !== $s['installation_id']) {
            return [400, ['error' => 'E_SCHEMA']];
        }
        if ($paired->iat + 60 < $offer->iat || $paired->iat > $now + 60 || !$certA->isValidAt($now) || !$certB->isValidAt($now)) {
            return [400, ['error' => 'E_CLOCK']];
        }
        $files = new StateFiles((string) $s['file_mode'], (string) $s['file_dir']);
        $keys = self::keys($s);
        if ($keys === null) {
            return [400, ['error' => 'E_ENV']];
        }
        $keys['status'] = 'active';
        $state = [
            'paired' => true,
            'site_id' => $paired->siteId,
            'org_id' => $paired->orgId,
            'host' => $paired->host,
            'home_hash' => base64_encode(Host::bindingHash($paired->siteId, (string) $s['home_raw'], (string) $s['siteurl_raw'])),
            'installation_id' => $paired->installationId,
            'cert_a' => $s['cert_a'], 'cert_a_sig' => $s['cert_a_sig'],
            'cert_b' => $s['cert_b'], 'cert_b_sig' => $s['cert_b_sig'],
            'generation_a' => $certA->generation, 'generation_b' => $certB->generation,
            'counter' => 0,
            'safe_mode' => null,
            'paused' => false,
            'multisite' => false,
            'admin_user_id' => (int) $s['admin_user_id'],
            'paired_at' => $now,
            'org_name' => $offer->orgName,
            'approver_email' => $offer->approverEmail,
            'file_mode' => $files->mode(),
            'file_dir' => $files->dir(),
        ];
        if (!$files->writeKeys($keys) || !$files->writeState([
            'installation_id' => $paired->installationId, 'site_id' => $paired->siteId, 'counter' => 0,
            'safe_mode' => null, 'paused' => false, 'unpaired' => false, 'op_ids' => [],
        ])) {
            return [400, ['error' => 'E_ENV']];
        }
        WpStore::saveState($state);
        delete_option(Config::key('pairing'));
        global $wpdb;
        $wpdb->query('DELETE FROM ' . WpStore::table());
        $sigS = Crypto::sign($pairedBytes, (string) base64_decode($keys['s_sk'], true));
        return [200, ['state' => 'paired', 'sig_s' => Bytes::b64u($sigS)]];
    }

    /** Unpair from wp-admin: wipe keys, state, nonces, files (works without the platform). */
    public static function unpair(): void
    {
        global $wpdb;
        // slice 10: sessions opened from the panel end with the pairing, and the switch and every account's consent go
        // with it (they belong to that organization: review M2)
        LoginSessions::endAll('unpaired');
        LoginPolicy::forgetConsent();
        $s = get_option(Config::key('state'));
        if (is_array($s)) {
            $files = WpStore::files($s);
            if ($files->dir() !== '') {
                GuardControl::stop($files->dir() . '/guard', 'unpaired');
            }
            $files->wipe();
        }
        delete_option(Config::key('guard'));
        delete_option(Config::key('rescue'));
        // SLICE-12: WordPress decides about its major releases again (D49: the contact time and a hand-back record go too)
        delete_option(CoreMajor::option());
        delete_option(CoreMajor::contactOption());
        CoreMajor::forgetHandBack();
        remove_filter(CoreMajor::HOOK, [CoreMajor::class, 'filterMajor'], CoreMajor::PRIORITY);
        $wpdb->query('DELETE FROM ' . WpStore::grantTable());
        delete_option(Config::key('state'));
        self::cancel();
        delete_option(Config::key('keys'));
        $wpdb->query('DELETE FROM ' . WpStore::table());
        // Slice 3: jobs belong to the pairing (their keys are gone with the private area).
        wp_clear_scheduled_hook(Config::key('tick'));
        $suppress = $wpdb->suppress_errors(true);
        foreach (JobStore::tables() as $t) {
            $wpdb->query('DELETE FROM ' . $t);
        }
        $wpdb->suppress_errors($suppress);
    }

    /** Leave "rewound" safe mode after the password: the higher values stay. */
    public static function resolveRewound(): bool
    {
        $s = WpStore::state();
        if ($s === null) {
            return false;
        }
        $files = WpStore::files($s);
        $f = $files->readState() ?? [];
        $counter = max((int) $s['counter'], (int) ($f['counter'] ?? 0));
        $s['counter'] = $counter;
        $s['safe_mode'] = null;
        $f = array_merge($f, [
            'installation_id' => $s['installation_id'], 'site_id' => $s['site_id'], 'counter' => $counter,
            'safe_mode' => null, 'unpaired' => false,
        ]);
        $ok = $files->mode() === StateFiles::NONE || $files->writeState($f);
        WpStore::saveState($s);
        return $ok;
    }

    /** Time of one Ed25519 verification in ms (SECURITY_ARCHITECTURE §4.1: refuse above 200 ms). */
    public static function measureVerify(): int
    {
        [$sk, $pub] = Crypto::keypairFromSeed(str_repeat("\x2a", 32));
        $msg = str_repeat('m', 400);
        $sig = Crypto::sign($msg, $sk);
        $t = microtime(true);
        Crypto::verify($sig, $msg, $pub);
        return (int) ceil((microtime(true) - $t) * 1000);
    }
}
