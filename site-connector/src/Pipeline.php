<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\Command;
use Platform\X5f273c5d8f\Protocol\Crypto;
use Platform\X5f273c5d8f\Protocol\Grant;
use Platform\X5f273c5d8f\Protocol\Host;
use Platform\X5f273c5d8f\Protocol\Json;
use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\Receipt;
use Platform\X5f273c5d8f\Protocol\Refusal;
use Platform\X5f273c5d8f\Protocol\Registries;
use Platform\X5f273c5d8f\Protocol\Registry;
use Platform\X5f273c5d8f\Protocol\Uuid;

/**
 * The command route: SECURITY_ARCHITECTURE §4.3, one list, in this order.
 * Rows 1–22 (row 17 has no local owner policy yet). Rows 20–22 run inside the
 * executor, which throws Refuse for a signed refusal.
 * The only exception of check 9: `update.rollback` carries, instead of sigB,
 * a grant NWP-GRANT/1 of key B (headers Grant + Grant-Sig, SLICE-2 §2), which
 * is single use (stored with the nonce in one transaction, row 15).
 * No WordPress function is called here; the site is reached through Store.
 */
final class Pipeline
{
    public const MAX_BODY = 1048576;
    public const MAX_TTL = 300;
    public const MAX_AHEAD = 60;
    public const OP_ID_MAX_AGE = 7 * 86400;
    public const NONCE_KEEP_AFTER_EXP = 600;
    public const GRANT_KIND = 'update.rollback';
    /** The only kind that may arrive with the guard's rescue boot for restores (header Rescue: restore). */
    public const RESCUE_KIND = 'file.restore';
    /** R0 kind that drives a running job: neither limited nor counted by the emergency fuse (CONTRACT rule 14, SLICE-3 §3). */
    public const TICK_KIND = 'job.tick';
    public const MAX_GRANT_B64 = 1024;
    /**
     * D50 (connector 0.8.6): the emergency fuse — at most this many commands per site per hour, all classes together, far
     * above normal work. It replaced the hourly limits per class of the registry (R0 60, R1 6; registry max_per_hour is
     * informational since then). job.tick is neither limited nor counted; update.rollback on a grant and op.cancel are counted
     * but never refused (grants are exempt from velocity, SECURITY_ARCHITECTURE §9.5; stopping a job is never stopped,
     * CONTRACT R1). Only the site itself changes it (wp-config.php constant, Config::fusePerHour); no command of the panel can.
     */
    public const FUSE_PER_HOUR = 6000;   // D57 (connector 0.9.0); 600 before
    /** R1 kind that stops a cancellable job: never refused by the emergency fuse (CONTRACT: no switch stops it). */
    public const CANCEL_KIND = 'op.cancel';
    /** Public reason (unsigned, next to the signed E_RATE) of a command refused by the emergency fuse. */
    public const FUSE_REASON = 'emergency_fuse';
    /**
     * Round 4 (connector 0.8.7): refusals given before the operation was stored that are recorded per hour at most
     * (Store::noteRefused); beyond it the answer is the non-final E_BUSY.
     */
    public const REFUSED_EARLY_PER_HOUR = 600;
    /** Public reason of E_REPLAY for an op_id refused before it was stored, followed by the code of that refusal. */
    public const REFUSED_BEFORE_REASON = 'refused_before';
    /** Public reason of E_BUSY when such a refusal could not be recorded (it must not be final then). */
    public const NOT_RECORDED_REASON = 'refusal_not_recorded';

    private const HTTP = [
        'E_RATE' => 429, 'E_BUSY' => 429,
        'E_REPLAY' => 409, 'E_CONFLICT' => 409, 'E_REWOUND' => 409, 'E_PAUSED' => 409, 'E_MULTISITE' => 409,
    ];

    private Store $store;
    private Registries $registry;
    /** @var array<string,Executor> */
    private array $executors;
    private int $fusePerHour;

    /**
     * @param Registries|Registry $registry both registries (connector 0.6.0, SLICE-5 digest rule) or one alone
     * @param array<string,Executor> $executors op_kind => executor
     * @param int|null $fusePerHour the emergency fuse (null or < 1: FUSE_PER_HOUR)
     */
    public function __construct(Store $store, $registry, array $executors, ?int $fusePerHour = null)
    {
        $this->store = $store;
        $this->registry = $registry instanceof Registries ? $registry : new Registries($registry);
        $this->executors = $executors;
        $this->fusePerHour = $fusePerHour !== null && $fusePerHour > 0 ? $fusePerHour : self::FUSE_PER_HOUR;
    }

    public function handle(string $method, ?string $envelope, ?string $sigAText, ?string $sigBText,
                           ?string $contentType, string $body, int $now,
                           ?string $grantText = null, ?string $grantSigText = null, ?string $rescue = null): Response
    {
        $v = $this->verify($method, $envelope, $sigAText, $sigBText, $contentType, $body, $now, $grantText, $grantSigText, $rescue);
        if ($v instanceof Response) {
            return $v;
        }
        [$trust, $cmd, $m, $sigB, $grant, $grantBytes, $grantSig] = $v;

        // ---- Up to here nothing was written. Refusals below are signed. ----
        $mHash = Bytes::sha256($m);

        // 10. state file and database agree; counter not lower than recorded
        $file = $this->store->fileState();
        if ($trust->safeMode === 'rewound' || ($file !== null && ($file['safe_mode'] ?? null) === 'rewound')) {
            return $this->early($trust, $cmd, $mHash, 'E_REWOUND', $now, $sigB !== null);
        }
        if ($file !== null) {
            $fileCounter = (int) ($file['counter'] ?? 0);
            if (($file['installation_id'] ?? '') !== $trust->installationId || !empty($file['unpaired'])
                || abs($fileCounter - $trust->counter) > 1) {
                $this->store->enterSafeMode('rewound');
                return $this->early($trust, $cmd, $mHash, 'E_REWOUND', $now, $sigB !== null, max($fileCounter, $trust->counter));
            }
        }

        // 11. not paused; safe mode allows R0 only
        $filePaused = $file !== null && !empty($file['paused']);
        $fileSafe = $file !== null ? ($file['safe_mode'] ?? null) : null;
        if ($trust->paused || $filePaused) {
            return $this->early($trust, $cmd, $mHash, 'E_PAUSED', $now, $sigB !== null);
        }
        // Safe mode allows R0 only; a started update may always finish its rollback (grant path).
        if (($trust->safeMode !== null || $fileSafe !== null) && $cmd->class !== 'R0' && $grant === null) {
            return $this->early($trust, $cmd, $mHash, 'E_PAUSED', $now, $sigB !== null);
        }

        // 12. Multisite (paired single sites only in MVP)
        if ($this->store->isMultisite()) {
            return $this->early($trust, $cmd, $mHash, 'E_MULTISITE', $now, $sigB !== null);
        }

        // 13. registry digest: the current one, or the previous one (CONTRACT 1.4) when the op_kind exists there with the
        // same class (SLICE-5-INTERFACES §1: M carries the digest of the oldest registry that has the kind)
        if (!$this->registry->accepts($cmd->registryDigest, $cmd->opKind, $cmd->class)) {
            return $this->early($trust, $cmd, $mHash, 'E_SCHEMA', $now, $sigB !== null);
        }

        // Site lock: checks and writes below are one critical section.
        if (!$this->store->lock()) {
            return $this->refuse($trust, $cmd, $mHash, 'E_BUSY', $trust->counter, $now);
        }
        $ctx = new CommandContext($cmd, $m, $trust, $now);
        $ctx->grant = $grant;
        $ctx->grantBytes = $grantBytes;
        $ctx->grantSig = $grantSig;
        try {
            return $this->critical($trust, $cmd, $mHash, $body, $now, $ctx, $sigB !== null);
        } finally {
            $this->store->unlock();
        }
    }

    /**
     * Checks 1–9: a genuine command for this site, now. Nothing is written and nothing is decided about running it; the
     * refusals are unsigned.
     *
     * @return Response|array{0:Trust,1:Command,2:string,3:?string,4:?Grant,5:?string,6:?string}
     */
    private function verify(string $method, ?string $envelope, ?string $sigAText, ?string $sigBText, ?string $contentType, string $body,
                            int $now, ?string $grantText, ?string $grantSigText, ?string $rescue)
    {
        // 1. paired; otherwise the route does not exist.
        $trust = $this->store->trust();
        if ($trust === null) {
            return Response::notFound();
        }

        // 2. method, header and body size, strict LP parsing, domain string.
        if ($method !== 'POST' || $envelope === null || $sigAText === null
            || strlen($envelope) > Command::MAX_ENVELOPE_B64 || $body === '' || strlen($body) > self::MAX_BODY
            || $contentType === null || preg_match('#\Aapplication/json\s*(;.*)?\z#i', trim($contentType)) !== 1) {
            return Response::badRequest();
        }
        try {
            $m = Bytes::fromB64u($envelope);
            $sigA = Bytes::fromB64u($sigAText);
            $sigB = ($sigBText === null || $sigBText === '') ? null : Bytes::fromB64u($sigBText);
            $cmd = Command::decode($m);
        } catch (ProtocolException $e) {
            return Response::badRequest();
        }
        if (strlen($sigA) !== Crypto::SIG_BYTES || ($sigB !== null && strlen($sigB) !== Crypto::SIG_BYTES)) {
            return Response::badRequest();
        }
        if ($cmd->class === 'R0' && $sigB !== null) {
            return Response::badRequest();
        }
        // Rescue header (the guard loaded WordPress with the connector only and without the theme): only "restore" on
        // file.restore, so the reduced load serves nothing else.
        if ($rescue !== null && $rescue !== '' && ($rescue !== 'restore' || $cmd->opKind !== self::RESCUE_KIND)) {
            return Response::badRequest();
        }
        // Grant headers: only on update.rollback, both or none, never together with Sig-B.
        $grantText = $grantText === '' ? null : $grantText;
        $grantSigText = $grantSigText === '' ? null : $grantSigText;
        $grant = null;
        $grantBytes = null;
        $grantSig = null;
        if ($grantText !== null || $grantSigText !== null) {
            if ($cmd->opKind !== self::GRANT_KIND || $grantText === null || $grantSigText === null || $sigB !== null
                || strlen($grantText) > self::MAX_GRANT_B64 || strlen($grantSigText) > 128) {
                return Response::badRequest();
            }
            try {
                $grantBytes = Bytes::fromB64u($grantText);
                $grantSig = Bytes::fromB64u($grantSigText);
                $grant = Grant::decode($grantBytes);
            } catch (ProtocolException $e) {
                return Response::badRequest();
            }
            if (strlen($grantSig) !== Crypto::SIG_BYTES) {
                return Response::badRequest();
            }
        }

        // 3. site_id
        if (!hash_equals($trust->siteId, $cmd->siteId)) {
            return Response::notFound();
        }

        // 4. SHA-256(body)
        if (!hash_equals($cmd->bodyHash, Bytes::sha256($body))) {
            return Response::unsigned('E_SIG');
        }

        // 5. clock
        if ($cmd->exp < $cmd->iat || $cmd->exp - $cmd->iat > self::MAX_TTL
            || $cmd->iat > $now + self::MAX_AHEAD || $now > $cmd->exp) {
            return Response::unsigned('E_CLOCK');
        }

        // 6. org_id; host; stored hash of site_id with the raw home and siteurl
        if (!hash_equals($trust->orgId, $cmd->orgId)) {
            return Response::unsigned('E_ORG');
        }
        if (!hash_equals($trust->host, $cmd->host)
            || !hash_equals($trust->homeHash, Host::bindingHash($trust->siteId, $this->store->currentHome(), $this->store->currentSiteurl()))) {
            return Response::unsigned('E_HOST');
        }

        // 7. generations known, certified, valid now: R0 only A (and generation_b = 0)
        if ($cmd->generationA !== $trust->certA->generation || !$trust->certA->isValidAt($now)) {
            return Response::unsigned('E_GEN');
        }
        if ($cmd->class === 'R0') {
            if ($cmd->generationB !== 0) {
                return Response::unsigned('E_GEN');
            }
        } elseif ($cmd->generationB !== $trust->certB->generation || !$trust->certB->isValidAt($now)) {
            return Response::unsigned('E_GEN');
        }
        if ($grant !== null && $grant->generationB !== $trust->certB->generation) {
            return Response::unsigned('E_GEN');
        }

        // 8. op_kind in the local registry, class equal to the local class
        if ($this->registry->classOf($cmd->opKind) !== $cmd->class) {
            return Response::unsigned('E_CLASS');
        }

        // 9. sigA; for R1–R4 also sigB over M || LP(sigA)
        if (!Crypto::verify($sigA, $m, $trust->certA->pub)) {
            return Response::unsigned('E_SIG');
        }
        if ($cmd->opKind === self::GRANT_KIND) {
            // Exception of check 9: a grant of B instead of sigB, for this site, still valid.
            if ($grant === null || !Crypto::verify((string) $grantSig, (string) $grantBytes, $trust->certB->pub)
                || !hash_equals($trust->siteId, $grant->siteId) || !hash_equals($trust->orgId, $grant->orgId)) {
                return Response::unsigned('E_SIG');
            }
            if (!$grant->isValidAt($now)) {
                return Response::unsigned('E_CLOCK');
            }
        } elseif ($cmd->class !== 'R0' && ($sigB === null || !Crypto::verify($sigB, $m . Bytes::lp($sigA), $trust->certB->pub))) {
            return Response::unsigned('E_SIG');
        }

        return [$trust, $cmd, $m, $sigB, $grant, $grantBytes, $grantSig];
    }

    /**
     * D55 (connector 0.9.0): the command of this request when checks 1–9 pass and its op_id is new here, else null. For
     * SiteUpdater, which must prepare WordPress before the REST route runs; handle() checks everything again and alone decides.
     */
    public function genuine(string $method, ?string $envelope, ?string $sigAText, ?string $sigBText, ?string $contentType, string $body, int $now): ?Command
    {
        $v = $this->verify($method, $envelope, $sigAText, $sigBText, $contentType, $body, $now, null, null, null);

        return $v instanceof Response || $v[0]->paused || $v[0]->safeMode !== null || $this->store->findOp($v[1]->opId) !== null ? null : $v[1];
    }

    private function critical(Trust $trust, Command $cmd, string $mHash, string $body, int $now, CommandContext $ctx, bool $countersigned): Response
    {
        // 14. known op_id: same body -> stored answer; other body -> E_CONFLICT; too old -> E_REPLAY; refused before it was
        // stored (round 4, connector 0.8.7: checks 10–13 or a failed store, recorded by early()) -> E_REPLAY, whatever M
        $known = $this->store->findOp($cmd->opId);
        if ($known !== null) {
            if ($known['state'] === Store::REFUSED_EARLY) {
                return $this->refuse($trust, $cmd, $mHash, 'E_REPLAY', $trust->counter, $now, self::refusedBefore($known));
            }
            if (!hash_equals($known['body_hash'], $cmd->bodyHash)) {
                return $this->refuse($trust, $cmd, $mHash, 'E_CONFLICT', $trust->counter, $now);
            }
            if ($known['response'] !== null && $known['response'] !== '') {
                return $this->stored($known);
            }
            return $this->refuse($trust, $cmd, $mHash, 'E_BUSY', $trust->counter, $now);
        }
        $t = Uuid::v7Time($cmd->opId);
        if ($t === null || intdiv($t, 1000) < $now - self::OP_ID_MAX_AGE || intdiv($t, 1000) > $now + self::MAX_AHEAD + self::MAX_TTL) {
            return $this->refuse($trust, $cmd, $mHash, 'E_REPLAY', $trust->counter, $now);
        }

        // 15. nonce and op_id (and a grant: single use) stored together with state "accepted"
        $row = [
            'nonce' => $cmd->nonce, 'op_id' => $cmd->opId, 'op_kind' => $cmd->opKind, 'op_class' => $cmd->class,
            'm_hash' => $mHash, 'body_hash' => $cmd->bodyHash, 'created_at' => $now,
            'nonce_expires_at' => $cmd->exp + self::NONCE_KEEP_AFTER_EXP,
        ];
        if ($ctx->grant !== null) {
            $row['grant_hash'] = $ctx->grant->hash();
        }
        $ins = $this->store->insertOp($row);
        if ($ins === 'dup_nonce' || $ins === 'dup_op' || $ins === 'dup_grant') {
            return $this->refuse($trust, $cmd, $mHash, 'E_REPLAY', $trust->counter, $now);
        }
        if ($ins !== 'ok') {
            return $this->early($trust, $cmd, $mHash, 'E_ENV', $now, $countersigned);
        }
        $counter = $this->store->nextCounter();
        // D49 (connector 0.8.6): the panel is in contact (time of its last verified command, dead-man switch of CoreMajor)
        $this->store->noteContact($now);

        // 16. emergency fuse (D50, connector 0.8.6): FUSE_PER_HOUR commands per hour, all classes together; job.tick is
        // neither limited nor counted, update.rollback on a grant and op.cancel are counted but never refused
        if ($cmd->opKind !== self::TICK_KIND && $cmd->opKind !== self::CANCEL_KIND && $ctx->grant === null
            && $this->store->countRecent($now - 3600, $cmd->opId) >= $this->fusePerHour) {
            return $this->final($this->refuse($trust, $cmd, $mHash, 'E_RATE', $counter, $now, self::FUSE_REASON), $cmd);
        }

        // 17. local owner policy: none in slice 1 (no setting exists yet).

        // 18. approval_digest zero for R0/R1, non-zero for R2–R4
        $zero = $cmd->hasZeroApproval();
        if (($cmd->class === 'R0' || $cmd->class === 'R1') !== $zero) {
            return $this->final($this->refuse($trust, $cmd, $mHash, 'E_SCHEMA', $counter, $now), $cmd);
        }

        // 19. parameter schema (an op_kind without executor in this build has no schema)
        $exec = $this->executors[$cmd->opKind] ?? null;
        $params = $exec !== null ? $exec->parse($body) : null;
        if ($exec === null || $params === null) {
            return $this->final($this->refuse($trust, $cmd, $mHash, 'E_SCHEMA', $counter, $now), $cmd);
        }

        // 21. environment
        if (!$exec->environmentOk()) {
            return $this->final($this->refuse($trust, $cmd, $mHash, 'E_ENV', $counter, $now), $cmd);
        }

        // 20 (preconditions), 22 (identity) and the work itself: inside the executor.
        try {
            $result = $exec->run($params, $ctx);
            $resultHash = Receipt::resultHash($result);
        } catch (Refuse $e) {
            self::closeTx($ctx, false);
            return $this->final($this->refuse($trust, $cmd, $mHash, $e->code(), $counter, $now, $e->publicReason()), $cmd);
        } catch (\Throwable $e) {
            self::closeTx($ctx, false);
            return $this->final($this->refuse($trust, $cmd, $mHash, 'E_ENV', $counter, $now), $cmd);
        }
        $status = $ctx->receiptStatus;
        $rcpt = Receipt::fromArray([
            'mHash' => $mHash, 'bodyHash' => $cmd->bodyHash, 'opId' => $cmd->opId, 'status' => $status,
            'resultHash' => $resultHash, 'counter' => $counter, 'ts' => $now,
        ]);
        $resp = new Response(200, [
            'receipt' => Bytes::b64u($rcpt->encode()),
            'sig' => Bytes::b64u($rcpt->sign($trust->sSk)),
            'result' => $result,
        ], $status, true);
        $this->store->finishOp($cmd->opId, 'done', 200, (string) json_encode($resp->body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        // slice 10: an executor that opened a transaction for its own rows (site.login ticket) commits it together with the
        // stored answer of the step, so the ticket exists exactly when the step is recorded as done.
        self::closeTx($ctx, true);
        return $resp;
    }

    private static function closeTx(CommandContext $ctx, bool $commit): void
    {
        if ($ctx->finish !== null) {
            $f = $ctx->finish;
            $ctx->finish = null;
            $f($commit);
        }
    }

    /** $reason: an executor's public reason, added next to the signed refusal (not signed; e.g. E_DISK "need=… free=…"). */
    private function refuse(Trust $trust, Command $cmd, string $mHash, string $code, int $counter, int $now, ?string $reason = null): Response
    {
        $ref = Refusal::fromArray([
            'mHash' => $mHash, 'bodyHash' => $cmd->bodyHash, 'opId' => $cmd->opId, 'code' => $code,
            'counter' => $counter, 'ts' => $now,
        ]);
        $body = [
            'refusal' => Bytes::b64u($ref->encode()),
            'sig' => Bytes::b64u($ref->sign($trust->sSk)),
        ];
        if ($reason !== null) {
            $body['reason'] = $reason;
        }
        return new Response(self::HTTP[$code] ?? 422, $body, $code, true);
    }

    /**
     * A refusal given before the operation was stored (checks 10–13, a failed store in 15). Round 4 (connector 0.8.7): for a
     * command B countersigned, the op_id is recorded first (Store::noteRefused), so this M — or another M with its op_id —
     * gets E_REPLAY in check 14 later, also once the cause is gone. B closes the step on this refusal (relayed by the App,
     * D48); before 0.8.7 the M stayed valid at the site until its exp (≤ 5 min), and an App holding it could still have it
     * run. When it cannot be recorded the answer is E_BUSY, which B does not take as final (the step then counts as on its
     * way until the M expired, as before D48). R0 commands (key A alone can sign a new op_id at any time) and update.rollback
     * on a grant (no sigB, never relayed to B; a refused rollback must stay possible) are not recorded.
     */
    private function early(Trust $trust, Command $cmd, string $mHash, string $code, int $now, bool $countersigned, ?int $counter = null): Response
    {
        $counter = $counter ?? $trust->counter;
        $r = $this->refuse($trust, $cmd, $mHash, $code, $counter, $now);
        if (!$countersigned) {
            return $r;
        }
        $row = [
            'nonce' => $cmd->nonce, 'op_id' => $cmd->opId, 'op_kind' => $cmd->opKind, 'op_class' => $cmd->class,
            'm_hash' => $mHash, 'body_hash' => $cmd->bodyHash, 'created_at' => $now,
            'nonce_expires_at' => $cmd->exp + self::NONCE_KEEP_AFTER_EXP,
        ];
        $json = (string) json_encode($r->body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($this->store->noteRefused($row, $r->status, $json, self::REFUSED_EARLY_PER_HOUR)) {
            return $r;
        }
        return $this->refuse($trust, $cmd, $mHash, 'E_BUSY', $counter, $now, self::NOT_RECORDED_REASON);
    }

    /** Public reason of E_REPLAY for an op_id refused before it was stored: "refused_before <code of that refusal>". */
    private static function refusedBefore(array $known): string
    {
        try {
            $body = Json::decode((string) $known['response'], 64);
            if ($body instanceof \stdClass && isset($body->refusal)) {
                return self::REFUSED_BEFORE_REASON . ' ' . Refusal::decode(Bytes::fromB64u((string) $body->refusal))->code;
            }
        } catch (ProtocolException $e) {
            // an unreadable record still means: refused before
        }
        return self::REFUSED_BEFORE_REASON;
    }

    /** Store a refusal given after the operation was accepted (row 15), so a retry gets the same answer. */
    private function final(Response $r, Command $cmd): Response
    {
        $this->store->finishOp($cmd->opId, 'refused', $r->status, (string) json_encode($r->body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        return $r;
    }

    /** @param array{body_hash:string,state:string,http_status:int,response:?string} $known */
    private function stored(array $known): Response
    {
        $body = Json::decode((string) $known['response'], 64);
        $code = $known['state'] === 'done' ? 'done' : 'stored';
        if ($body instanceof \stdClass && isset($body->receipt)) {
            try {
                $code = Receipt::decode(Bytes::fromB64u((string) $body->receipt))->status;
            } catch (ProtocolException $e) {
                $code = 'stored';
            }
        } elseif ($body instanceof \stdClass && isset($body->refusal)) {
            try {
                $code = Refusal::decode(Bytes::fromB64u((string) $body->refusal))->code;
            } catch (ProtocolException $e) {
                $code = 'stored';
            }
        }
        return new Response($known['http_status'], $body, $code, true);
    }
}
