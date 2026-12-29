<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `site.login` (R3, A+B, synchronous; SLICE-10 §4.2, INTERFACES §1.1). Pipeline has already done checks 1–19 and 21
 * (paired, host, org, time, generations, class R3, sigA + sigB, counter, not paused, safe mode R0 only, not Multisite,
 * registry, op_id, nonce, approval_digest ≠ 0, body schema). Then, in this order, each a signed refusal:
 *   1. the switch is on                         → E_POLICY login_off
 *   2. home is https (dev build: loopback http)  → E_POLICY login_http
 *   3. user_id exists and user_login === login   → E_POLICY login_account
 *   4. the account enabled panel login itself    → E_POLICY login_account_off
 *   5. a code-capable account has the second tick → E_POLICY login_code_ack
 *   6. the account is not blocked (no role, spam) → E_POLICY login_account
 *   7. ≤ 3 pending tickets → E_BUSY login_busy (a ticket is pending for at most ttl_s ≤ 60 s). No count per hour since
 *      connector 0.8.8 (D54; before: 10 tickets an hour → E_RATE login_rate): site.login counts against the emergency fuse
 *      like every command (Pipeline::FUSE_PER_HOUR)
 * Then the ticket (pending, exp = now + ttl_s) is written in the transaction that also stores the step's answer
 * (CommandContext::$finish). The result names no secret and no URL: {exp, login, target, user_id}.
 * There is no default account: a missing, unknown or mismatching account is refused, never replaced by another one.
 */
final class SiteLogin implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseSiteLogin($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return function_exists('wp_set_auth_cookie') && function_exists('get_userdata');
    }

    public function run(array $params, CommandContext $ctx)
    {
        WpStore::ensureSchema();
        $now = LoginStore::now();
        $ticket = [
            'op_id' => $ctx->cmd->opId, 'user_id' => (int) $params['user_id'], 'login' => (string) $params['login'],
            'actor' => $ctx->cmd->actor, 'actor_label' => (string) $params['actor_label'], 'target' => (string) $params['target'],
            'h' => (string) $params['verifier_sha256'], 'exp' => $now + (int) $params['ttl_s'],
        ];
        $detail = null;
        if (!LoginStore::settings()['enabled']) {
            $detail = 'login_off';
        } elseif (!LoginPolicy::httpsOk()) {
            $detail = 'login_http';
        } else {
            $detail = LoginPolicy::accountRefusal($ticket['user_id'], $ticket['login']);
        }
        if ($detail !== null) {
            LoginStore::insert($ticket, $now, 'refused', $detail);
            throw new Refuse('E_POLICY', $detail, true);
        }
        if (LoginStore::pendingCount($now) >= LoginStore::MAX_PENDING) {
            LoginStore::insert($ticket, $now, 'refused', 'busy');
            throw new Refuse('E_BUSY', 'login_busy', true);
        }
        LoginStore::purge($now);

        global $wpdb;
        $wpdb->query('START TRANSACTION');
        if (!LoginStore::insert($ticket, $now)) {
            $wpdb->query('ROLLBACK');
            throw new Refuse('E_ENV', 'ticket not stored');
        }
        $ctx->finish = static function (bool $commit) use ($wpdb): void {
            $wpdb->query($commit ? 'COMMIT' : 'ROLLBACK');
        };
        return ['exp' => LoginStore::iso($ticket['exp']), 'login' => $ticket['login'], 'target' => $ticket['target'], 'user_id' => $ticket['user_id']];
    }
}
