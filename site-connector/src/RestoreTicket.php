<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\DekBundle;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * Check of the restore.full DEK ticket (SLICE-3 §3, README slice 3 §7), without WordPress (offline vectors use it):
 * expired → E_CLOCK; longer than 15 min (+60 s clock skew) → E_SCHEMA; not openable with this site's key, or for
 * another site / set / set_root / exp than the body → E_HASH.
 */
final class RestoreTicket
{
    public const SKEW = 60;

    /**
     * @param array<string,mixed> $params parsed restore.full body
     * @return array{0:?string,1:?DekBundle} [refusal code or null, opened bundle]
     */
    public static function check(array $params, string $sSk, string $siteId, int $now): array
    {
        $t = $params['ticket'];
        $exp = (int) $t['exp'];
        if ($exp < $now) {
            return ['E_CLOCK', null];
        }
        if ($exp > $now + Bodies::TICKET_TTL + self::SKEW) {
            return ['E_SCHEMA', null];
        }
        try {
            $b = DekBundle::openOnSite(Bytes::fromB64u((string) $t['sealed_dek_for_site']), $sSk);
        } catch (ProtocolException $e) {
            return ['E_HASH', null];
        } catch (\Throwable $e) {
            return ['E_HASH', null];
        }
        if (!hash_equals($siteId, $b->siteId) || $b->setNo !== (int) $params['set_no'] || !hash_equals((string) $params['set_root'], $b->setRootHex())
            || $b->exp !== $exp || !isset($b->deks[(int) $params['set_no']])) {
            return ['E_HASH', null];
        }
        return [null, $b];
    }
}
