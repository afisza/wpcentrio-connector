<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Identity of a security finding (SLICE-4 §6, SLICE-4-INTERFACES §2):
 *   finding_id = hex SHA-256(LP("NWP-FINDING/1") ‖ LP(site uuid) ‖ LP(rule) ‖ LP(path or ref) ‖ LP(sha256 hex or ""))
 * The same value everywhere: App public id "fnd_<64 hex>", Validator's stored findings, connector echo in file.quarantine.
 */
final class ScanFinding
{
    public const DOMAIN = 'NWP-FINDING/1';

    public static function fingerprint(string $siteId, string $rule, string $pathOrRef, ?string $sha256Hex): string
    {
        if (!Uuid::isCanonical($siteId)) {
            throw new ProtocolException('finding: site id must be a canonical uuid');
        }
        if ($rule === '' || strlen($rule) > 80) {
            throw new ProtocolException('finding: rule');
        }
        if ($pathOrRef === '' || strlen($pathOrRef) > 4096) {
            throw new ProtocolException('finding: path or ref');
        }
        if ($sha256Hex !== null && preg_match('/\A[0-9a-f]{64}\z/', $sha256Hex) !== 1) {
            throw new ProtocolException('finding: sha256 must be 64 lower-case hex or null');
        }
        return hash('sha256', Bytes::lp(self::DOMAIN) . Bytes::lp($siteId) . Bytes::lp($rule) . Bytes::lp($pathOrRef)
            . Bytes::lp($sha256Hex ?? ''));
    }

    public static function isId(string $s): bool
    {
        return preg_match('/\A[0-9a-f]{64}\z/', $s) === 1;
    }
}
