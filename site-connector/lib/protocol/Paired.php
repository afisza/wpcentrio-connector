<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * PAIRED = LP("NWP-PAIRED/1") || LP(SHA-256(OFFER) raw) || LP(site_id) || LP(org_id) || LP(host)
 *          || LP(S_pub) || LP(X_pub) || LP(installation_id) || U64(iat)
 * sigA over PAIRED ; sigB over PAIRED || LP(sigA)
 */
final class Paired
{
    use DualSigned;

    public const TYPE = 'NWP-PAIRED/1';

    public string $offerHash = '';
    public string $siteId = '';
    public string $orgId = '';
    public string $host = '';
    public string $sPub = '';
    public string $xPub = '';
    public string $installationId = '';
    public int $iat = 0;

    /** @param array<string,mixed> $f keyed by property name */
    public static function fromArray(array $f): self
    {
        $p = new self();
        foreach (['offerHash', 'siteId', 'orgId', 'host', 'sPub', 'xPub', 'installationId'] as $k) {
            if (!isset($f[$k]) || !is_string($f[$k])) {
                throw new ProtocolException('paired: missing ' . $k);
            }
            $p->$k = $f[$k];
        }
        if (!isset($f['iat']) || !is_int($f['iat'])) {
            throw new ProtocolException('paired: missing iat');
        }
        $p->iat = $f['iat'];
        $p->validate();
        return $p;
    }

    public function encode(): string
    {
        $this->validate();
        return Bytes::lp(self::TYPE) . Bytes::lp($this->offerHash) . Bytes::lp($this->siteId)
            . Bytes::lp($this->orgId) . Bytes::lp($this->host) . Bytes::lp($this->sPub)
            . Bytes::lp($this->xPub) . Bytes::lp($this->installationId) . Bytes::u64($this->iat);
    }

    public static function decode(string $bytes): self
    {
        $r = new Reader($bytes);
        $r->expect(self::TYPE);
        $p = new self();
        $p->offerHash = $r->lpExact(32);
        $p->siteId = $r->lp(36);
        $p->orgId = $r->lp(36);
        $p->host = $r->lp(261);
        $p->sPub = $r->lpExact(32);
        $p->xPub = $r->lpExact(32);
        $p->installationId = $r->lp(36);
        $p->iat = $r->u64();
        $r->end();
        $p->validate();
        return $p;
    }

    private function validate(): void
    {
        Text::len($this->offerHash, 32, 'offer hash');
        Text::uuid($this->siteId, 'site_id');
        Text::uuid($this->orgId, 'org_id');
        Text::host($this->host);
        Text::len($this->sPub, 32, 'S_pub');
        Text::len($this->xPub, 32, 'X_pub');
        Text::uuid($this->installationId, 'installation_id');
        Text::uint($this->iat, PHP_INT_MAX, 'iat');
    }
}
