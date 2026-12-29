<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * DEKs of one restore, re-sealed by the broker to the site (SLICE-3 §3 `restore.full` ticket):
 *
 *   DEKS = LP("NWP-DEKS/1") ‖ LP(site_id) ‖ U32(set_no) ‖ LP(set_root 32 B) ‖ U64(exp) ‖ U32(count)
 *          ‖ count × ( U32(dek_set_no) ‖ LP(dek 32 B) )
 *   entries sorted by dek_set_no ascending, unique; count 1..10000
 *   ticket.sealed_dek_for_site = b64u( crypto_box_seal(DEKS, X25519 public key of the site) )
 *   site X25519 public key = Crypto::edPkToCurve(S_pub); the connector opens with Crypto::edSkToCurve(S secret)
 *
 * set_no / set_root: the set being restored (set_root from B's verification record; the connector refuses a
 * restore.full whose body names another set_root, E_HASH); exp = ticket.exp of the body (equal, else E_HASH). The bundle holds the DEK of every set named in that set's chunk index
 * (SetRoot `dek_sets`).
 */
final class DekBundle
{
    public const TYPE = 'NWP-DEKS/1';
    public const MAX = 10000;

    public string $siteId = '';
    public int $setNo = 0;
    /** raw 32 bytes */
    public string $setRoot = '';
    public int $exp = 0;
    /** @var array<int,string> dek_set_no => raw 32-byte DEK */
    public array $deks = [];

    /** @param array<int,string> $deks */
    public static function create(string $siteId, int $setNo, string $setRootHex, int $exp, array $deks): self
    {
        $b = new self();
        $b->siteId = $siteId;
        $b->setNo = $setNo;
        $b->setRoot = Bytes::fromHex($setRootHex, 32);
        $b->exp = $exp;
        $b->deks = $deks;
        $b->validate();
        return $b;
    }

    public function encode(): string
    {
        $this->validate();
        $d = $this->deks;
        ksort($d, SORT_NUMERIC);
        $out = Bytes::lp(self::TYPE) . Bytes::lp($this->siteId) . Bytes::u32($this->setNo) . Bytes::lp($this->setRoot)
            . Bytes::u64($this->exp) . Bytes::u32(count($d));
        foreach ($d as $n => $k) {
            $out .= Bytes::u32((int) $n) . Bytes::lp($k);
        }
        return $out;
    }

    public static function decode(string $bytes): self
    {
        $r = new Reader($bytes);
        $r->expect(self::TYPE);
        $b = new self();
        $b->siteId = $r->lp(36);
        $b->setNo = $r->u32();
        $b->setRoot = $r->lpExact(32);
        $b->exp = $r->u64();
        $n = $r->u32();
        if ($n < 1 || $n > self::MAX) {
            throw new ProtocolException('dek bundle: count');
        }
        $prev = -1;
        for ($i = 0; $i < $n; $i++) {
            $s = $r->u32();
            if ($s <= $prev) {
                throw new ProtocolException('dek bundle: set numbers must ascend');
            }
            $prev = $s;
            $b->deks[$s] = $r->lpExact(32);
        }
        $r->end();
        $b->validate();
        return $b;
    }

    /** Seal to the site whose Ed25519 public key is $sPub. */
    public function sealForSite(string $sPub): string
    {
        return Crypto::boxSeal($this->encode(), Crypto::edPkToCurve($sPub));
    }

    /** Open on the site with its Ed25519 secret key (64 B). */
    public static function openOnSite(string $sealed, string $sSk): self
    {
        $xSk = Crypto::edSkToCurve($sSk);
        $xPub = Crypto::edPkToCurve(Crypto::publicFromSecret($sSk));
        return self::decode(Crypto::boxSealOpen($sealed, $xSk, $xPub));
    }

    public function setRootHex(): string
    {
        return bin2hex($this->setRoot);
    }

    private function validate(): void
    {
        if (!Uuid::isCanonical($this->siteId) || $this->setNo < 1 || $this->setNo > Bytes::U32_MAX || strlen($this->setRoot) !== 32 || $this->exp < 1) {
            throw new ProtocolException('dek bundle: site_id / set_no');
        }
        if ($this->deks === [] || count($this->deks) > self::MAX) {
            throw new ProtocolException('dek bundle: count');
        }
        foreach ($this->deks as $n => $k) {
            if (!is_int($n) || $n < 1 || $n > Bytes::U32_MAX || !is_string($k) || strlen($k) !== 32) {
                throw new ProtocolException('dek bundle: entry');
            }
        }
    }
}
