<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * PAIR = LP("NWP-PAIR/1") || LP(SHA-256(OFFER) raw) || LP(S_pub 32B) || LP(X_pub 32B)
 *        || LP(installation_id uuid) || LP(home raw) || LP(siteurl raw) || U32(multisite 0|1)
 *        || LP(admin_login) || U64(ts)
 * proof = HMAC-SHA-256(key = code bytes, PAIR) ; sigS = Ed25519(S, PAIR)
 *
 * "code bytes" = PairingCode::normalize(code): the 24 code characters,
 * upper case, without separators, as ASCII.
 */
final class PairProof
{
    public const TYPE = 'NWP-PAIR/1';

    public string $offerHash = '';
    public string $sPub = '';
    public string $xPub = '';
    public string $installationId = '';
    public string $home = '';
    public string $siteurl = '';
    public bool $multisite = false;
    public string $adminLogin = '';
    public int $ts = 0;

    /** @param array<string,mixed> $f keyed by property name */
    public static function fromArray(array $f): self
    {
        $p = new self();
        foreach (['offerHash', 'sPub', 'xPub', 'installationId', 'home', 'siteurl', 'adminLogin'] as $k) {
            if (!isset($f[$k]) || !is_string($f[$k])) {
                throw new ProtocolException('pair: missing ' . $k);
            }
            $p->$k = $f[$k];
        }
        if (!isset($f['multisite']) || !is_bool($f['multisite']) || !isset($f['ts']) || !is_int($f['ts'])) {
            throw new ProtocolException('pair: missing multisite/ts');
        }
        $p->multisite = $f['multisite'];
        $p->ts = $f['ts'];
        $p->validate();
        return $p;
    }

    public function encode(): string
    {
        $this->validate();
        return Bytes::lp(self::TYPE) . Bytes::lp($this->offerHash) . Bytes::lp($this->sPub)
            . Bytes::lp($this->xPub) . Bytes::lp($this->installationId) . Bytes::lp($this->home)
            . Bytes::lp($this->siteurl) . Bytes::u32($this->multisite ? 1 : 0)
            . Bytes::lp($this->adminLogin) . Bytes::u64($this->ts);
    }

    public static function decode(string $bytes): self
    {
        $r = new Reader($bytes);
        $r->expect(self::TYPE);
        $p = new self();
        $p->offerHash = $r->lpExact(32);
        $p->sPub = $r->lpExact(32);
        $p->xPub = $r->lpExact(32);
        $p->installationId = $r->lp(36);
        $p->home = $r->lp(2048);
        $p->siteurl = $r->lp(2048);
        $ms = $r->u32();
        if ($ms !== 0 && $ms !== 1) {
            throw new ProtocolException('pair: multisite must be 0 or 1');
        }
        $p->multisite = $ms === 1;
        $p->adminLogin = $r->lp(60);
        $p->ts = $r->u64();
        $r->end();
        $p->validate();
        return $p;
    }

    /** HMAC-SHA-256 with the normalised pairing code as key. */
    public function proof(string $code): string
    {
        return Crypto::hmac(PairingCode::normalize($code), $this->encode());
    }

    public function verifyProof(string $proof, string $code): bool
    {
        return strlen($proof) === 32 && Crypto::equals($this->proof($code), $proof);
    }

    public function sign(string $skS): string
    {
        return Crypto::sign($this->encode(), $skS);
    }

    public function verify(string $sigS): bool
    {
        return Crypto::verify($sigS, $this->encode(), $this->sPub);
    }

    private function validate(): void
    {
        Text::len($this->offerHash, 32, 'offer hash');
        Text::len($this->sPub, 32, 'S_pub');
        Text::len($this->xPub, 32, 'X_pub');
        Text::uuid($this->installationId, 'installation_id');
        // home/siteurl are raw option values: any bytes WordPress stored, bounded.
        if (strlen($this->home) < 1 || strlen($this->home) > 2048 || strlen($this->siteurl) < 1 || strlen($this->siteurl) > 2048) {
            throw new ProtocolException('pair: home/siteurl length');
        }
        Text::check($this->adminLogin, 1, 60, 'admin_login');
        Text::uint($this->ts, PHP_INT_MAX, 'ts');
    }
}
