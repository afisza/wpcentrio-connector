<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * OFFER = LP("NWP-OFFER/1") || LP(site_id) || LP(org_id) || LP(org_name) || LP(host)
 *         || LP(approver_email) || LP(challenge 32B) || U32(generation_a) || U32(generation_b)
 *         || U64(iat) || U64(exp <= iat+600)
 * sigA over OFFER ; sigB over OFFER || LP(sigA)
 *
 * D56 (one connection key): code_proof = HMAC-SHA256(normalised code, LP("NWP-OFFER-CODE/1") || LP(OFFER)) travels next to
 * the signatures and shows the site that the panel holds the key its administrator copied from wp-admin.
 */
final class Offer
{
    use DualSigned;

    public const TYPE = 'NWP-OFFER/1';
    public const MAX_TTL = 600;
    public const CODE_PROOF_TYPE = 'NWP-OFFER-CODE/1';

    public string $siteId = '';
    public string $orgId = '';
    public string $orgName = '';
    public string $host = '';
    public string $approverEmail = '';
    public string $challenge = '';
    public int $generationA = 0;
    public int $generationB = 0;
    public int $iat = 0;
    public int $exp = 0;

    /** @param array<string,mixed> $f keyed by property name */
    public static function fromArray(array $f): self
    {
        $o = new self();
        foreach (['siteId', 'orgId', 'orgName', 'host', 'approverEmail', 'challenge'] as $k) {
            if (!isset($f[$k]) || !is_string($f[$k])) {
                throw new ProtocolException('offer: missing ' . $k);
            }
            $o->$k = $f[$k];
        }
        foreach (['generationA', 'generationB', 'iat', 'exp'] as $k) {
            if (!isset($f[$k]) || !is_int($f[$k])) {
                throw new ProtocolException('offer: missing ' . $k);
            }
            $o->$k = $f[$k];
        }
        $o->validate();
        return $o;
    }

    public function encode(): string
    {
        $this->validate();
        return Bytes::lp(self::TYPE) . Bytes::lp($this->siteId) . Bytes::lp($this->orgId)
            . Bytes::lp($this->orgName) . Bytes::lp($this->host) . Bytes::lp($this->approverEmail)
            . Bytes::lp($this->challenge) . Bytes::u32($this->generationA) . Bytes::u32($this->generationB)
            . Bytes::u64($this->iat) . Bytes::u64($this->exp);
    }

    public static function decode(string $bytes): self
    {
        $r = new Reader($bytes);
        $r->expect(self::TYPE);
        $o = new self();
        $o->siteId = $r->lp(36);
        $o->orgId = $r->lp(36);
        $o->orgName = $r->lp(200);
        $o->host = $r->lp(261);
        $o->approverEmail = $r->lp(254);
        $o->challenge = $r->lpExact(32);
        $o->generationA = $r->u32();
        $o->generationB = $r->u32();
        $o->iat = $r->u64();
        $o->exp = $r->u64();
        $r->end();
        $o->validate();
        return $o;
    }

    /** Fingerprint shown in wp-admin and the panel: first 16 hex of SHA-256(OFFER), groups of 4. */
    public function fingerprint(): string
    {
        return implode(' ', str_split(substr(bin2hex($this->hash()), 0, 16), 4));
    }

    /** Proof (32 bytes) that the sender of this offer knows the site's connection key (D56). */
    public function codeProof(string $code): string
    {
        return Crypto::hmac(PairingCode::normalize($code), Bytes::lp(self::CODE_PROOF_TYPE) . Bytes::lp($this->encode()));
    }

    public function verifyCodeProof(string $proof, string $code): bool
    {
        return strlen($proof) === 32 && Crypto::equals($this->codeProof($code), $proof);
    }

    private function validate(): void
    {
        Text::uuid($this->siteId, 'site_id');
        Text::uuid($this->orgId, 'org_id');
        Text::check($this->orgName, 1, 200, 'org_name');
        Text::host($this->host);
        Text::check($this->approverEmail, 3, 254, 'approver_email');
        if (preg_match('/\A[^@\s]+@[^@\s]+\z/', $this->approverEmail) !== 1) {
            throw new ProtocolException('approver_email: not an address');
        }
        Text::len($this->challenge, 32, 'challenge');
        if ($this->generationA < 1 || $this->generationB < 1) {
            throw new ProtocolException('offer: generations must be >= 1');
        }
        Text::uint($this->generationA, Bytes::U32_MAX, 'generation_a');
        Text::uint($this->generationB, Bytes::U32_MAX, 'generation_b');
        Text::uint($this->iat, PHP_INT_MAX, 'iat');
        if ($this->exp <= $this->iat || $this->exp > $this->iat + self::MAX_TTL) {
            throw new ProtocolException('offer: exp must be within (iat, iat+600]');
        }
    }
}
