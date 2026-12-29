<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * The current registry (protocol/registry.json, release 2026.12-d85 = registry 1.8) together with the older ones that are
 * still supported (protocol/registry-1.4.json … registry-1.7.json, each kept byte-identical). SLICE-5-INTERFACES §1,
 * SLICE-12-INTERFACES §1.1, digest rule (backward compatible):
 *
 *   M carries the digest of the OLDEST supported registry that contains the op_kind — registry-1.4 for every kind of
 *   CONTRACT 1.4, registry-1.5 for db.cleanup / db.cleanup_undo, registry-1.6 for core.auto_update_set, registry-1.7 for
 *   comment.moderate, config.set and user.manage (SLICE-15), the current registry only for kinds that are new in it (D85: translation.update). So connectors that compiled only 1.4 (0.5.x) or 1.4 + 1.5 (0.6.0 … 0.8.4) keep accepting every
 *   command they know.
 *
 * A connector that compiled several accepts M's digest when it is the current one, or an older one and the op_kind exists
 * there with the same class (accepts()). Classes and hourly limits come from the current registry.
 */
final class Registries
{
    /** The oldest supported registry (CONTRACT 1.4); kept for callers of slice 5. */
    public const PREVIOUS_FILE = 'registry-1.4.json';

    /** Every supported older registry next to registry.json, oldest first. */
    public const PREVIOUS_FILES = ['registry-1.4.json', 'registry-1.5.json', 'registry-1.6.json', 'registry-1.7.json'];

    private Registry $current;
    /** @var list<Registry> oldest first, none equal to the current one */
    private array $older = [];

    /**
     * @param Registry|list<Registry>|null $previous the older registries, oldest first (one Registry = slice 5 callers)
     */
    public function __construct(Registry $current, $previous = null)
    {
        $list = $previous === null ? [] : (is_array($previous) ? $previous : [$previous]);
        $seen = [$current->digest() => true];
        foreach ($list as $prev) {
            if (!$prev instanceof Registry) {
                throw new ProtocolException('registries: an older registry must be a Registry');
            }
            foreach ($prev->kinds() as $kind => $class) {
                if ($current->classOf($kind) !== $class) {
                    throw new ProtocolException('registries: ' . $kind . ' changed its class between the registries');
                }
            }
            if (isset($seen[$prev->digest()])) {
                continue;
            }
            $seen[$prev->digest()] = true;
            $this->older[] = $prev;
        }
        $this->current = $current;
    }

    /** protocol/registry.json and (when present) every file of PREVIOUS_FILES of a directory. */
    public static function load(string $dir): self
    {
        $dir = rtrim($dir, '/');
        $older = [];
        foreach (self::PREVIOUS_FILES as $f) {
            if (is_file($dir . '/' . $f)) {
                $older[] = Registry::fromFile($dir . '/' . $f);
            }
        }
        return new self(Registry::fromFile($dir . '/registry.json'), $older);
    }

    /**
     * @param string|list<string>|null $previousJson the older registries' JSON, oldest first
     */
    public static function fromJson(string $currentJson, $previousJson = null): self
    {
        $list = $previousJson === null ? [] : (is_array($previousJson) ? $previousJson : [$previousJson]);
        $older = [];
        foreach ($list as $json) {
            $older[] = Registry::fromJson((string) $json);
        }
        return new self(Registry::fromJson($currentJson), $older);
    }

    public function current(): Registry
    {
        return $this->current;
    }

    /** The oldest supported registry (CONTRACT 1.4 kinds), or null when only the current one is known. */
    public function previous(): ?Registry
    {
        return $this->older[0] ?? null;
    }

    /** Every supported older registry, oldest first. @return list<Registry> */
    public function older(): array
    {
        return $this->older;
    }

    /** The registry M must carry for an op_kind: the oldest supported one that contains it. */
    public function forKind(string $kind): Registry
    {
        foreach ($this->older as $r) {
            if ($r->classOf($kind) !== null) {
                return $r;
            }
        }
        if ($this->current->classOf($kind) === null) {
            throw new ProtocolException('registries: unknown op_kind ' . $kind);
        }
        return $this->current;
    }

    /** Digest M must carry for an op_kind (the oldest supported registry that contains it). */
    public function digestFor(string $kind): string
    {
        return $this->forKind($kind)->digest();
    }

    public function classOf(string $kind): ?string
    {
        return $this->current->classOf($kind);
    }

    public function maxPerHour(string $class): ?int
    {
        return $this->current->maxPerHour($class);
    }

    /** Check 13: is $digest (raw 32 bytes or 64 hex) acceptable for this kind and class? */
    public function accepts(string $digest, string $kind, string $class): bool
    {
        $hex = strlen($digest) === 32 ? bin2hex($digest) : strtolower($digest);
        if (hash_equals($this->current->digest(), $hex)) {
            return $this->current->classOf($kind) === $class;
        }
        foreach ($this->older as $r) {
            if (hash_equals($r->digest(), $hex)) {
                return $r->classOf($kind) === $class;
            }
        }
        return false;
    }

    /** Every supported digest, current first, then the older ones oldest first. @return string[] */
    public function digests(): array
    {
        $out = [$this->current->digest()];
        foreach ($this->older as $r) {
            $out[] = $r->digest();
        }
        return $out;
    }
}
