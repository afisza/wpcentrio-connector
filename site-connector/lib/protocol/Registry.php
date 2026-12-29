<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * protocol/registry.json: op_kind -> class (and per-class limits).
 * digest() = hex SHA-256 of the canonical JSON of the whole document.
 */
final class Registry
{
    public const CLASSES = ['R0', 'R1', 'R2', 'R3', 'R4'];
    public const FORMAT = 'platform-registry/1';

    /** @var \stdClass */
    private $doc;
    private string $canonical;
    /** @var array<string,string> */
    private array $kinds = [];
    /** @var array<string,int|null> */
    private array $perHour = [];

    private function __construct(\stdClass $doc)
    {
        if (!isset($doc->format) || $doc->format !== self::FORMAT) {
            throw new ProtocolException('registry: unknown format');
        }
        if (!isset($doc->kinds) || !($doc->kinds instanceof \stdClass)) {
            throw new ProtocolException('registry: kinds missing');
        }
        if (!isset($doc->classes) || !($doc->classes instanceof \stdClass)) {
            throw new ProtocolException('registry: classes missing');
        }
        foreach (get_object_vars($doc->classes) as $class => $def) {
            if (!in_array($class, self::CLASSES, true) || !($def instanceof \stdClass)) {
                throw new ProtocolException('registry: bad class entry');
            }
            $limit = property_exists($def, 'max_per_hour') ? $def->max_per_hour : null;
            if ($limit !== null && (!is_int($limit) || $limit < 1)) {
                throw new ProtocolException('registry: bad max_per_hour');
            }
            $this->perHour[$class] = $limit;
        }
        foreach (get_object_vars($doc->kinds) as $kind => $def) {
            $kind = (string) $kind;
            if (!self::isOpKind($kind) || !($def instanceof \stdClass) || !isset($def->class)
                || !in_array($def->class, self::CLASSES, true) || !array_key_exists($def->class, $this->perHour)) {
                throw new ProtocolException('registry: bad kind entry ' . $kind);
            }
            $this->kinds[$kind] = $def->class;
        }
        $this->doc = $doc;
        $this->canonical = Json::canonical($doc);
    }

    public static function fromFile(string $path): self
    {
        $json = @file_get_contents($path);
        if (!is_string($json)) {
            throw new ProtocolException('registry: cannot read ' . $path);
        }
        return self::fromJson($json);
    }

    public static function fromJson(string $json): self
    {
        $doc = Json::decode($json);
        if (!($doc instanceof \stdClass)) {
            throw new ProtocolException('registry: top level must be an object');
        }
        return new self($doc);
    }

    /** Hex SHA-256 (lower case, 64 chars) of the canonical JSON. */
    public function digest(): string
    {
        return hash('sha256', $this->canonical);
    }

    public function canonicalJson(): string
    {
        return $this->canonical;
    }

    public function classOf(string $opKind): ?string
    {
        return $this->kinds[$opKind] ?? null;
    }

    /** Hourly limit per site for a class, or null when the registry sets none. */
    public function maxPerHour(string $class): ?int
    {
        return $this->perHour[$class] ?? null;
    }

    /** @return array<string,string> op_kind => class */
    public function kinds(): array
    {
        return $this->kinds;
    }

    /** op_kind syntax: module.action or a single word, lower-case ASCII. */
    public static function isOpKind(string $s): bool
    {
        return strlen($s) <= 64 && preg_match('/\A[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)?\z/', $s) === 1;
    }
}
