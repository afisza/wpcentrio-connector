<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Any violation of the wire format or of a field rule. Decoders never return
 * partially valid objects: they throw this instead.
 */
final class ProtocolException extends \RuntimeException
{
}
