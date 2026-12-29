<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Connection key (D56): the one string a person copies from wp-admin and pastes into the panel,
 *
 *   <home url>#XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
 *
 * the raw `home` address of the site, '#', and the one-time PairingCode (120 bits). parse() tolerates what a copy through
 * a mail or a chat does to it: white space and line breaks anywhere, quotes around it, missing or typographic dashes, lower
 * case, a missing scheme. A text with the code only is valid too (url === ''): the panel then asks for the address.
 */
final class ConnectionKey
{
    public const MAX_TEXT = 4096;
    public const MAX_URL = 2048;

    /** Address as written in the key, with a scheme; '' when the text holds the code only. */
    public string $url;
    /** Normalised code (24 symbols). */
    public string $code;

    private function __construct(string $url, string $code)
    {
        $this->url = $url;
        $this->code = $code;
    }

    /** The key wp-admin shows. Throws when the address could not be read back. */
    public static function format(string $homeUrl, string $code): string
    {
        $url = trim($homeUrl);
        Host::normalize($url);
        if (strlen($url) > self::MAX_URL || strpos($url, '#') !== false) {
            throw new ProtocolException('connection key: address not usable');
        }
        return $url . '#' . PairingCode::format($code);
    }

    /** Throws ProtocolException on anything that is not a key (or a bare code). */
    public static function parse(string $text): self
    {
        if (strlen($text) > self::MAX_TEXT || preg_match('//u', $text) !== 1) {
            throw new ProtocolException('connection key: malformed');
        }
        // White space, zero-width characters and quotes go; typographic dashes become '-'.
        $t = (string) preg_replace('/[\s\x{00A0}\x{200B}-\x{200D}\x{2060}\x{FEFF}"\x{201C}-\x{201E}\x{00AB}\x{00BB}`<>]+/u', '', $text);
        $t = trim($t, "'");
        $pos = strrpos($t, '#');
        $url = $pos === false ? '' : substr($t, 0, $pos);
        $code = $pos === false ? $t : substr($t, $pos + 1);
        $code = PairingCode::normalize((string) preg_replace('/[\x{2010}-\x{2015}\x{2212}]/u', '-', $code));
        if ($url !== '') {
            if (preg_match('#\A[A-Za-z][A-Za-z0-9+.-]*://#', $url) !== 1) {
                $url = 'https://' . $url;
            }
            if (strlen($url) > self::MAX_URL || strpos($url, '#') !== false) {
                throw new ProtocolException('connection key: malformed address');
            }
            Host::normalize($url);
        }
        return new self($url, $code);
    }
}
