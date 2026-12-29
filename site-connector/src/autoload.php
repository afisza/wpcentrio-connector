<?php

declare(strict_types=1);

// The build (tools/build-connector.php) rewrites both namespace prefixes below
// to a build-specific namespace, so two builds on one site cannot clash.
defined('ABSPATH') || exit;

spl_autoload_register(static function (string $class): void {
    static $map = null;
    if ($map === null) {
        $base = dirname(__DIR__);
        $map = [
            'Platform\\X5f273c5d8f\\Connector\\' => $base . '/src/',
            'Platform\\X5f273c5d8f\\Protocol\\' => $base . '/lib/protocol/',
        ];
    }
    foreach ($map as $prefix => $dir) {
        if (strncmp($class, $prefix, strlen($prefix)) === 0) {
            $file = $dir . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
            if (is_file($file)) {
                require $file;
            }
            return;
        }
    }
});
