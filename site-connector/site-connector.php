<?php
/**
 * Plugin Name:       WPCentrio Connector
 * Description:       Connects this site to the panel. Every command is signed and checked locally; plugin and theme updates need an approved plan and come with a verified snapshot, a rollback grant and a local guard. Encrypted incremental backups and full restore run in short ticks; a restore that fails while swapping is undone automatically. Login to wp-admin from the panel exists only when enabled here, for accounts whose owners enabled it.
 * Version:           0.12.0
 * Requires at least: 6.4
 * Requires PHP:      7.4
 * Update URI:        https://github.com/afisza/wpcentrio-connector
 * Text Domain:       site-connector
 * Domain Path:       /languages
 * License:           Proprietary
 */

defined('ABSPATH') || exit;

require_once __DIR__ . '/src/autoload.php';

Platform\X5f273c5d8f\Connector\Plugin::boot(__FILE__);
