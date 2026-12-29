<?php

// Removes everything the connector stored: keys, state, files, options, its table.

defined('WP_UNINSTALL_PLUGIN') || exit;

require_once __DIR__ . '/src/autoload.php';

if (!Platform\X5f273c5d8f\Connector\Config::load(__DIR__ . '/site-connector.php')) {
    return;
}
if (!extension_loaded('sodium') && is_file(ABSPATH . WPINC . '/sodium_compat/autoload.php')) {
    require_once ABSPATH . WPINC . '/sodium_compat/autoload.php';
}
// SLICE-3B: restore leftovers first (the wipe below removes the records that name them). Old tables of a restore go
// after 24 h, replaced files after 7 days; after a failed undo everything stays for a person (logged).
$restoreLeftovers = Platform\X5f273c5d8f\Connector\Jobs::uninstallCleanup(time());
// Slice 10: every session opened from the panel ends (also inside unpair); the accounts' consent and the local log go below.
Platform\X5f273c5d8f\Connector\LoginSessions::endAll('uninstalled');
Platform\X5f273c5d8f\Connector\Pairing::unpair();
Platform\X5f273c5d8f\Connector\GuardControl::uninstall();
wp_clear_scheduled_hook(Platform\X5f273c5d8f\Connector\Config::key('tick'));
wp_clear_scheduled_hook(Platform\X5f273c5d8f\Connector\Config::key('housekeep'));
foreach (['state', 'pairing', 'keys', 'db_version', 'guard', 'guard_sync', 'rescue', 'profile', 'profile_last', 'login', 'login_fail', 'login_live',
             'login_clock', 'core_major', 'core_major_handback', 'contact', 'offers', 'release'] as $suffix) {
    delete_option(Platform\X5f273c5d8f\Connector\Config::key($suffix));
}
global $wpdb;
$wpdb->query('DROP TABLE IF EXISTS ' . Platform\X5f273c5d8f\Connector\WpStore::table());
$wpdb->query('DROP TABLE IF EXISTS ' . Platform\X5f273c5d8f\Connector\WpStore::grantTable());
delete_metadata('user', 0, Platform\X5f273c5d8f\Connector\LoginPolicy::metaKey(), '', true);
delete_metadata('user', 0, Platform\X5f273c5d8f\Connector\LoginSessions::markerKey(), '', true);
// job tables and (slice 10) the panel login log
foreach (array_merge(Platform\X5f273c5d8f\Connector\JobStore::tables(), [Platform\X5f273c5d8f\Connector\LoginStore::table()]) as $jobTable) {
    $wpdb->query('DROP TABLE IF EXISTS ' . $jobTable);
}
