<?php
declare(strict_types=1);

// Muat konfigurasi rahasia lokal. File ini sengaja tidak berisi secret.
$localConfig = __DIR__ . '/config.local.php';
if (!is_file($localConfig)) {
    return [];
}

$settings = require $localConfig;
return is_array($settings) ? $settings : [];
