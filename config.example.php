<?php
declare(strict_types=1);

return [
    // Wajib: ganti dengan 64 karakter heksadesimal acak sebelum dipakai.
    // Contoh pembuat: php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"
    'secret' => 'GANTI_DENGAN_64_KARAKTER_HEX_ACAK',

    // Jangan dimatikan pada hosting yang dapat diakses publik.
    'require_verify' => true,

    // Opsional tetapi disarankan untuk instance publik.
    'access_key' => '',
];
