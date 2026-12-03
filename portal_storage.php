<?php
declare(strict_types=1);

$directory = getenv('PORTAL_DATA_DIR') ?: __DIR__ . '/storage';
if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
    throw new RuntimeException('Cannot create the portal data directory.');
}

$keyFile = fopen($directory . '/portal.key', 'c+b');
if ($keyFile === false || !flock($keyFile, LOCK_EX)) {
    throw new RuntimeException('Cannot lock the portal key.');
}
try {
    $key = stream_get_contents($keyFile);
    if ($key === '' && !is_file($directory . '/portal.sqlite')) {
        $key = random_bytes(32);
        if (fwrite($keyFile, $key) !== 32 || !fflush($keyFile)) {
            throw new RuntimeException('Cannot save the portal key.');
        }
        chmod($directory . '/portal.key', 0600);
    }
    if (!is_string($key) || strlen($key) !== 32) {
        throw new RuntimeException('Restore the original portal key.');
    }
} finally {
    fclose($keyFile);
}

$db = new PDO('sqlite:' . $directory . '/portal.sqlite');
$db->exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000');
$db->exec('CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY, email_lookup TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    section TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (account_id, section)
)');

function emailLookup(string $email): string
{
    global $key;
    return hash_hmac('sha256', strtolower($email), hash_hkdf('sha256', $key, 32, 'email lookup'));
}

function record(int $id, string $section): array
{
    global $db, $key;
    $query = $db->prepare('SELECT payload FROM records WHERE account_id = ? AND section = ?');
    $query->execute([$id, $section]);
    $value = $query->fetchColumn();
    if ($value === false) {
        return [];
    }

    $bytes = base64_decode($value, true);
    if ($bytes === false || strlen($bytes) <= 28) {
        throw new RuntimeException('Invalid patient record.');
    }
    $json = openssl_decrypt(substr($bytes, 28), 'aes-256-gcm', $key, OPENSSL_RAW_DATA,
        substr($bytes, 0, 12), substr($bytes, 12, 16), "$id/$section");
    if ($json === false) {
        throw new RuntimeException('Patient record could not be authenticated.');
    }
    return json_decode($json, true, 512, JSON_THROW_ON_ERROR);
}

function saveRecord(int $id, string $section, array $data): void
{
    global $db, $key;
    $nonce = random_bytes(12);
    $encrypted = openssl_encrypt(json_encode($data, JSON_THROW_ON_ERROR), 'aes-256-gcm',
        $key, OPENSSL_RAW_DATA, $nonce, $tag, "$id/$section");
    if ($encrypted === false) {
        throw new RuntimeException('Patient record encryption failed.');
    }
    $query = $db->prepare('INSERT INTO records (account_id, section, payload) VALUES (?, ?, ?)
        ON CONFLICT (account_id, section) DO UPDATE SET payload = excluded.payload');
    $query->execute([$id, $section, base64_encode($nonce . $tag . $encrypted)]);
}

function writeTransaction(callable $change): void
{
    global $db;
    $db->exec('BEGIN IMMEDIATE');
    try {
        $change();
        $db->exec('COMMIT');
    } catch (Throwable $error) {
        $db->exec('ROLLBACK');
        throw $error;
    }
}

