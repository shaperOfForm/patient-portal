<?php
declare(strict_types=1);

ini_set('display_errors', '0');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
ini_set('session.use_strict_mode', '1');
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off']);
$sessionDirectory = (getenv('PORTAL_DATA_DIR') ?: dirname(__DIR__) . '/storage') . '/sessions';
if (!is_dir($sessionDirectory) && !mkdir($sessionDirectory, 0700, true) && !is_dir($sessionDirectory)) {
    http_response_code(500);
    exit('The portal could not create its session directory.');
}
session_save_path($sessionDirectory);
if (!session_start()) {
    http_response_code(500);
    exit('The portal could not start a session.');
}
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));

function escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function redirect(string $page = ''): never
{
    header('Location: /' . ($page === '' ? '' : '?page=' . rawurlencode($page)), true, 303);
    exit;
}

function input(string $field, bool $required = true, bool $trim = true): string
{
    $value = $_POST[$field] ?? '';
    if (!is_string($value) || strlen($value) > 512 || !mb_check_encoding($value, 'UTF-8') || str_contains($value, chr(0))) {
        throw new DomainException('One of the submitted fields is invalid.');
    }
    $value = $trim ? trim($value) : $value;
    if ($required && $value === '') {
        throw new DomainException('Complete all required fields.');
    }
    return $value;
}

function fields(array $definition): array
{
    $data = [];
    foreach ($definition as $field => $spec) {
        $data[$field] = input($field, $spec[2] ?? true);
    }
    return $data;
}

function newPassword(string $password, string $confirmation): string
{
    if ($password !== $confirmation || mb_strlen($password) < 12) {
        throw new DomainException('Enter matching passwords with at least 12 characters.');
    }
    return password_hash($password, PASSWORD_ARGON2ID);
}

function startForm(string $label = '', array $hidden = []): void
{
    echo '<form method="post" aria-label="' . escape($label) . '">';
    foreach (['csrf' => $_SESSION['csrf']] + $hidden as $name => $value) {
        echo '<input type="hidden" name="' . escape($name) . '" value="' . escape($value) . '">';
    }
}

function showFields(array $definition, array $values = []): void
{
    foreach ($definition as $field => [$label, $type]) {
        $required = $definition[$field][2] ?? true;
        $autocomplete = $type === 'password'
            ? ($field === 'password' || $field === 'currentPassword' ? 'current-password' : 'new-password')
            : 'off';
        echo '<label>' . escape($label) . '<input name="' . escape($field) . '" type="' . escape($type)
            . '" value="' . escape($values[$field] ?? '') . '" autocomplete="' . $autocomplete . '"'
            . ($required ? ' required' : '') . '></label>';
    }
}

$profileFields = [
    'fname' => ['First name', 'text'], 'lname' => ['Last name', 'text'],
    'dob' => ['Date of birth', 'date'], 'gender' => ['Gender', 'text'],
    'address1' => ['Street address', 'text'], 'address2' => ['Apartment or unit', 'text', false],
    'city_town' => ['City or town', 'text'], 'state' => ['State', 'text'],
    'zip' => ['ZIP code', 'text'], 'phone' => ['Phone', 'tel'],
];
$emailField = ['email' => ['Email', 'email']];
$loginFields = $emailField + ['password' => ['Password', 'password']];
$newPasswordFields = ['newPassword' => ['New password', 'password'], 'confirmNewPassword' => ['Confirm new password', 'password']];
$sections = [
    'profile' => ['Profile', $profileFields],
    'contact' => ['Emergency contact', [
        'fname' => ['First name', 'text'], 'lname' => ['Last name', 'text'],
        'relationship' => ['Relationship', 'text'], 'phone' => ['Phone', 'tel'],
    ]],
    'insurance' => ['Insurance', [
        'policy_name' => ['Carrier name', 'text'], 'policy_id' => ['Policy ID', 'text'], 'group_id' => ['Group ID', 'text'],
    ]],
    'medical' => ['Medical history', ['condition' => ['Condition', 'text']]],
    'family' => ['Family medical history', ['condition' => ['Condition', 'text']]],
    'medication' => ['Current medications', ['medication' => ['Medication', 'text']]],
    'password' => ['Change password', ['currentPassword' => ['Current password', 'password']] + $newPasswordFields],
];
$listPages = ['insurance', 'medical', 'family', 'medication'];

function validateProfile(array $profile): void
{
    $date = DateTimeImmutable::createFromFormat('!Y-m-d', $profile['dob']);
    if (!$date || $date->format('Y-m-d') !== $profile['dob'] || $date > new DateTimeImmutable('today')) {
        throw new DomainException('Enter a valid date of birth.');
    }
    if (!preg_match('/^\d{5}(?:-\d{4})?$/D', $profile['zip'])) {
        throw new DomainException('Enter a valid ZIP code.');
    }
}

$id = $_SESSION['account_id'] ?? null;
$page = $_GET['page'] ?? ($id ? 'profile' : 'login');
if (!is_string($page) || !in_array($page, [...array_keys($sections), 'login', 'register', 'logout'], true)) {
    http_response_code(404);
    exit('Page unavailable.');
}
if (!$id && !in_array($page, ['login', 'register'], true)) {
    redirect('login');
}
if ($id && in_array($page, ['login', 'register'], true)) {
    redirect('profile');
}
$error = '';
$notice = $_SESSION['notice'] ?? '';
unset($_SESSION['notice']);
$values = [];
try {
    require __DIR__ . '/../portal_storage.php';
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        try {
            if (!hash_equals($_SESSION['csrf'], input('csrf', false))) {
                http_response_code(403);
                throw new DomainException('The form expired. Reload the page and try again.');
            }

            switch ($page) {
                case 'login':
                    $query = $db->prepare('SELECT id, password_hash FROM accounts WHERE email_lookup = ?');
                    $query->execute([emailLookup(input('email'))]);
                    $account = $query->fetch(PDO::FETCH_ASSOC);
                    $valid = password_verify(input('password', true, false), $account['password_hash']
                        ?? '$argon2id$v=19$m=65536,t=4,p=1$TlV0d3hSdlJaVTFyZlJQcA$L3aRSGC+l9ftJqdq7ZmFiL8x1kxxpOgofbKpgekB2L4');
                    if (!$account || !$valid) {
                        throw new DomainException('The email or password is incorrect.');
                    }
                    session_regenerate_id(true);
                    $_SESSION = ['account_id' => (int) $account['id'], 'csrf' => bin2hex(random_bytes(32))];
                    redirect('profile');

                case 'register':
                    $email = input('email');
                    $profile = fields($profileFields);
                    $values = ['email' => $email] + $profile;
                    validateProfile($profile);
                    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                        throw new DomainException('Enter a valid email address.');
                    }
                    $hash = newPassword(input('newPassword', true, false), input('confirmNewPassword', true, false));
                    writeTransaction(function () use ($db, $email, $profile, $hash): void {
                        $query = $db->prepare('INSERT INTO accounts (email_lookup, password_hash) VALUES (?, ?)
                            ON CONFLICT (email_lookup) DO NOTHING');
                        $query->execute([emailLookup($email), $hash]);
                        if ($query->rowCount() !== 1) {
                            throw new DomainException('An account already uses that email address.');
                        }
                        saveRecord((int) $db->lastInsertId(), 'profile', ['email' => $email] + $profile);
                    });
                    $_SESSION['notice'] = 'Account created. Sign in to continue.';
                    redirect('login');

                case 'logout':
                    $_SESSION = [];
                    session_regenerate_id(true);
                    redirect('login');

                case 'password':
                    $current = input('currentPassword', true, false);
                    $hash = newPassword(input('newPassword', true, false), input('confirmNewPassword', true, false));
                    writeTransaction(function () use ($db, $id, $current, $hash): void {
                        $query = $db->prepare('SELECT password_hash FROM accounts WHERE id = ?');
                        $query->execute([$id]);
                        if (!password_verify($current, (string) $query->fetchColumn())) {
                            throw new DomainException('The current password is incorrect.');
                        }
                        $db->prepare('UPDATE accounts SET password_hash = ? WHERE id = ?')->execute([$hash, $id]);
                    });
                    session_regenerate_id(true);
                    $_SESSION['csrf'] = bin2hex(random_bytes(32));
                    break;

                case 'profile':
                    $profile = fields($profileFields);
                    validateProfile($profile);
                    writeTransaction(function () use ($id, $profile): void {
                        $existing = record($id, 'profile');
                        saveRecord($id, 'profile', ['email' => $existing['email']] + $profile);
                    });
                    break;

                case 'contact':
                    saveRecord($id, 'contact', fields($sections[$page][1]));
                    break;

                default:
                    $remove = input('remove', false);
                    $entry = $remove === '' ? fields($sections[$page][1]) : [];
                    writeTransaction(function () use ($id, $page, $remove, $entry): void {
                        $existing = record($id, $page);
                        if ($remove !== '') {
                            unset($existing[$remove]);
                        } else {
                            foreach ($existing as $saved) {
                                if ($saved === $entry || ($page === 'insurance' && $saved['policy_id'] === $entry['policy_id'])) {
                                    throw new DomainException('That entry is already saved.');
                                }
                            }
                            $existing[bin2hex(random_bytes(16))] = $entry;
                        }
                        saveRecord($id, $page, $existing);
                    });
                    break;
            }
            $_SESSION['notice'] = $page === 'password' ? 'Password changed.' : 'Changes saved.';
            redirect($page);
        } catch (DomainException $invalid) {
            if (http_response_code() !== 403) {
                http_response_code(422);
            }
            $error = $invalid->getMessage();
        }
    }
    if ($page === 'logout') {
        http_response_code(405);
        header('Allow: POST');
        exit('Use the sign-out button.');
    }
    $saved = $id && $page !== 'password' ? record($id, $page) : [];
} catch (Throwable $failure) {
    error_log('Portal error: ' . get_class($failure) . ' in ' . basename($failure->getFile()) . ':' . $failure->getLine());
    http_response_code(500);
    exit('The portal could not complete the request. Check the local server log.');
}

$title = match ($page) {
    'login' => 'Sign in', 'register' => 'Create an account',
    default => $sections[$page][0],
};
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= escape($title) ?> | Patient portal</title>
<link rel="stylesheet" href="/portal.css">
</head>
<body>
<header><div class="bar"><a href="/">Patient portal</a>
<?php if ($id): ?>
<form action="/?page=logout" method="post">
<input type="hidden" name="csrf" value="<?= escape($_SESSION['csrf']) ?>">
<button class="secondary">Sign out</button>
</form>
<?php endif; ?>
</div></header>
<div class="layout">
<?php if ($id): ?>
<nav aria-label="Patient portal">
<?php foreach ($sections as $name => [$label]): ?>
<a href="/?page=<?= escape($name) ?>" <?= $page === $name ? 'aria-current="page"' : '' ?>><?= escape($label) ?></a>
<?php endforeach; ?>
</nav>
<?php endif; ?>
<main>
<h1><?= escape($title) ?></h1>
<?php if ($error !== ''): ?><p class="error" role="alert"><?= escape($error) ?></p><?php endif; ?>
<?php if ($notice !== ''): ?><p class="notice" role="status"><?= escape($notice) ?></p><?php endif; ?>
<?php
if ($page === 'login') {
    startForm('Sign in');
    showFields($loginFields);
    echo '<button>Sign in</button></form><p><a href="/?page=register">Create an account</a></p>';
} elseif ($page === 'register') {
    startForm('Register');
    showFields($emailField + $profileFields + $newPasswordFields, $values);
    echo '<button>Create account</button></form><p><a href="/?page=login">Back to sign in</a></p>';
} elseif (in_array($page, $listPages, true)) {
    if ($saved === []) {
        echo '<p>No entries saved.</p>';
    } else {
        echo '<ul class="records">';
        foreach ($saved as $entryId => $entry) {
            echo '<li><dl>';
            foreach ($sections[$page][1] as $field => [$label]) {
                echo '<dt>' . escape($label) . '</dt><dd>' . escape($entry[$field]) . '</dd>';
            }
            echo '</dl>';
            startForm('Remove ' . reset($entry), ['remove' => $entryId]);
            echo '<button class="secondary">Remove</button></form></li>';
        }
        echo '</ul>';
    }
    startForm('Add entry');
    showFields($sections[$page][1]);
    echo '<button>Add entry</button></form>';
} else {
    if ($page === 'profile') {
        echo '<p>Email <strong>' . escape($saved['email']) . '</strong></p>';
    }
    startForm($title);
    showFields($sections[$page][1], $saved);
    echo '<button>Save changes</button></form>';
}
?>
</main>
</div>
</body>
</html>


