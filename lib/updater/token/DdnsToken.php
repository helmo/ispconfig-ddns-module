<?php

class DdnsToken
{
    /** @var app $_ispconfig */
    protected $_ispconfig;
    /** @var string[] $_allowed_zones */
    protected $_allowed_zones;
    /** @var string[] $_allowed_record_types */
    protected $_allowed_record_types;
    /** @var string[] $_limit_records */
    protected $_limit_records;

    function __construct(app $ispconfig, string $remote_ip, ?string $requestToken, DdnsResponseWriter $response_writer, ?string $requestZone = null)
    {
        global $conf;
        $this->_ispconfig = $ispconfig;
        if ($requestToken == null) {
            $response_writer->invalidOrMissingToken();
            exit;
        }

        //* Check if there are already wrong logins
        $request_ip = md5($remote_ip);
        $sql = "SELECT * FROM `attempts_login` WHERE `ip`= ? AND `login_time` > (NOW() - INTERVAL 1 MINUTE) LIMIT 1";
        $alreadyfailed = $this->_ispconfig->db->queryOneRecord($sql, $request_ip);
        $failed_times = is_array($alreadyfailed) ? intval($alreadyfailed['times'] ?? 0) : 0;
        if ($failed_times > 5) {
            $response_writer->tooManyLoginAttempts();
            exit;
        }

        $server_id = intval($conf['server_id'] ?? 0);
        $requestZone = $requestZone !== null ? strtolower(rtrim(trim($requestZone), '.')) : null;

        // Backward compatibility: existing installations store the 48-character token directly.
        $token = $this->_ispconfig->db->queryOneRecord(
            "SELECT * FROM ddns_token WHERE active = 'Y' AND token=? AND server_id=?",
            $requestToken,
            $server_id
        );

        // A zone hint is also checked against the token's allowed zones, not only for SQL narrowing.
        if ($token !== null && $requestZone !== null
            && !$this->zoneAllowed((string)($token['allowed_zones'] ?? ''), $requestZone)) {
            $token = null;
        }

        // Hashed tokens cannot be queried directly. Load only active server tokens for the requested zone.
        if ($token === null) {
            $sql = "SELECT * FROM ddns_token WHERE active = 'Y' AND server_id=?";
            $params = array($server_id);

            if ($requestZone !== null) {
                $zoneVariants = array($requestZone, $requestZone . '.');
                $zoneConditions = array();
                foreach ($zoneVariants as $zoneVariant) {
                    $zoneConditions[] = "CONCAT(',', REPLACE(allowed_zones, ' ', ''), ',') LIKE CONCAT('%,', ?, ',%')";
                    $params[] = $zoneVariant;
                }
                $sql .= ' AND (' . implode(' OR ', $zoneConditions) . ')';
            }

            $tokens = call_user_func_array(
                array($this->_ispconfig->db, 'queryAllRecords'),
                array_merge(array($sql), $params)
            );
            if (is_array($tokens)) {
                foreach ($tokens as $candidate) {
                    if ($requestZone !== null
                        && !$this->zoneAllowed((string)($candidate['allowed_zones'] ?? ''), $requestZone)) {
                        continue;
                    }
                    if (isset($candidate['token']) && $this->cryptcheck($requestToken, (string)$candidate['token'])) {
                        $token = $candidate;
                        break;
                    }
                }
            }
        }
        if ($token == null) {
            $this->_ispconfig->auth_log('Failed DDNS token authentication from ' . $remote_ip . ' at ' . date('Y-m-d H:i:s'));
            if ($failed_times === 0) {
                // Authentication failed the first time
                $sql = "INSERT INTO `attempts_login` (`ip`, `times`, `login_time`) VALUES (?, 1, NOW())";
                $this->_ispconfig->db->query($sql, $request_ip);
            } else {
                //* update times wrong
                $sql = "UPDATE `attempts_login` SET `times`=`times`+1, `login_time`=NOW() WHERE `ip` = ? AND `login_time` < NOW() ORDER BY `login_time` DESC LIMIT 1";
                $this->_ispconfig->db->query($sql, $request_ip);
            }

            $response_writer->invalidOrMissingToken();
            exit;
        } else {
            // Authentication successful, so attempts can be deleted
            $sql = "DELETE FROM `attempts_login` WHERE `ip`=?";
            $this->_ispconfig->db->query($sql, $request_ip);
            $this->_ispconfig->db->query("UPDATE ddns_token SET last_used_at = NOW() WHERE id = ?", intval($token['id']));

            $group_id = intval($token['sys_groupid']);
            $user_id = intval($token['sys_userid']);
            $user = null;
            if ($group_id !== 0) {
                $group = $this->_ispconfig->db->queryOneRecord("SELECT client_id FROM sys_group WHERE groupid = ?", $group_id);
                if (is_array($group)) {
                    $client_id = intval($group['client_id']);
                    $user = $this->_ispconfig->db->queryOneRecord("SELECT username, language FROM sys_user WHERE client_id = ? LIMIT 1", $client_id);
                }
            } else if ($user_id !== 0) {
                $user = $this->_ispconfig->db->queryOneRecord("SELECT username, language FROM sys_user WHERE userid = ?", $user_id);
            }

            $this->_ispconfig->auth_log('Successful DDNS token authentication for user \'' . $user['username'] . '\' with token ID ' . intval($token['id']) . ' from ' . $remote_ip . ' at ' . date('Y-m-d H:i:s'));
            if (is_array($user)) {
                $this->create_user_session($user);
            }
        }

        $this->_allowed_zones = array_values(array_filter(array_map('trim', explode(',', (string)$token['allowed_zones']))));
        $this->_allowed_record_types = array_values(array_filter(array_map('trim', explode(',', (string)$token['allowed_record_types']))));
        $this->_limit_records = array_values(array_filter(array_map('trim', explode(',', (string)$token['limit_records']))));
    }

    private function create_user_session(array $user)
    {
        $user = $this->_ispconfig->db->toLower($user);
        ini_set('session.use_cookies', '0');
        $_SESSION = array();
        $_SESSION['s']['user'] = array('username' => $user['username']);
        $_SESSION['s']['language'] = $this->_ispconfig->functions->check_language($user['language']);
    }

    public function getAllowedZones(): array
    {
        return $this->_allowed_zones;
    }

    public function getAllowedRecordTypes(): array
    {
        return $this->_allowed_record_types;
    }

    public function getLimitRecords(): array
    {
        return $this->_limit_records;
    }


    /**
     * Verify both legacy plaintext and hashed DDNS tokens.
     * Supports password_hash/password_verify, $1/$5/$6 crypt hashes,
     * Drupal 7 $S$ hashes, and legacy 32-character MD5 hashes.
     */
    private function cryptcheck(string $password, string $dbhash): bool
    {
        $password = stripslashes($password);
        $dbhash = stripslashes($dbhash);

        if ($dbhash === '') {
            return false;
        }

        // Exact match preserves compatibility with existing plaintext 48-character tokens.
        if (preg_match('/^[0-9a-f]{48}$/D', $dbhash) === 1) {
            return hash_equals($dbhash, $password);
        }

        // Modern PHP password hashes: bcrypt and argon2.
        if (in_array(substr($dbhash, 0, 4), ['$2y$', '$2b$', '$2a$', '$arg'], true)
            || substr($dbhash, 0, 3) === '$2$') {
            return password_verify($password, $dbhash);
        }

        if (substr($dbhash, 0, 3) === '$S$') {
            $calculated = _password_crypt('sha512', $password, $dbhash);
            return is_string($calculated) && hash_equals($dbhash, $calculated);
        }

        if (substr($dbhash, 0, 3) === '$1$'
            || substr($dbhash, 0, 3) === '$5$'
            || substr($dbhash, 0, 3) === '$6$'
            || strlen($dbhash) === 13) {
            $calculated = crypt($password, $dbhash);
            return is_string($calculated) && hash_equals($dbhash, $calculated);
        }

        if (strlen($dbhash) === 32) {
            return hash_equals($dbhash, md5($password));
        }

        return false;
    }

    private function zoneAllowed(string $allowedZones, string $requestZone): bool
    {
        $requestZone = strtolower(rtrim(trim($requestZone), '.'));

        foreach (array_filter(array_map('trim', explode(',', $allowedZones))) as $allowedZone) {
            $allowedZone = strtolower(rtrim(trim($allowedZone), '.'));
            if ($allowedZone !== '' && $allowedZone === $requestZone) {
                return true;
            }
        }

        return false;
    }
}
/**
 * COPY from Drupal 7.101
 *
 * Hash a password using a secure stretched hash.
 *
 * By using a salt and repeated hashing the password is "stretched". Its
 * security is increased because it becomes much more computationally costly
 * for an attacker to try to break the hash by brute-force computation of the
 * hashes of a large number of plain-text words or strings to find a match.
 *
 * @param $algo
 *   The string name of a hashing algorithm usable by hash(), like 'sha256'.
 * @param $password
 *   Plain-text password up to 512 bytes (128 to 512 UTF-8 characters) to hash.
 * @param $setting
 *   An existing hash or the output of _password_generate_salt().  Must be
 *   at least 12 characters (the settings and salt).
 *
 * @return
 *   A string containing the hashed password (and salt) or FALSE on failure.
 *   The return string will be truncated at DRUPAL_HASH_LENGTH characters max.
 */
if (!function_exists('_password_crypt')) {
function _password_crypt($algo, $password, $setting) {
    // Prevent DoS attacks by refusing to hash large passwords.
    if (strlen($password) > 512) {
        return FALSE;
    }
    // The first 12 characters of an existing hash are its setting string.
    $setting = substr($setting, 0, 12);

    if ($setting[0] != '$' || $setting[2] != '$') {
        return FALSE;
    }
    $count_log2 = _password_get_count_log2($setting);
    // Hashes may be imported from elsewhere, so we allow != DRUPAL_HASH_COUNT
    if ($count_log2 < DRUPAL_MIN_HASH_COUNT || $count_log2 > DRUPAL_MAX_HASH_COUNT) {
        return FALSE;
    }
    $salt = substr($setting, 4, 8);
    // Hashes must have an 8 character salt.
    if (strlen($salt) != 8) {
        return FALSE;
    }

    // Convert the base 2 logarithm into an integer.
    $count = 1 << $count_log2;

    // We rely on the hash() function being available in PHP 5.2+.
    $hash = hash($algo, $salt . $password, TRUE);
    do {
        $hash = hash($algo, $hash . $password, TRUE);
    } while (--$count);

    $len = strlen($hash);
    $output =  $setting . _password_base64_encode($hash, $len);
    // _password_base64_encode() of a 16 byte MD5 will always be 22 characters.
    // _password_base64_encode() of a 64 byte sha512 will always be 86 characters.
    $expected = 12 + ceil((8 * $len) / 6);
    return (strlen($output) == $expected) ? substr($output, 0, DRUPAL_HASH_LENGTH) : FALSE;
}
}

if (!function_exists('_password_get_count_log2')) {
/**
 * Parse the log2 iteration count from a stored hash or setting string.
 */
function _password_get_count_log2($setting) {
    $itoa64 = _password_itoa64();
    return strpos($itoa64, $setting[3]);
}
}

if (!function_exists('_password_itoa64')) {
/**
 * Returns a string for mapping an int to the corresponding base 64 character.
 */
function _password_itoa64() {
    return './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
}
}

if (!function_exists('_password_base64_encode')) {
/**
 * Encodes bytes into printable base 64 using the *nix standard from crypt().
 *
 * @param $input
 *   The string containing bytes to encode.
 * @param $count
 *   The number of characters (bytes) to encode.
 *
 * @return
 *   Encoded string
 */
function _password_base64_encode($input, $count) {
    $output = '';
    $i = 0;
    $itoa64 = _password_itoa64();
    do {
        $value = ord($input[$i++]);
        $output .= $itoa64[$value & 0x3f];
        if ($i < $count) {
            $value |= ord($input[$i]) << 8;
        }
        $output .= $itoa64[($value >> 6) & 0x3f];
        if ($i++ >= $count) {
            break;
        }
        if ($i < $count) {
            $value |= ord($input[$i]) << 16;
        }
        $output .= $itoa64[($value >> 12) & 0x3f];
        if ($i++ >= $count) {
            break;
        }
        $output .= $itoa64[($value >> 18) & 0x3f];
    } while ($i < $count);

    return $output;
}
}

if (!defined('DRUPAL_HASH_COUNT')) {
/**
 * The standard log2 number of iterations for password stretching. This should
 * increase by 1 every Drupal version in order to counteract increases in the
 * speed and power of computers available to crack the hashes.
 */
define('DRUPAL_HASH_COUNT', 15);
}

if (!defined('DRUPAL_MIN_HASH_COUNT')) {
/**
 * The minimum allowed log2 number of iterations for password stretching.
 */
define('DRUPAL_MIN_HASH_COUNT', 7);
}

if (!defined('DRUPAL_MAX_HASH_COUNT')) {
/**
 * The maximum allowed log2 number of iterations for password stretching.
 */
define('DRUPAL_MAX_HASH_COUNT', 30);
}

if (!defined('DRUPAL_HASH_LENGTH')) {
/**
 * The expected (and maximum) number of characters in a hashed password.
 */
define('DRUPAL_HASH_LENGTH', 55);
}
