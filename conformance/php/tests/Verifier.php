<?php

declare(strict_types=1);

namespace Conformance;

/**
 * An independent implementation of the shared verifier (see "Captcha: plan", Verifier), used to produce
 * known-answer vectors for the Rust and Go ports. This is our design, not mews/captcha behaviour.
 */
final class Verifier
{
    public const LABEL = 'laravel-captcha/v1/verifier';

    public const MAX_INPUT_BYTES = 256;

    public static function keyBytes(string $appKey): string
    {
        return str_starts_with($appKey, 'base64:') ? base64_decode(substr($appKey, 7), true) : $appKey;
    }

    public static function subkey(string $appKey): string
    {
        return hash_hmac('sha256', self::LABEL, self::keyBytes($appKey), true);
    }

    /** Null for oversized input, invalid UTF-8, or a replacement character. */
    public static function normalize(string $input, bool $sensitive): ?string
    {
        if (strlen($input) > self::MAX_INPUT_BYTES) {
            return null;
        }
        if (str_contains($input, "\u{FFFD}") || ! mb_check_encoding($input, 'UTF-8')) {
            return null;
        }
        $trimmed = trim($input, " \t\n\x0C\r");
        if ($sensitive) {
            return $trimmed;
        }
        // Full lowercase mapping per character, without context (a lone Σ maps to σ).
        return implode('', array_map(fn (string $c) => mb_strtolower($c, 'UTF-8'), mb_str_split($trimmed, 1, 'UTF-8')));
    }

    public static function verifier(string $appKey, string $id, string $profile, string $answer): string
    {
        $message = '';
        foreach ([$id, $profile, $answer] as $part) {
            $message .= pack('N', strlen($part)).$part;
        }

        return hash_hmac('sha256', $message, self::subkey($appKey));
    }

    public static function vectors(): array
    {
        $key = GenerateTest::APP_KEY;
        $previous = 'base64:'.base64_encode(str_repeat("\x42", 32));
        $plain = 'not-base64-plain-key';
        $id = 'AAECAwQFBgcICQoLDA0ODw'; // 16 bytes 0x00..0x0f, base64url without padding
        $inputs = [
            ['answer' => 'abc123', 'input' => 'abc123', 'sensitive' => false],
            ['answer' => 'abc123', 'input' => 'ABC123', 'sensitive' => false],
            ['answer' => 'abc123', 'input' => " \tabc123\r\n", 'sensitive' => false],
            ['answer' => 'abc123', 'input' => "\u{00A0}abc123", 'sensitive' => false],
            ['answer' => 'aBc', 'input' => 'abc', 'sensitive' => true],
            ['answer' => 'aBc', 'input' => 'aBc', 'sensitive' => true],
            ['answer' => 'i̇stanbul', 'input' => 'İSTANBUL', 'sensitive' => false],
            ['answer' => 'ß', 'input' => 'ẞ', 'sensitive' => false],
            ['answer' => 'σσ', 'input' => 'ΣΣ', 'sensitive' => false],
            ['answer' => 'ab', 'input' => 'AB', 'sensitive' => false, 'note' => 'a multi-character alphabet entry "ab" drawn as one unit'],
            ['answer' => '24', 'input' => '24', 'sensitive' => false, 'note' => 'math answer'],
            ['answer' => 'abc', 'input' => str_repeat('a', 257), 'sensitive' => false, 'note' => 'over 256 bytes: always wrong'],
            ['answer' => 'abc', 'input' => str_repeat(' ', 300).'abc', 'sensitive' => false, 'note' => 'the byte limit applies to the raw input, before trimming'],
            ['answer' => 'abc', 'input' => str_repeat(' ', 253).'abc', 'sensitive' => false, 'note' => 'exactly 256 raw bytes: allowed'],
            ['answer' => 'i̇', 'input' => 'İ', 'sensitive' => false, 'note' => 'U+0130 lowercases to i + U+0307'],
            ['answer' => 'İ', 'input' => 'i̇', 'sensitive' => true, 'note' => 'sensitive: no lowercasing'],
            ['answer' => 'ÉÉ', 'input' => 'éé', 'sensitive' => false, 'note' => 'a multi-character alphabet entry with non-ASCII letters'],
            ['answer' => 'abc', 'input_hex' => '616263ff', 'sensitive' => false, 'note' => 'invalid UTF-8'],
            ['answer' => 'abc', 'input' => "abc\u{FFFD}", 'sensitive' => false, 'note' => 'a literal U+FFFD'],
            ['answer' => '0', 'input' => '0', 'sensitive' => false],
        ];
        $vectors = [];
        foreach ($inputs as $case) {
            $answer = self::normalize($case['answer'], $case['sensitive']);
            $raw = $case['input'] ?? hex2bin($case['input_hex']);
            $input = self::normalize($raw, $case['sensitive']);
            $expected = self::verifier($key, $id, 'default', $answer);
            $vectors[] = $case + [
                'input_hex' => bin2hex($raw),
                'app_key' => $key,
                'id' => $id,
                'profile' => 'default',
                'normalized_answer' => $answer,
                'normalized_input' => $input,
                'verifier_hex' => $expected,
                'passes' => $input !== null && hash_equals($expected, self::verifier($key, $id, 'default', $input)),
            ];
        }

        return [
            'label' => self::LABEL,
            'max_input_bytes' => self::MAX_INPUT_BYTES,
            'trim' => [' ', "\t", "\n", "\x0C", "\r"],
            'message' => 'u32be(len id) || id || u32be(len profile) || profile || u32be(len answer) || answer',
            'subkeys' => [
                ['app_key' => $key, 'subkey_hex' => bin2hex(self::subkey($key))],
                ['app_key' => $plain, 'subkey_hex' => bin2hex(self::subkey($plain)), 'note' => 'without base64: the UTF-8 bytes are the key'],
            ],
            'vectors' => $vectors,
            'profile_binding' => [
                'app_key' => $key, 'id' => $id, 'answer' => 'abc',
                'verifier_default_hex' => self::verifier($key, $id, 'default', 'abc'),
                'verifier_contact_hex' => self::verifier($key, $id, 'contact', 'abc'),
            ],
            'previous_key' => [
                'app_key' => $key, 'previous_keys' => [$previous], 'id' => $id, 'profile' => 'default', 'answer' => 'abc',
                'issued_with' => $previous,
                'verifier_hex' => self::verifier($previous, $id, 'default', 'abc'),
                'passes' => true,
            ],
        ];
    }
}
