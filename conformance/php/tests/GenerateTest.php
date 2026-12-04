<?php

declare(strict_types=1);

namespace Conformance;

use Composer\InstalledVersions;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Validator;
use Intervention\Image\ImageManager;
use Mews\Captcha\Captcha;
use Mews\Captcha\CaptchaServiceProvider;
use Mews\Captcha\Facades\Captcha as CaptchaFacade;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Generates the shared PHP parity fixtures in conformance/fixtures from mews/captcha itself.
 *
 * Only deterministic facts are written to conformance/fixtures. Random observations (sample images) go to
 * conformance/samples, which the regeneration check ignores.
 */
final class GenerateTest extends TestCase
{
    /** A synthetic key, so fixtures never depend on a real secret. */
    public const APP_KEY = 'base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';

    private const ROOT = __DIR__.'/../..';

    /** @var array<string, array<int, array<string, mixed>>> */
    private static array $results = [];

    /** @var array<string, mixed> */
    private array $answers = [];

    /** @var array<string, string> */
    private array $keys = [];

    private ?\Illuminate\Testing\TestResponse $last = null;

    protected function getPackageProviders($app): array
    {
        return [CaptchaServiceProvider::class];
    }

    protected function getPackageAliases($app): array
    {
        return ['Captcha' => CaptchaFacade::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', self::APP_KEY);
        $app['config']->set('app.url', 'http://localhost');
        $app['config']->set('cache.default', 'array');
        $app['config']->set('session.driver', 'array');
        $case = $this->providedData()[1] ?? null;
        foreach (($case['boot_config'] ?? []) as $key => $value) {
            $app['config']->set($key, $value);
        }
    }

    // ---------------------------------------------------------------- cases

    /** @return iterable<string, array{string, array<string, mixed>}> */
    public static function cases(): iterable
    {
        foreach (glob(self::ROOT.'/cases/*.json') as $file) {
            $group = json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
            foreach ($group['cases'] as $case) {
                yield $group['group'].'/'.$case['id'] => [$group['group'], $case];
            }
        }
    }

    #[DataProvider('cases')]
    public function test_case(string $group, array $case): void
    {
        if ($case['fork'] ?? false) {
            $this->app->bind('captcha', fn ($app) => $app->make(RetryForkCaptcha::class));
            $this->app->bind(Captcha::class, RetryForkCaptcha::class);
        }
        foreach (($case['config'] ?? []) as $key => $value) {
            config([$key => $this->expandPaths($value)]);
        }
        if ($case['freeze_time'] ?? false) {
            $this->freezeTime();
        }
        foreach ($case['steps'] as $i => $step) {
            $case['steps'][$i]['php'] = $this->runStep($step);
        }
        self::$results[$group][] = $case;
        $this->assertTrue(true);
    }

    private function runStep(array $step): mixed
    {
        return match ($step['op']) {
            'issue' => $this->issue($step),
            'check' => captcha_check($this->value($step['value'])),
            'api_check' => captcha_api_check($this->value($step['value']), $this->value($step['key']), $step['profile']),
            'rule' => $this->rule($step),
            'travel' => $this->travelSeconds($step['seconds']),
            'session_has' => session()->has('captcha'),
            'request' => $this->request($step['method'], $step['path']),
            'image_size' => $this->imageSize($this->last->getContent()),
            'answer_length' => mb_strlen($this->value($step['value'])),
            'key_shape' => $this->keyShape($this->value($step['key'])),
            'offline_verify' => password_verify($this->value($step['value']), $this->value($step['key'])),
            'layout' => $this->layout($step['profile']),
            'facade_create' => CaptchaFacade::create($step['profile'])->getStatusCode(),
            'facade_prop' => $this->prop(CaptchaFacade::getFacadeRoot(), $step['name']),
            default => throw new \LogicException('unknown op '.$step['op']),
        };
    }

    private function issue(array $step): array
    {
        $profile = $step['profile'];
        if ($step['via'] === 'api') {
            $response = $this->getJson('/captcha/api/'.$profile);
            $key = $response->json('key');
        } else {
            $response = $this->get('/captcha/'.$profile);
            $key = session('captcha.key');
        }
        $this->last = $response;
        $this->keys[$step['as']] = $key;
        $this->answers[$step['as']] = self::answer(Cache::get('captcha_'.md5($key)));

        return ['status' => $response->status()];
    }

    /** The answer a person types: the characters, or the sum of a math expression. */
    private static function answer(mixed $cached): string
    {
        if (is_string($cached) && preg_match('/^(\d+) \+ (\d+) = $/', $cached, $m)) {
            return (string) ((int) $m[1] + (int) $m[2]);
        }

        return is_array($cached) ? implode('', $cached) : (string) $cached;
    }

    private function value(mixed $value): ?string
    {
        if ($value === null) {
            return null;
        }
        if (array_key_exists('literal', $value)) {
            return $value['literal'];
        }
        if (array_key_exists('key_of', $value)) {
            return $this->keys[$value['key_of']];
        }
        $answer = $this->answers[$value['from']];

        return match ($value['transform'] ?? null) {
            null => $answer,
            'upper' => mb_strtoupper($answer),
            'lower' => mb_strtolower($answer),
            'swapcase' => implode('', array_map(
                fn ($c) => mb_strtolower($c) === $c ? mb_strtoupper($c) : mb_strtolower($c),
                mb_str_split($answer),
            )),
            'pad' => ' '.$answer.' ',
        };
    }

    private function rule(array $step): bool
    {
        $rule = $step['rule'];
        if (isset($step['params'])) {
            $rule .= ':'.implode(',', array_map(fn ($p) => is_array($p) ? $this->value($p) : $p, $step['params']));
        }
        $data = $step['value'] === null ? [] : ['captcha' => $this->value($step['value'])];

        return Validator::make($data, ['captcha' => $rule])->passes();
    }

    private function travelSeconds(int $seconds): null
    {
        $this->travel($seconds)->seconds();

        return null;
    }

    private function request(string $method, string $path): array
    {
        $this->last = $this->call($method, $path);

        return ['status' => $this->last->status()];
    }

    private function keyShape(string $key): string
    {
        if (str_starts_with($key, '$2y$')) {
            return 'bcrypt';
        }
        try {
            return str_starts_with(Crypt::decrypt($key), '$2y$') ? 'encrypted_bcrypt' : 'encrypted_other';
        } catch (\Throwable) {
            return 'other';
        }
    }

    /** PHP's character positions for a profile: textLeftPadding + i * (width - textLeftPadding) / length. */
    private function layout(string $profile): array
    {
        $captcha = $this->configured($profile);
        $width = $this->prop($captcha, 'width');
        $length = $this->prop($captcha, 'length');
        $padding = $this->prop($captcha, 'textLeftPadding');
        $chars = 9; // "xx + y = "
        $lefts = [];
        for ($i = 0; $i < $chars; $i++) {
            $lefts[] = (int) ($padding + ($i * ($width - $padding) / $length));
        }

        return ['width' => $width, 'text_length' => $chars, 'lefts' => $lefts,
            'outside' => count(array_filter($lefts, fn ($x) => $x >= $width))];
    }

    // ------------------------------------------------------------- facts

    public function test_profiles(): void
    {
        $props = ['length', 'width', 'height', 'angle', 'lines', 'lineWidth', 'lineColor', 'contrast', 'quality',
            'sharpen', 'blur', 'bgImage', 'bgColor', 'invert', 'sensitive', 'math', 'textLeftPadding', 'expire',
            'encrypt', 'marginTop', 'fontColors'];
        $defaults = (new \ReflectionClass(Captcha::class))->getDefaultProperties();
        $out = ['class_defaults' => array_intersect_key($defaults, array_flip($props)), 'profiles' => []];
        $out['class_defaults']['characters'] = ['1', '2', '3', '4', '6', '7', '8', '9'];
        $out['note'] = 'A profile replaces the class defaults key by key; keys it leaves out keep the class default, not the default profile. The global characters come from config captcha.characters.';
        foreach (['default', 'flat', 'mini', 'inverse', 'math'] as $name) {
            $captcha = $this->configured($name);
            $row = [];
            foreach ($props as $prop) {
                $row[$prop] = $this->prop($captcha, $prop);
            }
            $row['characters'] = $this->prop($captcha, 'characters');
            $out['profiles'][$name] = $row;
        }
        $this->write('profiles.json', $out);
    }

    public function test_config_exports(): void
    {
        $upstream = require self::ROOT.'/php/vendor/mews/captcha/config/captcha.php';
        $upstream['fontsDirectory'] = 'vendor/mews/captcha/assets/fonts';
        $upstream['bgsDirectory'] = 'vendor/mews/captcha/assets/backgrounds';
        $this->write('php_configs/upstream.json', $upstream);
        $this->write('php_configs/example-app.json', require __DIR__.'/example-app-captcha.php');
    }

    public function test_routes(): void
    {
        $out = [];
        foreach (['/captcha', '/captcha/default', '/captcha/flat', '/captcha/mini', '/captcha/inverse', '/captcha/math',
            '/captcha/nope', '/captcha/api', '/captcha/api/default', '/captcha/api/mini', '/captcha/api/math'] as $path) {
            session()->flush();
            $r = $this->get($path);
            $row = ['status' => $r->status(), 'headers' => []];
            foreach (['content-type', 'content-disposition', 'cache-control'] as $h) {
                $row['headers'][$h] = $r->headers->get($h);
            }
            $body = $r->getContent();
            if (str_contains($path, '/api')) {
                $json = $r->json();
                $row['body'] = 'json';
                $row['json_keys'] = array_keys($json);
                $row['sensitive'] = $json['sensitive'];
                $row['key_shape'] = $this->keyShape($json['key']);
                $row['img_prefix'] = substr($json['img'], 0, strlen('data:image/jpeg;base64,'));
                $body = base64_decode(substr($json['img'], strlen('data:image/jpeg;base64,')));
            } else {
                $row['body'] = 'jpeg';
            }
            $row['image'] = $this->imageSize($body);
            $row['session_keys'] = array_keys(session('captcha') ?? []);
            $row['jpeg_quantization_tables'] = self::quantizationTables($body);
            $out['GET '.$path] = $row;
        }
        $out['gd_reference_quantization_tables'] = [];
        foreach ([75, 90, 100] as $q) {
            $image = imagecreatetruecolor(8, 8);
            ob_start();
            imagejpeg($image, null, $q);
            $out['gd_reference_quantization_tables']['q'.$q] = self::quantizationTables(ob_get_clean());
        }
        $this->write('routes.json', $out);
    }

    public function test_answers(): void
    {
        config(['captcha.mathy' => ['math' => true, 'length' => 9]]);
        $out = [];
        foreach (['default', 'flat', 'mini', 'inverse', 'math', 'nope', 'mathy'] as $profile) {
            $captcha = $this->configured($profile);
            $math = $this->prop($captcha, 'math');
            $sensitive = $this->prop($captcha, 'sensitive');
            $characters = $this->prop($captcha, 'characters');
            $characters = is_string($characters) ? str_split($characters) : $characters;
            $alphabet = array_values(array_unique(array_map(
                fn ($c) => $sensitive ? (string) $c : mb_strtolower((string) $c),
                $characters,
            )));
            sort($alphabet, SORT_STRING);
            $row = $math
                ? ['math' => true, 'expression' => '{x} + {y} = ', 'x' => [10, 30], 'y' => [1, 9], 'answer' => 'x + y']
                : ['math' => false, 'length' => $this->prop($captcha, 'length'), 'alphabet' => $alphabet, 'sensitive' => $sensitive];
            // Check the description against 200 real answers.
            for ($i = 0; $i < 100; $i++) {
                $key = $this->getJson('/captcha/api/'.$profile)->json('key');
                $cached = Cache::get('captcha_'.md5($key));
                if ($math) {
                    $this->assertMatchesRegularExpression('/^(1\d|2\d|30) \+ [1-9] = $/', $cached);
                } else {
                    $this->assertCount($row['length'], $cached);
                    foreach ($cached as $c) {
                        $this->assertContains((string) $c, $alphabet);
                    }
                }
            }
            $out[$profile] = $row;
        }
        $this->write('answers.json', $out);
    }

    public function test_helpers(): void
    {
        $random = fn (string $s) => preg_replace('/\?[A-Za-z0-9]{8}"/', '?{random}"', $s);
        $this->assertMatchesRegularExpression('#^http://localhost/captcha/default\?[A-Za-z0-9]{8}$#', captcha_src());
        $this->assertMatchesRegularExpression('#^http://localhost/captcha/flat\?[A-Za-z0-9]{8}$#', captcha_src('flat'));
        $this->write('helpers.json', [
            'src_pattern' => '^{app_url}/captcha/{profile}\?[A-Za-z0-9]{8}$',
            'src_default_profile' => 'default',
            'img_default' => $random(captcha_img()),
            'img_with_attributes' => [
                'attrs' => ['src' => 'evil', 'alt' => 'a"b<c', 'class' => 'x', 'onerror' => 'alert(1)'],
                'html' => $random(captcha_img('flat', ['src' => 'evil', 'alt' => 'a"b<c', 'class' => 'x', 'onerror' => 'alert(1)'])),
            ],
            'img_return_type' => get_debug_type(app('captcha')->img()),
            'note' => '{random} stands for Str::random(8).',
        ]);
    }

    public function test_messages(): void
    {
        $this->write('messages.json', [
            'captcha_wrong' => Validator::make(['captcha' => 'x'], ['captcha' => 'required|captcha'])->errors()->first('captcha'),
            'required_missing' => Validator::make([], ['captcha' => 'required|captcha'])->errors()->first('captcha'),
            'captcha_api_wrong' => Validator::make(['captcha' => 'x'], ['captcha' => 'required|captcha_api:k'])->errors()->first('captcha'),
        ]);
    }

    public function test_verifier_vectors(): void
    {
        $this->write('verifier.json', Verifier::vectors());
    }

    public function test_gd_filters(): void
    {
        $manager = new ImageManager(\Intervention\Image\Drivers\Gd\Driver::class);
        $width = 4;
        $height = 3;
        // Row-major RGB, with mid-tones, high-contrast edges, and different values in each channel.
        $pixels = [
            [0, 41, 254], [128, 190, 18], [63, 117, 207], [245, 212, 110],
            [224, 18, 79], [54, 255, 155], [190, 90, 0], [130, 179, 240],
            [67, 151, 110], [238, 65, 77], [0, 32, 127], [114, 132, 254],
        ];
        $operations = [
            ['operation' => 'contrast', 'level' => -100],
            ['operation' => 'contrast', 'level' => -8],
            ['operation' => 'contrast', 'level' => 10],
            ['operation' => 'contrast', 'level' => 100],
            ['operation' => 'sharpen', 'level' => 6],
            ['operation' => 'sharpen', 'level' => 10],
            ['operation' => 'sharpen', 'level' => 18],
            ['operation' => 'blur', 'level' => 1],
            ['operation' => 'blur', 'level' => 2],
            ['operation' => 'blur', 'level' => 3],
            ['operation' => 'invert'],
            ['operation' => 'resize', 'width' => 3, 'height' => 2],
            ['operation' => 'resize', 'width' => 7, 'height' => 5],
        ];
        foreach ($operations as &$case) {
            $image = $manager->createImage($width, $height);
            $native = $image->core()->frame(0)->native();
            foreach ($pixels as $i => [$r, $g, $b]) {
                imagesetpixel($native, $i % $width, intdiv($i, $width), imagecolorallocate($native, $r, $g, $b));
            }
            match ($case['operation']) {
                'contrast' => $image->contrast($case['level']),
                'sharpen' => $image->sharpen($case['level']),
                'blur' => $image->blur($case['level']),
                'invert' => $image->invert(),
                'resize' => $image->resize($case['width'], $case['height']),
            };
            $case['pixels'] = self::pixels($image->core()->frame(0)->native());
        }
        unset($case);
        $this->write('gd_filters.json', ['input' => compact('width', 'height', 'pixels'), 'cases' => $operations]);
    }

    private static function pixels(\GdImage $image): array
    {
        $pixels = [];
        for ($y = 0; $y < imagesy($image); $y++) {
            for ($x = 0; $x < imagesx($image); $x++) {
                $color = imagecolorat($image, $x, $y);
                $pixels[] = [($color >> 16) & 255, ($color >> 8) & 255, $color & 255];
            }
        }

        return $pixels;
    }

    public function test_gd_glyphs(): void
    {
        $manager = new ImageManager(\Intervention\Image\Drivers\Gd\Driver::class);
        $fontFile = 'ABeeZee_regular.ttf';
        $fontPath = self::ROOT.'/php/vendor/mews/captcha/assets/fonts/'.$fontFile;
        $width = 100;
        $height = 100;
        $left = 44;
        $top = 40;
        $size = 32;
        $cases = [];
        foreach (['T', 'g', 'A7', '+'] as $text) {
            foreach ([0, 28, -28] as $angle) {
                $image = $manager->createImage($width, $height)->fill('#ffffff');
                $image->text($text, $left, $top, function ($font) use ($fontPath, $size, $angle) {
                    $font->file($fontPath)->size($size)->color('#000000')->angle($angle)->align('left', 'top');
                });
                $bounds = [$width, $height, 0, 0];
                foreach (self::pixels($image->core()->frame(0)->native()) as $i => [$r]) {
                    if ($r < 128) {
                        $x = $i % $width;
                        $y = intdiv($i, $width);
                        $bounds = [min($bounds[0], $x), min($bounds[1], $y), max($bounds[2], $x), max($bounds[3], $y)];
                    }
                }
                $this->assertLessThanOrEqual($bounds[2], $bounds[0]);
                $cases[] = compact('text', 'angle', 'bounds');
            }
        }
        $this->write('gd_glyphs.json', compact('fontFile', 'width', 'height', 'left', 'top', 'size', 'cases'));
    }

    public function test_samples(): void
    {
        if (! getenv('CAPTCHA_SAMPLES')) {
            $this->markTestSkipped('Set CAPTCHA_SAMPLES=1 to refresh the sample images.');
        }
        @mkdir(self::ROOT.'/samples', 0755, true);
        foreach (['default', 'flat', 'mini', 'inverse', 'math'] as $profile) {
            file_put_contents(self::ROOT."/samples/$profile.jpg", $this->get('/captcha/'.$profile)->getContent());
        }
        config(['captcha.contact' => (require __DIR__.'/example-app-captcha.php')['contact']]);
        file_put_contents(self::ROOT.'/samples/contact.jpg', $this->get('/captcha/contact')->getContent());
        $this->assertTrue(true);
    }

    public function test_manifest(): void
    {
        $this->write('manifest.json', [
            'format_version' => 1,
            'generator' => 'conformance/php (PHPUnit, Orchestra Testbench)',
            'php' => PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION,
            'packages' => [
                'mews/captcha' => [
                    'version' => InstalledVersions::getPrettyVersion('mews/captcha'),
                    'reference' => InstalledVersions::getReference('mews/captcha'),
                ],
                'laravel/framework' => InstalledVersions::getPrettyVersion('laravel/framework'),
                'intervention/image' => InstalledVersions::getPrettyVersion('intervention/image'),
                'orchestra/testbench' => InstalledVersions::getPrettyVersion('orchestra/testbench'),
            ],
            'app_key' => self::APP_KEY,
            'cache_store' => 'array',
            'session_driver' => 'array',
            'files' => [
                'manifest.json' => 'This file.',
                'profiles.json' => 'Class defaults and the effective settings of each shipped profile.',
                'routes.json' => 'Status, headers, body kind, image size, session keys and JPEG quantization tables per route.',
                'answers.json' => 'Answer alphabet and length per profile (checked against 100 real answers per profile), and the math format.',
                'helpers.json' => 'captcha_src pattern and captcha_img output.',
                'messages.json' => 'Validation messages.',
                'verifier.json' => 'Known-answer vectors for the shared HMAC verifier (our design, not PHP behaviour).',
                'gd_filters.json' => 'Row-major RGB pixels before and after each Intervention GD filter or resize.',
                'gd_glyphs.json' => 'Intervention GD ink bounds at fixed font, size, position, and angles.',
                'php_configs/*.json' => 'PHP config exports for from_php_json tests.',
                'cases/*.json' => 'Scenarios from conformance/cases with the PHP result of each step in "php".',
                'differences.json' => 'Hand-maintained: where the ports deliberately differ (not generated).',
            ],
        ]);
    }

    public static function tearDownAfterClass(): void
    {
        foreach (self::$results as $group => $cases) {
            self::writeStatic("cases/$group.json", ['group' => $group, 'cases' => $cases]);
        }
        self::$results = [];
        parent::tearDownAfterClass();
    }

    // ------------------------------------------------------------- helpers

    private function configured(string $profile): Captcha
    {
        $captcha = $this->app->make('captcha');
        $method = new \ReflectionMethod($captcha, 'configure');
        $method->invoke($captcha, $profile);

        return $captcha;
    }

    private function prop(object $object, string $name): mixed
    {
        return (new \ReflectionProperty($object, $name))->getValue($object);
    }

    private function imageSize(string $body): array
    {
        $size = getimagesizefromstring($body);

        return [$size[0], $size[1], $size['mime']];
    }

    /** All DQT tables in a JPEG, in file order, each as 64 values in zigzag order. */
    private static function quantizationTables(string $jpeg): array
    {
        $tables = [];
        $offset = 2;
        while ($offset + 4 <= strlen($jpeg)) {
            if ($jpeg[$offset] !== "\xFF") {
                break;
            }
            $marker = ord($jpeg[$offset + 1]);
            $length = unpack('n', substr($jpeg, $offset + 2, 2))[1];
            if ($marker === 0xDB) {
                $segment = substr($jpeg, $offset + 4, $length - 2);
                $p = 0;
                while ($p < strlen($segment)) {
                    $precision = ord($segment[$p]) >> 4;
                    $size = $precision ? 128 : 64;
                    $values = array_values(unpack($precision ? 'n64' : 'C64', substr($segment, $p + 1, $size)));
                    $tables[] = $values;
                    $p += 1 + $size;
                }
            }
            if ($marker === 0xDA) {
                break;
            }
            $offset += 2 + $length;
        }

        return $tables;
    }

    private function expandPaths(mixed $value): mixed
    {
        $assets = realpath(self::ROOT.'/php/vendor/mews/captcha/assets');

        return json_decode(str_replace('{assets}', $assets, json_encode($value)), true);
    }

    private function write(string $file, mixed $data): void
    {
        self::writeStatic($file, $data);
        $this->assertTrue(true);
    }

    private static function writeStatic(string $file, mixed $data): void
    {
        $path = self::ROOT.'/fixtures/'.$file;
        @mkdir(dirname($path), 0755, true);
        file_put_contents($path, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION)."\n");
    }
}
