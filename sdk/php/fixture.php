<?php
declare(strict_types=1);

require_once __DIR__ . '/src/Runtime.php';

use XHelix\Runtime\Reporter;
use XHelix\Runtime\TelemetryException;

try {
    $input = stream_get_contents(STDIN, Reporter::MAX_FRAME * 2 + 1);
    if (!is_string($input) || strlen($input) > Reporter::MAX_FRAME * 2) throw new TelemetryException('fixture input exceeds bound');
    $newline = strpos($input, "\n");
    if ($newline !== false) {
        if (trim(substr($input, $newline + 1)) !== '') throw new TelemetryException('fixture accepts one JSON document');
        $input = substr($input, 0, $newline);
    }
    if (!preg_match('/"mode"\s*:\s*"(sign|session)"/', $input, $mode)) throw new TelemetryException('fixture mode required');
    $output = match ($mode[1]) {
        'sign' => Reporter::signFixtureRequest($input),
        'session' => Reporter::sessionFixtureRequest($input),
        default => throw new TelemetryException('unsupported fixture mode'),
    };
    fwrite(STDOUT, $output . "\n");
} catch (Throwable $error) {
    fwrite(STDERR, "runtime SDK signing fixture rejected input: " . substr($error->getMessage(), 0, 256) . " at " . basename($error->getFile()) . ':' . $error->getLine() . "\n");
    exit(2);
}
