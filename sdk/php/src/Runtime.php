<?php
declare(strict_types=1);

namespace XHelix\Runtime;

/** Telemetry failure never authorizes an application operation. */
final class TelemetryException extends \RuntimeException {}

/** Exact JSON uint64 representation (PHP's signed int cannot hold all uint64 values). */
final class UInt64 {
    public function __construct(public readonly string $digits) {}
}

final class Execution {
    /** @internal */
    public bool $invalid = false;
    /** @internal @var array<string,array{identity:string,done:bool}> */
    public array $operations = [];

    /** @internal */
    public function __construct(
        public readonly Reporter $owner,
        public readonly string $session,
        public readonly string $id,
        public readonly UInt64 $beginSequence,
        public readonly string $kind,
        public readonly string $workflow,
        public readonly string $module,
    ) {}
}

/**
 * Synchronous, explicitly attributed Linux runtime telemetry.
 * Reports are assertions; they confer no operation or enforcement permission.
 */
final class Reporter {
    public const MAX_FRAME = 65536;
    private const DOMAIN = "xhelix.runtime.report.v1\0";
    private const MAX_U64 = '18446744073709551615';

    private string $socketPath;
    private string $nodeId;
    private string $bootId;
    private array $scope;
    private UInt64 $generation;
    private array $process;
    private string $signer;
    private string $seed;
    private int $daemonUid;
    private int $timeoutMs;
    private ?\Socket $socket = null;
    private string $session = '';
    private int $serverPid = 0;
    private UInt64 $sequence;
    private bool $closed = false;
    private bool $failed = false;
    private int $errorCount = 0;
    /** @var array<string,Execution> */
    private array $active = [];
    private int $trackedOperations = 0;
    /** @var resource */
    private $lock;

    public function __construct(array $config) {
        self::requireExtensions();
        self::fields($config, ['socket','node_id','boot_id','scope','generation','process','signer','seed','expected_daemon_uid','timeout_ms'], 'config');
        $this->socketPath = self::text($config['socket'] ?? null, 107, 'socket path');
        if ($this->socketPath[0] !== '/') throw new \InvalidArgumentException('absolute runtime socket required');
        $this->nodeId = self::text($config['node_id'] ?? null, 128, 'node id');
        $this->bootId = self::text($config['boot_id'] ?? null, 36, 'boot id');
        $this->scope = self::scope($config['scope'] ?? null);
        $this->generation = self::uint($config['generation'] ?? null, 'generation', false);
        $this->process = self::processRef($config['process'] ?? null);
        if ($this->process['pid'] !== getmypid()) throw new \InvalidArgumentException('configured process PID must match the PHP sender');
        $this->signer = self::text($config['signer'] ?? null, 128, 'signer');
        if (!is_string($config['seed'] ?? null) || !in_array(strlen($config['seed']), [32, 64], true)) {
            throw new \InvalidArgumentException('raw Ed25519 seed (32 bytes) or consistent Go key (64 bytes) required');
        }
        $this->seed = $config['seed'];
        $checkKey = $this->keypair(); // validate consistency during construction
        sodium_memzero($checkKey);
        $this->daemonUid = self::smallInt($config['expected_daemon_uid'] ?? null, 0, 0xffffffff, 'daemon uid');
        $this->timeoutMs = self::smallInt($config['timeout_ms'] ?? 2000, 1, 10000, 'timeout_ms');
        $this->sequence = new UInt64('0');
        $this->lock = tmpfile();
        if (!is_resource($this->lock)) throw new TelemetryException('runtime reporter lock unavailable');
    }

    private static function requireExtensions(): void {
        if (PHP_OS_FAMILY !== 'Linux' || !extension_loaded('sockets') || !extension_loaded('sodium') || !defined('SOCK_SEQPACKET') || !defined('SCM_CREDENTIALS')) {
            throw new TelemetryException('xhelix PHP SDK requires Linux with ext-sockets SOCK_SEQPACKET and ext-sodium');
        }
    }

    public function errors(): int { return $this->errorCount; }

    public function begin(string $kind, string $workflow, string $module): Execution {
        return $this->start($kind, $workflow, $module, '');
    }

    public function beginWithHandoff(string $kind, string $workflow, string $module, string $token): Execution {
        return $this->start($kind, $workflow, $module, self::identifier($token));
    }

    private function start(string $kind, string $workflow, string $module, string $token): Execution {
        if (!in_array($kind, ['request','job'], true)) throw $this->fail('unsupported execution kind');
        $workflow = self::text($workflow, 256, 'workflow');
        $module = self::text($module, 256, 'module');
        $id = bin2hex(random_bytes(16));
        $handle = new Execution($this, $this->session, $id, new UInt64('0'), $kind, $workflow, $module);
        $started = $this->send('begin', $handle, null, '', null, null, $token);
        if (!$started instanceof Execution) throw new TelemetryException('runtime begin acknowledgement did not create an execution');
        return $started;
    }

    /** Request a one-use token authorized for an exact destination scope. */
    public function handoff(Execution $execution, array $targetScope): string {
        $target = self::handoffScope($targetScope);
        return $this->send('handoff', $execution, null, '', null, $target, '');
    }

    /** Report explicit logical secret/database metadata; never pass values or SQL. */
    public function operation(Execution $execution, array $operation): void {
        $this->send('operation', $execution, $operation);
    }

    public function keepAlive(Execution $execution): void { $this->send('heartbeat', $execution); }
    public function ping(): void { $this->send('ping'); }

    public function end(Execution $execution, string $outcome = 'success'): void {
        if (!in_array($outcome, ['success','error','canceled','unknown'], true)) throw $this->fail('invalid completion outcome', $execution);
        $this->send('end', $execution, null, $outcome);
    }

    public function endHTTP(Execution $execution, array $http): void {
        if ($execution->kind !== 'request') throw $this->fail('HTTP completion requires a request execution', $execution);
        $normalized = self::http($http);
        $this->send('end', $execution, null, self::httpOutcome($normalized), $normalized);
    }

    /** Run a callback and preserve its return value/exception if telemetry fails. */
    public function run(string $kind, string $workflow, string $module, callable $callback): mixed {
        $execution = null;
        try { $execution = $this->begin($kind, $workflow, $module); } catch (\Throwable) { /* adapter is best effort */ }
        try { $result = $callback($execution); }
        catch (\Throwable $e) {
            if ($execution !== null) { try { $this->end($execution, 'error'); } catch (\Throwable) {} }
            throw $e;
        }
        if ($execution !== null) { try { $this->end($execution, 'success'); } catch (\Throwable) {} }
        return $result;
    }

    /** Preserve the fetch result and exception; only logical metadata is sent. */
    public function observeSecret(?Execution $execution, array $secret, callable $fetch): mixed {
        $id = bin2hex(random_bytes(16));
        if ($execution !== null) {
            try { $this->operation($execution, ['id'=>$id,'kind'=>'secret','outcome'=>'attempt','secret'=>$secret]); } catch (\Throwable) {}
        }
        try { $value = $fetch(); }
        catch (\Throwable $e) {
            if ($execution !== null) { try { $this->operation($execution, ['id'=>$id,'kind'=>'secret','outcome'=>'error','secret'=>$secret]); } catch (\Throwable) {} }
            throw $e;
        }
        if ($execution !== null) { try { $this->operation($execution, ['id'=>$id,'kind'=>'secret','outcome'=>'success','secret'=>$secret]); } catch (\Throwable) {} }
        return $value;
    }

    private function send(string $stage, ?Execution $execution = null, ?array $operation = null, string $outcome = '', ?array $http = null, ?array $target = null, string $token = ''): string|Execution|null {
        $this->admit($execution);
        $deadline = hrtime(true) + $this->timeoutMs * 1_000_000;
        if (!flock($this->lock, LOCK_EX | LOCK_NB)) throw $this->fail('runtime reporter busy', $execution);
        try {
            if ($this->closed || $this->failed) throw new TelemetryException('runtime reporter unavailable');
            if ($execution !== null && $stage !== 'begin' && ($execution->owner !== $this || $execution->invalid || !isset($this->active[$execution->id]) || $execution->session !== $this->session)) {
                throw new TelemetryException('explicit live execution from the original session required');
            }
            $this->connect($deadline);
            $next = self::increment($this->sequence);
            if ($stage === 'begin') {
                if (count($this->active) >= 1024) throw new TelemetryException('active execution limit reached');
                $execution = new Execution($this, $this->session, $execution->id, $next, $execution->kind, $execution->workflow, $execution->module);
            }
            $wireOperation = $operation === null ? null : self::operationShape($operation);
            $identity = '';
            if ($wireOperation !== null) {
                if ($execution === null || $wireOperation['id'] === '') throw new TelemetryException('paired operation ID and execution required');
                $identityShape = $wireOperation; unset($identityShape['id'], $identityShape['outcome']);
                if (isset($identityShape['database'])) foreach (['rows_known','bytes_known','rows_kind','result_state','rows','bytes'] as $key) unset($identityShape['database'][$key]);
                $identity = self::json($identityShape);
                $old = $execution->operations[$wireOperation['id']] ?? null;
                if ($wireOperation['outcome'] === 'attempt') {
                    if ($old !== null || count($execution->operations) >= 128 || $this->trackedOperations >= 1024) throw new TelemetryException('operation identity or tracking limit exceeded');
                } elseif ($old === null || $old['done'] || $old['identity'] !== $identity) {
                    throw new TelemetryException('operation result has no exact unmatched attempt');
                }
            }
            if ($stage === 'end' && $execution !== null) foreach ($execution->operations as $entry) if (!$entry['done']) throw new TelemetryException('execution has pending operation attempts');
            $frame = [
                'version'=>1, 'node_id'=>$this->nodeId, 'boot_id'=>$this->bootId, 'scope'=>$this->scope,
                'generation'=>$this->generation, 'process'=>$this->process, 'session'=>$this->session,
                'sequence'=>$next, 'event_boot_ns'=>self::bootNS(),
            ];
            if ($http !== null) $frame['http'] = $http;
            if ($outcome !== '') $frame['end_outcome'] = $outcome;
            $frame['stage'] = $stage;
            $frame['context'] = $execution === null
                ? ['id'=>'','begin_sequence'=>new UInt64('0'),'kind'=>'','workflow'=>'','module'=>'']
                : ['id'=>$execution->id,'begin_sequence'=>$execution->beginSequence,'kind'=>$execution->kind,'workflow'=>$execution->workflow,'module'=>$execution->module];
            if ($target !== null) $frame['handoff_target'] = $target;
            if ($token !== '') $frame['handoff_token'] = $token;
            if ($wireOperation !== null) $frame['operation'] = $wireOperation;
            $signed = ['frame'=>$frame,'signer'=>$this->signer,'signature'=>''];
            $secretKey = $this->secretKey();
            try { $signature = sodium_crypto_sign_detached(self::DOMAIN . self::json($signed), $secretKey); }
            finally { sodium_memzero($secretKey); }
            $signed['signature'] = base64_encode($signature);
            $raw = self::json($signed);
            if (strlen($raw) > self::MAX_FRAME) throw new TelemetryException('runtime report exceeds frame limit');
            $sent = @socket_send($this->socket, $raw, strlen($raw), 0);
            if ($sent === false || $sent !== strlen($raw)) throw new TelemetryException('runtime packet send failed or was partial');
            $ack = $this->receive($deadline);
            self::fields($ack, ['sequence','accepted','error','handoff_token'], 'acknowledgement');
            if (array_key_exists('error',$ack) && !is_string($ack['error'])) throw new TelemetryException('invalid acknowledgement error');
            $accepted = $ack['accepted'] ?? null;
            $ackSequence = $ack['sequence'] ?? null;
            if ($accepted !== true || !$ackSequence instanceof UInt64 || $ackSequence->digits !== $next->digits) throw new TelemetryException('runtime report rejected or acknowledgement uncertain');
            $ackToken = $ack['handoff_token'] ?? '';
            if ($stage === 'handoff') $ackToken = self::identifier($ackToken);
            elseif ($ackToken !== '') throw new TelemetryException('unexpected handoff token in acknowledgement');
            $this->sequence = $next;
            if ($stage === 'begin' && $execution !== null) {
                $this->active[$execution->id] = $execution;
                return $execution;
            }
            if ($stage === 'operation' && $execution !== null && $wireOperation !== null) {
                if ($wireOperation['outcome'] === 'attempt') $this->trackedOperations++;
                $execution->operations[$wireOperation['id']] = ['identity'=>$identity,'done'=>$wireOperation['outcome'] !== 'attempt'];
            }
            if ($stage === 'end' && $execution !== null) {
                unset($this->active[$execution->id]);
                $this->trackedOperations -= count($execution->operations);
                $execution->operations = [];
                $execution->invalid = true;
            }
            return $stage === 'handoff' ? $ackToken : null;
        } catch (\Throwable $e) {
            $this->terminalFailure($execution);
            if ($e instanceof TelemetryException) throw $e;
            throw new TelemetryException('runtime delivery failed or acknowledgement uncertain', 0, $e);
        } finally {
            flock($this->lock, LOCK_UN);
        }
    }

    private function admit(?Execution $execution): void {
        if ($this->closed || $this->failed) throw $this->fail('runtime reporter unavailable', $execution);
        if ($execution !== null && ($execution->owner !== $this || $execution->invalid)) throw $this->fail('invalid execution handle', $execution);
    }

    private function connect(int $deadline): void {
        if ($this->socket !== null) return;
        // ext-sockets rejects SOCK_CLOEXEC in the socket type argument and PHP
        // userland has no supported way to atomically set FD_CLOEXEC here.
        $sock = @socket_create(AF_UNIX, SOCK_SEQPACKET, 0);
        if (!$sock instanceof \Socket) throw new TelemetryException('cannot create SOCK_SEQPACKET socket');
        try {
            if (!@socket_set_option($sock, SOL_SOCKET, SO_PASSCRED, 1)) throw new TelemetryException('cannot enable daemon credentials');
            $this->setTimeout($sock, $deadline);
            if (!@socket_connect($sock, $this->socketPath)) throw new TelemetryException('runtime socket connect failed');
            $this->socket = $sock;
            $hello = $this->receive($deadline);
            self::fields($hello, ['version','session','max_frame'], 'challenge');
            if (!($hello['version'] ?? null) instanceof UInt64 || $hello['version']->digits !== '1' || !($hello['max_frame'] ?? null) instanceof UInt64 || $hello['max_frame']->digits !== (string)self::MAX_FRAME) throw new TelemetryException('invalid runtime challenge');
            $this->session = self::identifier($hello['session'] ?? null);
            $this->sequence = new UInt64('0');
        } catch (\Throwable $e) {
            @socket_close($sock); $this->socket = null;
            throw $e;
        }
    }

    private function receive(int $deadline): array {
        if (!$this->socket instanceof \Socket) throw new TelemetryException('runtime socket unavailable');
        $this->setTimeout($this->socket, $deadline);
        $space = socket_cmsg_space(SOL_SOCKET, SCM_CREDENTIALS, 1) + socket_cmsg_space(SOL_SOCKET, SCM_RIGHTS, 16);
        $msg = ['buffer_size'=>self::MAX_FRAME + 1, 'controllen'=>$space];
        $n = @socket_recvmsg($this->socket, $msg, 0);
        if ($n === false || $n === 0) throw new TelemetryException('runtime packet receive failed');
        $raw = $msg['iov'][0] ?? '';
        $credentials = [];
        $invalidControl = false;
        foreach (($msg['control'] ?? []) as $control) {
            if (($control['level'] ?? null) === SOL_SOCKET && ($control['type'] ?? null) === SCM_CREDENTIALS && is_array($control['data'] ?? null)) {
                $credentials[] = $control['data'];
            } else {
                if (($control['level'] ?? null) === SOL_SOCKET && ($control['type'] ?? null) === SCM_RIGHTS) self::closeReceivedDescriptors($control['data'] ?? null);
                $invalidControl = true;
            }
        }
        if (!is_string($raw) || strlen($raw) > self::MAX_FRAME || ($msg['flags'] ?? 0) & (MSG_TRUNC | MSG_CTRUNC)) throw new TelemetryException('runtime packet truncated or oversized');
        if ($invalidControl || count($credentials) !== 1) throw new TelemetryException('missing, duplicate or unexpected runtime ancillary credentials');
        $cred = $credentials[0];
        if (!isset($cred['uid'],$cred['pid']) || !is_int($cred['uid']) || !is_int($cred['pid']) || $cred['uid'] !== $this->daemonUid || $cred['pid'] <= 0 || $this->serverPid !== 0 && $this->serverPid !== $cred['pid']) throw new TelemetryException('runtime daemon credential mismatch');
        $this->serverPid = $cred['pid'];
        return self::parseJSON($raw);
    }

    private static function closeReceivedDescriptors(mixed $data): void {
        if (!is_array($data)) return;
        foreach ($data as $fd) {
            if ($fd instanceof \Socket) @socket_close($fd);
            elseif (is_resource($fd)) @fclose($fd);
        }
    }

    private function setTimeout(\Socket $socket, int $deadline): void {
        $remaining = $deadline - hrtime(true);
        if ($remaining <= 0) throw new TelemetryException('runtime report deadline exceeded');
        $seconds = intdiv($remaining, 1_000_000_000);
        $usec = intdiv($remaining % 1_000_000_000, 1000);
        if (!@socket_set_option($socket, SOL_SOCKET, SO_RCVTIMEO, ['sec'=>$seconds,'usec'=>$usec]) || !@socket_set_option($socket, SOL_SOCKET, SO_SNDTIMEO, ['sec'=>$seconds,'usec'=>$usec])) throw new TelemetryException('cannot set bounded socket deadline');
    }

    private function terminalFailure(?Execution $execution): void {
        $this->failed = true;
        $this->errorCount++;
        if ($execution !== null) $execution->invalid = true;
        foreach ($this->active as $active) { $active->invalid = true; $active->operations = []; }
        $this->active = [];
        $this->trackedOperations = 0;
        $this->closeSocket();
    }

    private function fail(string $message, ?Execution $execution = null): TelemetryException {
        $this->errorCount++;
        if ($execution !== null) $execution->invalid = true;
        return new TelemetryException($message);
    }

    public function close(): void {
        if ($this->closed) return;
        $this->closed = true;
        foreach ($this->active as $execution) { $execution->invalid = true; $execution->operations = []; }
        $this->active = [];
        $this->trackedOperations = 0;
        $this->closeSocket();
        if ($this->seed !== '') sodium_memzero($this->seed);
        if (is_resource($this->lock)) fclose($this->lock);
    }

    private function closeSocket(): void {
        if ($this->socket instanceof \Socket) @socket_close($this->socket);
        $this->socket = null; $this->session = ''; $this->serverPid = 0; $this->sequence = new UInt64('0');
    }

    private function keypair(): string {
        $seed = substr($this->seed, 0, 32);
        $pair = sodium_crypto_sign_seed_keypair($seed);
        $secret = sodium_crypto_sign_secretkey($pair);
        if (strlen($this->seed) === 64 && !hash_equals($secret, $this->seed)) {
            sodium_memzero($secret); sodium_memzero($pair); sodium_memzero($seed);
            throw new \InvalidArgumentException('inconsistent 64-byte Ed25519 private key');
        }
        sodium_memzero($pair); sodium_memzero($seed);
        return $secret;
    }

    private function secretKey(): string { return $this->keypair(); }

    private static function bootNS(): UInt64 {
        $raw = @file_get_contents('/proc/uptime');
        if (!is_string($raw) || !preg_match('/^([0-9]+)\.([0-9]{1,2})(?:\s|$)/D', $raw, $m)) throw new TelemetryException('CLOCK_BOOTTIME source unavailable');
        $frac = str_pad($m[2], 9, '0');
        $seconds = self::decimalMulAdd($m[1], '1000000000', $frac);
        return new UInt64($seconds);
    }

    private static function decimalMulAdd(string $a, string $b, string $c): string {
        // Uptime is far below signed-int limits in any realistic Linux host.
        if (strlen($a) > 9 || (float)$a > 292000000) throw new TelemetryException('uptime outside uint64 nanosecond range');
        $value = ((int)$a) * 1_000_000_000 + (int)$c;
        return (string)$value;
    }

    private static function increment(UInt64 $value): UInt64 {
        $digits = $value->digits;
        $carry = 1; $out = '';
        for ($i = strlen($digits)-1; $i >= 0; $i--) {
            $n = (ord($digits[$i]) - 48) + $carry;
            $out = (string)($n % 10) . $out;
            $carry = intdiv($n, 10);
        }
        if ($carry) $out = '1'.$out;
        if (strlen($out) > 20 || strlen($out) === 20 && strcmp($out,self::MAX_U64)>0) throw new TelemetryException('runtime sequence exhausted');
        return new UInt64($out);
    }

    private static function uint(mixed $value, string $name, bool $zero = true): UInt64 {
        if (is_int($value) && $value >= 0) $digits = (string)$value;
        elseif (is_string($value) && preg_match('/^(?:0|[1-9][0-9]*)$/D', $value)) $digits = $value;
        else throw new \InvalidArgumentException($name.' must be an exact unsigned integer or decimal string');
        if (strlen($digits) > 20 || strlen($digits) === 20 && strcmp($digits,self::MAX_U64)>0 || (!$zero && $digits === '0')) throw new \InvalidArgumentException('invalid '.$name);
        return new UInt64($digits);
    }

    private static function smallInt(mixed $value, int $min, int $max, string $name): int {
        if (!is_int($value) || $value < $min || $value > $max) throw new \InvalidArgumentException('invalid '.$name);
        return $value;
    }

    private static function fields(mixed $value, array $allowed, string $name): void {
        if (!is_array($value) || array_is_list($value)) throw new \InvalidArgumentException($name.' object required');
        foreach (array_keys($value) as $key) if (!is_string($key) || !in_array($key,$allowed,true)) throw new \InvalidArgumentException('unknown '.$name.' field');
    }

    private static function text(mixed $value, int $max, string $name, bool $optional = false): string {
        if ($optional && $value === null) return '';
        if (!is_string($value) || strlen($value) > $max || preg_match('//u',$value)!==1 || str_contains($value,"\0") || str_contains($value,"\r") || str_contains($value,"\n") || (!$optional && trim($value)==='')) throw new \InvalidArgumentException('invalid '.$name);
        return $value;
    }

    private static function identifier(mixed $value): string {
        if (!is_string($value) || !preg_match('/^[0-9a-fA-F]{32}$/D',$value)) throw new \InvalidArgumentException('128-bit hexadecimal ID required');
        return $value;
    }

    private static function scope(mixed $value): array {
        self::fields($value,['organization','tenant','application','role'],'scope');
        $out=['organization'=>self::text($value['organization']??null,256,'organization'),'tenant'=>self::text($value['tenant']??null,256,'tenant'),'application'=>self::text($value['application']??null,256,'application')];
        $role=self::text($value['role']??'',128,'role',true); if($role!=='')$out['role']=$role;
        return $out;
    }

    private static function handoffScope(array $value): array {
        $scope=self::scope($value);
        foreach(['organization','tenant','application'] as $key) if(!isset($scope[$key])||$scope[$key]==='') throw new \InvalidArgumentException('exact handoff target scope required');
        return $scope;
    }

    private static function processRef(mixed $value): array {
        self::fields($value,['pid','process_start_boot_ns','cgroup_id'],'process');
        return ['pid'=>self::smallInt($value['pid']??null,2,0xffffffff,'pid'),'process_start_boot_ns'=>self::uint($value['process_start_boot_ns']??null,'process start',false),'cgroup_id'=>self::uint($value['cgroup_id']??null,'cgroup id',false)];
    }

    private static function operationShape(array $value): array {
        self::fields($value,['id','kind','outcome','database','secret'],'operation');
        $id=$value['id']??''; if($id!=='')$id=self::identifier($id);
        $kind=self::text($value['kind']??null,16,'operation kind');
        $outcome=self::text($value['outcome']??null,16,'operation outcome');
        if(!in_array($outcome,['attempt','success','denied','error'],true))throw new \InvalidArgumentException('invalid operation outcome');
        $out=[];if($id!=='')$out['id']=$id;$out['kind']=$kind;$out['outcome']=$outcome;
        if($kind==='secret' && isset($value['secret']) && !isset($value['database'])) {
            self::fields($value['secret'],['id','purpose','provider'],'secret');
            $s=$value['secret'];$out['secret']=['id'=>self::text($s['id']??null,512,'secret id'),'purpose'=>self::text($s['purpose']??null,512,'secret purpose'),'provider'=>self::text($s['provider']??null,512,'secret provider')];
        } elseif($kind==='database' && isset($value['database']) && !isset($value['secret'])) {
            $d=$value['database'];self::fields($d,['system','database','principal','object','verb','statement_shape','rows_known','bytes_known','rows_kind','result_state','rows','bytes'],'database');
            $db=[];foreach(['system','database','principal','object','verb'] as $key)$db[$key]=self::text($d[$key]??null,512,$key);
            $shape=$d['statement_shape']??'';if($shape!==''){if(!is_string($shape)||!preg_match('/^[0-9a-fA-F]{64}$/D',$shape))throw new \InvalidArgumentException('statement_shape must be SHA-256');$db['statement_shape']=$shape;}
            foreach(['rows_known','bytes_known'] as $key){$v=$d[$key]??false;if(!is_bool($v))throw new \InvalidArgumentException('invalid '.$key);if($v)$db[$key]=true;}
            $kindRows=self::text($d['rows_kind']??'',16,'rows_kind',true);$state=self::text($d['result_state']??'',16,'result_state',true);
            if($kindRows!==''&&!in_array($kindRows,['consumed','affected'],true))throw new \InvalidArgumentException('invalid rows_kind');
            if(($d['rows_known']??false)&&$kindRows==='')throw new \InvalidArgumentException('known rows require rows_kind');
            if($state!==''&&!in_array($state,['unknown','partial','complete'],true))throw new \InvalidArgumentException('invalid result_state');
            if($kindRows!=='')$db['rows_kind']=$kindRows;if($state!=='')$db['result_state']=$state;
            $rows=self::uint($d['rows']??0,'rows');$bytes=self::uint($d['bytes']??0,'bytes');
            if($rows->digits!=='0'&&!($d['rows_known']??false)||$bytes->digits!=='0'&&!($d['bytes_known']??false))throw new \InvalidArgumentException('counts require known flags');
            if($rows->digits!=='0')$db['rows']=$rows;if($bytes->digits!=='0')$db['bytes']=$bytes;
            if($outcome==='attempt' && (($d['rows_known']??false)||($d['bytes_known']??false)||$rows->digits!=='0'||$bytes->digits!=='0'||$state!==''))throw new \InvalidArgumentException('attempt cannot assert result measurements');
            $out['database']=$db;
        } else throw new \InvalidArgumentException('one supported logical resource required');
        return $out;
    }

    private static function http(array $value): array {
        $names=['status','status_source','handler_returned','canceled','hijacked','write_error','bytes_accepted','bytes_known','head_request','content_length_known','content_length'];
        self::fields($value,$names,'HTTP completion');$out=[];
        $out['status']=self::smallInt($value['status']??null,0,999,'HTTP status');$out['status_source']=self::text($value['status_source']??null,32,'status source',true);
        foreach(['handler_returned','canceled','hijacked','write_error','bytes_known','head_request','content_length_known'] as $key){$v=$value[$key]??false;if(!is_bool($v))throw new \InvalidArgumentException('invalid HTTP bool '.$key);$out[$key]=$v;}
        $out['bytes_accepted']=self::uint($value['bytes_accepted']??0,'bytes_accepted');$out['content_length']=self::uint($value['content_length']??0,'content_length');
        if($out['status_source']==='none'){if($out['status']!==0)throw new \InvalidArgumentException('status/source mismatch');}
        elseif(!in_array($out['status_source'],['explicit','implicit_write','implicit_flush','implicit_return'],true)||$out['status']===0)throw new \InvalidArgumentException('invalid HTTP status source');
        if(!in_array($out['status_source'],['none','explicit'],true)&&$out['status']!==200)throw new \InvalidArgumentException('implicit HTTP status must be 200');
        if(!$out['bytes_known']&&$out['bytes_accepted']->digits!=='0'||!$out['content_length_known']&&$out['content_length']->digits!=='0')throw new \InvalidArgumentException('unknown HTTP count asserted');
        return $out;
    }

    private static function httpOutcome(array $h): string {
        if($h['canceled'])return 'canceled';if(!$h['handler_returned']||$h['write_error'])return 'error';if($h['hijacked']||$h['status']===101||!$h['bytes_known'])return 'unknown';
        if(!$h['head_request']&&!in_array($h['status'],[204,304],true)&&$h['content_length_known']&&$h['content_length']->digits!==$h['bytes_accepted']->digits)return 'unknown';
        return $h['status']<200||$h['status']>=400?'error':'success';
    }

    private static function json(mixed $value): string {
        if ($value instanceof UInt64) return $value->digits;
        if ($value === null) return 'null';
        if (is_bool($value)) return $value ? 'true' : 'false';
        if (is_int($value)) { if($value<0)throw new \InvalidArgumentException('negative JSON integer');return (string)$value; }
        if (is_string($value)) {
            $encoded=json_encode($value,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_LINE_TERMINATORS|JSON_THROW_ON_ERROR);
            return str_replace(["<",">","&","\u{2028}","\u{2029}"],["\\u003c","\\u003e","\\u0026","\\u2028","\\u2029"],$encoded);
        }
        if (!is_array($value)) throw new \InvalidArgumentException('unsupported JSON value');
        if (array_is_list($value)) return '['.implode(',',array_map([self::class,'json'],$value)).']';
        $parts=[];foreach($value as $key=>$entry){if(!is_string($key))throw new \InvalidArgumentException('JSON object key must be a string');$parts[]=self::json($key).':'.self::json($entry);}return '{'.implode(',',$parts).'}';
    }

    private static function parseJSON(string $raw): array {
        if(strlen($raw)>self::MAX_FRAME||preg_match('//u',$raw)!==1)throw new TelemetryException('invalid or oversized UTF-8 JSON');
        $i=0;$members=0;$value=self::parseValue($raw,$i,0,$members);self::skipWS($raw,$i);if($i!==strlen($raw)||!is_array($value)||array_is_list($value))throw new TelemetryException('runtime JSON object and no trailing data required');return $value;
    }

    /** Test-only signer for byte-for-byte Go interoperability vectors. */
    public static function signFixtureRequest(string $raw): string {
        $request=self::parseJSON($raw);
        self::fields($request,['mode','frame','signer','seed'],'fixture request');
        if(($request['mode']??null)!=='sign'||!is_array($request['frame']??null)||!is_string($request['signer']??null)||!is_string($request['seed']??null))throw new TelemetryException('invalid signing fixture request');
        self::text($request['signer'],128,'signer');
        $frame=$request['frame'];
        self::fields($frame,['version','node_id','boot_id','scope','generation','process','session','sequence','event_boot_ns','http','end_outcome','stage','context','handoff_target','handoff_token','operation'],'frame');
        foreach(['version','generation','sequence','event_boot_ns'] as $key)if(!($frame[$key]??null) instanceof UInt64)throw new TelemetryException('fixture frame integer schema mismatch');
        $seed=base64_decode($request['seed'],true);
        if(!is_string($seed)||!in_array(strlen($seed),[32,64],true))throw new TelemetryException('fixture Ed25519 key length invalid');
        $pair=sodium_crypto_sign_seed_keypair(substr($seed,0,32));
        $secret=sodium_crypto_sign_secretkey($pair);sodium_memzero($pair);
        if(strlen($seed)===64&&!hash_equals($secret,$seed)){sodium_memzero($secret);sodium_memzero($seed);throw new TelemetryException('fixture Ed25519 key components disagree');}
        $signed=['frame'=>$frame,'signer'=>$request['signer'],'signature'=>''];
        try{$signature=sodium_crypto_sign_detached(self::DOMAIN.self::json($signed),$secret);}finally{sodium_memzero($secret);sodium_memzero($seed);}
        $signed['signature']=base64_encode($signature);
        $encoded=self::json($signed);
        if(strlen($encoded)>self::MAX_FRAME)throw new TelemetryException('fixture frame exceeds bound');
        return $encoded;
    }

    /** Test-only real-packet fixture; never intended for production key loading. */
    public static function sessionFixtureRequest(string $raw): string {
        $request=self::parseJSON($raw);
        self::fields($request,['mode','config','workflow','module','violation'],'fixture request');
        if(($request['mode']??null)!=='session'||!is_array($request['config']??null))throw new TelemetryException('invalid session fixture request');
        $c=$request['config'];
        self::fields($c,['socket','node_id','boot_id','scope','generation','process','signer','seed','expected_daemon_uid','timeout_ms'],'config');
        $process=$c['process']??null;self::fields($process,['pid','process_start_boot_ns','cgroup_id'],'process');
        $seed=base64_decode($c['seed']??'',true);if(!is_string($seed))throw new TelemetryException('invalid session fixture key');
        $runtime=new self([
            'socket'=>$c['socket']??null,'node_id'=>$c['node_id']??null,'boot_id'=>$c['boot_id']??null,
            'scope'=>$c['scope']??null,'generation'=>self::decimal($c['generation']??null),
            'process'=>['pid'=>getmypid(),'process_start_boot_ns'=>self::decimal($process['process_start_boot_ns']??null),'cgroup_id'=>self::decimal($process['cgroup_id']??null)],
            'signer'=>$c['signer']??null,'seed'=>$seed,'expected_daemon_uid'=>self::number($c['expected_daemon_uid']??null,0,0xffffffff),
            'timeout_ms'=>self::number($c['timeout_ms']??new UInt64('2000'),1,10000),
        ]);
        $workflow=self::text($request['workflow']??null,256,'workflow');$module=self::text($request['module']??null,256,'module');
        $secret=$request['violation']??false;if(!is_bool($secret))throw new TelemetryException('invalid fixture violation flag');
        try {
            $execution=$runtime->begin('job',$workflow,$module);$operationId=bin2hex(random_bytes(16));
            $meta=['id'=>$secret?'db/admin':'db/reader','purpose'=>$secret?'dump':'query','provider'=>'broker'];
            $runtime->operation($execution,['id'=>$operationId,'kind'=>'secret','outcome'=>'attempt','secret'=>$meta]);
            $runtime->operation($execution,['id'=>$operationId,'kind'=>'secret','outcome'=>'success','secret'=>$meta]);
            $runtime->end($execution,'success');
            return '{"ok":true,"errors":'.self::json($runtime->errors()).',"reports":4}';
        } finally { $runtime->close(); }
    }

    private static function decimal(mixed $value): string {
        if(!$value instanceof UInt64)throw new TelemetryException('exact JSON uint64 required');return $value->digits;
    }
    private static function number(mixed $value,int $min,int $max): int {
        if(!$value instanceof UInt64||strlen($value->digits)>10)throw new TelemetryException('bounded JSON integer required');$n=(int)$value->digits;if($n<$min||$n>$max)throw new TelemetryException('bounded JSON integer out of range');return $n;
    }

    private static function skipWS(string $raw,int &$i): void { $n=strlen($raw);while($i<$n&&str_contains(" \t\r\n",$raw[$i]))$i++; }
    private static function parseValue(string $raw,int &$i,int $depth,int &$members): mixed {
        if($depth>32)throw new TelemetryException('runtime JSON nesting limit exceeded');self::skipWS($raw,$i);$n=strlen($raw);if($i>=$n)throw new TelemetryException('truncated JSON');$c=$raw[$i];
        if($c==='"')return self::parseString($raw,$i);
        if($c==='{'){$i++;$out=[];self::skipWS($raw,$i);if($i<$n&&$raw[$i]==='}'){$i++;return $out;}while(true){self::skipWS($raw,$i);if($i>=$n||$raw[$i]!=='"')throw new TelemetryException('JSON object key required');$key=self::parseString($raw,$i);if(array_key_exists($key,$out))throw new TelemetryException('duplicate JSON field');self::skipWS($raw,$i);if($i>=$n||$raw[$i++]!==':')throw new TelemetryException('JSON colon required');if(++$members>4096)throw new TelemetryException('JSON member budget exceeded');$out[$key]=self::parseValue($raw,$i,$depth+1,$members);self::skipWS($raw,$i);if($i<$n&&$raw[$i]==='}'){$i++;return $out;}if($i>=$n||$raw[$i++]!==',')throw new TelemetryException('invalid JSON object delimiter');}}
        if($c==='['){$i++;$out=[];self::skipWS($raw,$i);if($i<$n&&$raw[$i]===']'){$i++;return $out;}while(true){if(++$members>4096)throw new TelemetryException('JSON member budget exceeded');$out[]=self::parseValue($raw,$i,$depth+1,$members);self::skipWS($raw,$i);if($i<$n&&$raw[$i]===']'){$i++;return $out;}if($i>=$n||$raw[$i++]!==',')throw new TelemetryException('invalid JSON array delimiter');}}
        foreach(['true'=>true,'false'=>false,'null'=>null] as $literal=>$result)if(substr($raw,$i,strlen($literal))===$literal){$i+=strlen($literal);return $result;}
        if(preg_match('/\G(?:0|[1-9][0-9]*)/A',substr($raw,$i),$m)!==1)throw new TelemetryException('only unsigned integer JSON numbers are accepted');$i+=strlen($m[0]);if($i<$n&&str_contains('.eE',$raw[$i]))throw new TelemetryException('floating JSON numbers are rejected');if(strlen($m[0])>20||strlen($m[0])===20&&strcmp($m[0],self::MAX_U64)>0)throw new TelemetryException('JSON uint64 overflow');return new UInt64($m[0]);
    }

    private static function parseString(string $raw,int &$i): string {
        $start=$i++;$n=strlen($raw);while($i<$n){$c=$raw[$i++];if($c==='"'){$decoded=json_decode(substr($raw,$start,$i-$start),true,4,JSON_THROW_ON_ERROR);if(!is_string($decoded))throw new TelemetryException('invalid JSON string');return $decoded;}if($c==='\\'){if($i>=$n)break;$i++;}}
        throw new TelemetryException('unterminated JSON string');
    }
}
