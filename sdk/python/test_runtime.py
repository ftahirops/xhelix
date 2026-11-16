import array
import base64
import contextlib
import dataclasses
import json
import os
import socket
import select
import signal
import tempfile
import threading
import time
import unittest
from unittest import mock

from xhelix_runtime import (
    DOMAIN, MAX_FRAME, MAX_UINT64, Database, Operation, Reporter, Secret,
    TelemetryError, Execution, _decode, go_json, normalize_frame, private_key, sign_frame,
)

SEED = bytes(range(32))


def frame():
    return {"node_id":"node", "boot_id":"01234567-89ab-cdef-0123-456789abcdef", "scope":{"organization":"org","tenant":"tenant","application":"shop","role":"web"}, "generation":2**63+7, "process":{"pid":42,"process_start_boot_ns":2**63+8,"cgroup_id":99}, "session":"01"*16, "sequence":1, "event_boot_ns":2**63+9, "stage":"begin", "context":{"id":"02"*16,"begin_sequence":1,"kind":"job","workflow":"job<>&\u2028\u2029","module":"orders"}}


class PacketServer:
    def __init__(self, reply=None):
        self.directory=tempfile.TemporaryDirectory()
        self.path=self.directory.name+"/runtime.sock"
        self.socket=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
        self.socket.bind(self.path);self.socket.listen(4);self.socket.settimeout(0.1)
        self.stop=threading.Event();self.frames=[];self.errors=[];self.reply=reply
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()

    def run(self):
        connection_number=0
        while not self.stop.is_set():
            try: connection,_=self.socket.accept()
            except socket.timeout: continue
            except OSError: return
            connection_number+=1
            try:
                connection.settimeout(1)
                connection.send(go_json({"version":1,"session":f"{connection_number:032x}","max_frame":MAX_FRAME}))
                while not self.stop.is_set():
                    try: raw,ancillary,flags,_=connection.recvmsg(MAX_FRAME+1,socket.CMSG_SPACE(12))
                    except socket.timeout: continue
                    if not raw: break
                    if flags or len(ancillary)!=1: raise AssertionError("missing packet credentials")
                    signed=_decode(raw)
                    signature=base64.b64decode(signed["signature"],validate=True)
                    unsigned=dict(signed);unsigned["signature"]=""
                    private_key(SEED).public_key().verify(signature,DOMAIN+go_json(unsigned))
                    self.frames.append(signed["frame"])
                    response={"sequence":signed["frame"]["sequence"],"accepted":True}
                    if self.reply: response=self.reply(signed["frame"],connection_number,response)
                    if response is None: break
                    connection.send(go_json(response))
            except (BrokenPipeError,ConnectionResetError): pass
            except Exception as exc: self.errors.append(exc)
            finally: connection.close()

    def reporter(self,**overrides):
        config={"socket_path":self.path,"node_id":"node","boot_id":"01234567-89ab-cdef-0123-456789abcdef","scope":{"organization":"org","tenant":"tenant","application":"shop","role":"web"},"generation":2**63+7,"process":{"pid":os.getpid(),"process_start_boot_ns":10,"cgroup_id":99},"signer":"adapter","seed":SEED,"expected_daemon_uid":os.geteuid(),"timeout":0.5}
        config.update(overrides);return Reporter(**config)

    def close(self):
        self.stop.set();self.socket.close();self.thread.join(2);self.directory.cleanup()
        if self.thread.is_alive(): raise AssertionError("server did not join")
        if self.errors: raise self.errors[0]

    def __enter__(self):return self
    def __exit__(self,*_):self.close()


class CanonicalTests(unittest.TestCase):
    def test_exact_uint64_and_go_escaping(self):
        signed=sign_frame(frame(),"adapter",SEED)
        raw=go_json(signed)
        self.assertIn(str(2**63+7).encode(),raw)
        self.assertIn(b"job\\u003c\\u003e\\u0026\\u2028\\u2029",raw)
        self.assertNotIn(b"<",raw)
        signature=base64.b64decode(signed["signature"])
        signed["signature"]=""
        private_key(SEED).public_key().verify(signature,DOMAIN+go_json(signed))
        for value in (True,2.5,-1,MAX_UINT64+1):
            bad=frame();bad["generation"]=value
            with self.assertRaises(ValueError):sign_frame(bad,"adapter",SEED)

    def test_omit_zero_fields_and_preserve_known_zero(self):
        f=frame();f["sequence"]=2;f["stage"]="operation"
        f["operation"]={"id":"03"*16,"kind":"database","outcome":"success","database":{"system":"postgres","database":"shop","principal":"reader","object":"orders","verb":"SELECT","rows_known":True,"rows_kind":"consumed","result_state":"complete","rows":0}}
        signed=sign_frame(f,"adapter",SEED)
        database=signed["frame"]["operation"]["database"]
        self.assertNotIn("rows",database);self.assertTrue(database["rows_known"])
        self.assertNotIn("bytes_known",database)
        self.assertNotIn("http",signed["frame"])
        del f["scope"]["role"]
        self.assertNotIn("role",sign_frame(f,"adapter",SEED)["frame"]["scope"])

    def test_schema_rejects_values_or_unbounded_metadata(self):
        for key in ("sql","parameters","value","secret_bytes"):
            f=frame();f[key]="never a telemetry field"
            with self.assertRaises(ValueError):sign_frame(f,"adapter",SEED)
        for metadata in (Database("p","d","u","o","SELECT",rows=1),Database("p","d","u","o","SELECT",statement_shape="aa "*21+"a")):
            with self.assertRaises(ValueError):metadata.wire()
        with self.assertRaises(ValueError):Secret("x\n","purpose","provider").wire()
        with self.assertRaises(ValueError):private_key(SEED+bytes(32))
        with self.assertRaises(ValueError):_decode(b'{"accepted":true,"accepted":false}')


@unittest.skipUnless(os.name=="posix" and hasattr(socket,"SOCK_SEQPACKET"),"Linux Unix packets required")
class TransportTests(unittest.TestCase):
    def test_real_packets_explicit_contexts_and_private_values(self):
        with PacketServer() as server,server.reporter() as reporter:
            a=reporter.begin("job","job<>&\u2028","orders")
            b=reporter.begin("request","GET /orders","orders")
            actual=b"SECRET VALUE NEVER SENT"
            self.assertEqual(reporter.observe_secret(a,Secret("db/reader","query","broker"),lambda:actual),actual)
            reporter.end(b);reporter.end(a)
            self.assertEqual(reporter.errors,0)
            self.assertNotEqual(a.id,b.id)
            self.assertNotIn(actual,go_json(server.frames))
            self.assertEqual([f["stage"] for f in server.frames],["begin","begin","operation","operation","end","end"])
            self.assertEqual(server.frames[0]["generation"],2**63+7)
            self.assertEqual(server.frames[2]["context"]["id"],a.id)
            self.assertEqual(server.frames[4]["context"]["id"],b.id)

    def test_authenticated_one_use_handoff_token_round_trip(self):
        token = "ab" * 16
        consumed = set()

        def reply(f, connection, response):
            if f["stage"] == "handoff":
                response["handoff_token"] = token
            elif f["stage"] == "begin" and f.get("handoff_token"):
                if f["handoff_token"] in consumed:
                    return {"sequence":f["sequence"], "accepted":False, "error":"handoff token already consumed"}
                consumed.add(f["handoff_token"])
            return response

        with PacketServer(reply) as server, server.reporter() as reporter:
            parent = reporter.begin("job", "dispatch", "worker")
            target = {"organization":"org", "tenant":"tenant", "application":"worker", "role":"batch"}
            issued = reporter.handoff(parent, target)
            self.assertEqual(issued, token)
            reporter.end(parent)
            reporter.close()
            # Queue only the opaque value; a reporter configured for the
            # explicitly delegated workload scope consumes it.
            with server.reporter(scope=target) as child_reporter:
                child = child_reporter.begin_with_handoff("job", "dispatch", "worker", issued)
                child_reporter.end(child)
            with server.reporter(scope=target) as replay_reporter:
                with self.assertRaises(TelemetryError):
                    replay_reporter.begin_with_handoff("job", "dispatch", "worker", issued)
            handoff_frame = server.frames[1]
            child_frame = server.frames[3]
            self.assertEqual(handoff_frame["stage"], "handoff")
            self.assertEqual(handoff_frame["handoff_target"], target)
            self.assertNotIn("handoff_token", handoff_frame)
            self.assertEqual(child_frame["stage"], "begin")
            self.assertEqual(child_frame["handoff_token"], token)
            replay_frame = server.frames[5]
            self.assertEqual(replay_frame["handoff_token"], token)
            # Ordinary trace/request identifiers cannot be supplied as authority.
            with self.assertRaises(ValueError):
                reporter.begin_with_handoff("job", "dispatch", "worker", "request-123")

    def test_handoff_requires_ack_token_and_rejects_unexpected_tokens(self):
        def no_token(f, connection, response):
            return response

        with PacketServer(no_token) as server, server.reporter() as reporter:
            parent = reporter.begin("job", "dispatch", "worker")
            with self.assertRaises(TelemetryError):
                reporter.handoff(parent, {"organization":"org", "tenant":"tenant", "application":"shop"})
            self.assertTrue(parent._invalid.is_set())

        def unexpected(f, connection, response):
            if f["stage"] != "handoff": response["handoff_token"] = "ab" * 16
            return response

        with PacketServer(unexpected) as server, server.reporter() as reporter:
            with self.assertRaises(TelemetryError):
                reporter.begin("job", "dispatch", "worker")

    def test_handoff_schema_is_stage_bound_and_scope_bounded(self):
        f = frame()
        f["stage"] = "handoff"
        with self.assertRaises(ValueError):
            sign_frame(f, "adapter", SEED)
        f["handoff_target"] = {"organization":"org", "tenant":"tenant", "application":"shop"}
        self.assertEqual(sign_frame(f, "adapter", SEED)["frame"]["stage"], "handoff")
        f["handoff_target"]["secret"] = "forbidden"
        with self.assertRaises(ValueError):
            sign_frame(f, "adapter", SEED)

    def test_uncertain_ack_invalidates_all_handles_and_never_replays(self):
        def reply(f,connection,response):
            if connection==1 and f["stage"]=="operation":return {"sequence":f["sequence"]+1,"accepted":True}
            return response
        with PacketServer(reply) as server,server.reporter() as reporter:
            a=reporter.begin("job","one","orders");b=reporter.begin("job","two","orders")
            with self.assertRaises(TelemetryError):reporter.operation(a,Operation("secret","attempt","03"*16,secret=Secret("db/reader","query","broker")))
            with self.assertRaises(TelemetryError):reporter.end(b)
            fresh=reporter.begin("job","new","orders");reporter.end(fresh)
            self.assertEqual([f["stage"] for f in server.frames],["begin","begin","operation","begin","end"])
            self.assertNotEqual(a.session,fresh.session)

    def test_invalidation_during_end_ack_cannot_return_clean_success(self):
        end_seen, release_ack = threading.Event(), threading.Event()
        results = []

        def reply(f, connection, response):
            if f["stage"] == "end":
                end_seen.set()
                if not release_ack.wait(2):
                    raise AssertionError("blocked acknowledgement was not released")
            return response

        with PacketServer(reply) as server, server.reporter(timeout=3) as reporter:
            handle = reporter.begin("job", "one", "orders")

            def end():
                try:
                    reporter.end(handle)
                    results.append(None)
                except Exception as exc:
                    results.append(exc)

            thread = threading.Thread(target=end, daemon=True)
            thread.start()
            try:
                self.assertTrue(end_seen.wait(1), "end packet never reached server")
                with self.assertRaises(ValueError):
                    reporter.operation(handle, object())
                self.assertTrue(handle._invalid.is_set())
            finally:
                release_ack.set()
                thread.join(4)
            self.assertFalse(thread.is_alive(), "end call did not terminate")
            self.assertEqual(len(results), 1)
            self.assertIsInstance(results[0], TelemetryError)
            self.assertIsNone(reporter._socket)
            # Sending the end preceded invalidation; its accepted packet cannot
            # be recalled. Only the local clean-success claim is rejected.
            self.assertEqual([f["stage"] for f in server.frames], ["begin", "end"])
            with self.assertRaises(TelemetryError):
                reporter.end(handle)
            fresh = reporter.begin("job", "new", "orders")
            reporter.end(fresh)
            self.assertNotEqual(handle.session, fresh.session)

    def test_wrong_daemon_uid_and_failed_wrappers_preserve_application_behavior(self):
        with PacketServer() as server,server.reporter(expected_daemon_uid=os.geteuid()+1) as reporter:
            with self.assertRaises(TelemetryError):reporter.ping()
            with reporter.job("job","orders") as work:
                self.assertIsNone(work)
                self.assertEqual(reporter.observe_secret(work,Secret("db/reader","query","broker"),lambda:42),42)
            self.assertGreater(reporter.errors,0)

    def test_malformed_ack_schema_invalidates_execution(self):
        def reply(f,connection,response):
            if f["stage"]=="heartbeat":return {"sequence":f["sequence"],"accepted":True,"error":{}}
            return response
        with PacketServer(reply) as server,server.reporter() as reporter:
            work=reporter.begin("job","one","orders")
            with self.assertRaises(TelemetryError):reporter.keepalive(work)
            self.assertTrue(work._invalid.is_set())
        with self.assertRaises(ValueError):_decode(b'{"nested":'+b'['*2000+b'0'+b']'*2000+b'}')

    def test_business_exception_is_preserved_and_completion_is_error(self):
        with PacketServer() as server,server.reporter() as reporter:
            sentinel=RuntimeError("business failure")
            with self.assertRaises(RuntimeError) as caught:
                with reporter.job("job","orders") as work:
                    reporter.observe_secret(work,Secret("db/reader","query","broker"),lambda:(_ for _ in ()).throw(sentinel))
            self.assertIs(caught.exception,sentinel)
            self.assertEqual(server.frames[-1]["end_outcome"],"error")
            self.assertEqual(server.frames[-2]["operation"]["outcome"],"error")

    def test_operation_pairing_and_ended_contexts_cannot_be_reused(self):
        with PacketServer() as server,server.reporter() as reporter:
            work=reporter.begin("job","one","orders")
            with self.assertRaises(TelemetryError):reporter.operation(work,Operation("secret","success","03"*16,secret=Secret("db/reader","query","broker")))
            with self.assertRaises(TelemetryError):reporter.end(work)
            work=reporter.begin("job","two","orders");reporter.end(work)
            with self.assertRaises(TelemetryError):reporter.keepalive(work)

    def test_database_pairing_preserves_row_kind_and_exact_counts(self):
        with PacketServer() as server,server.reporter() as reporter:
            work=reporter.begin("job","one","orders")
            attempt=Database("postgres","shop","reader","orders","SELECT",rows_kind="consumed")
            result=dataclasses.replace(attempt,rows_known=True,rows=2**63+7,result_state="complete")
            reporter.operation(work,Operation("database","attempt","03"*16,database=attempt))
            reporter.operation(work,Operation("database","success","03"*16,database=result))
            reporter.end(work)
            self.assertEqual(server.frames[2]["operation"]["database"]["rows"],2**63+7)
            work=reporter.begin("job","two","orders")
            reporter.operation(work,Operation("database","attempt","04"*16,database=attempt))
            with self.assertRaises(TelemetryError):
                reporter.operation(work,Operation("database","success","04"*16,database=dataclasses.replace(result,rows_kind="affected")))

    def test_seed_requires_bounded_bytes_before_coercion(self):
        class Coercible:
            def __bytes__(self):raise AssertionError("unvalidated key coercion")
        with PacketServer() as server:
            for bad in (32,True,"seed",bytearray(32),Coercible()):
                with self.assertRaises(ValueError):server.reporter(seed=bad)

    def test_fork_rejection_never_acquires_inherited_locks(self):
        # No server or background thread is needed to prove the rejection path.
        reporter=Reporter(socket_path="/run/not-used.sock",node_id="node",boot_id="boot",scope={"organization":"org","tenant":"tenant","application":"app"},generation=1,process={"pid":os.getpid(),"process_start_boot_ns":1,"cgroup_id":1},signer="adapter",seed=SEED,expected_daemon_uid=os.geteuid())
        handle=Execution(reporter,"01"*16,"02"*16,1,"job","one","orders")
        locks=(reporter._error_lock,reporter._lock,reporter._closed._cond,handle._invalid._cond)
        for lock in locks:lock.acquire()
        read,write=os.pipe();pid=os.fork()
        if pid==0:
            try:
                os.close(read)
                try:reporter.keepalive(handle)
                except TelemetryError:pass
                else:os._exit(2)
                reporter._failure(handle)
                if reporter.errors<1:os._exit(3)
                reporter.close()
                os.write(write,b"ok")
                os._exit(0)
            except BaseException:os._exit(4)
        os.close(write)
        try:
            ready,_,_=select.select([read],[],[],5)
            if not ready:
                os.kill(pid,signal.SIGKILL)
                self.fail("fork rejection blocked on inherited synchronization")
            self.assertEqual(os.read(read,2),b"ok")
        finally:
            os.close(read)
            _,status=os.waitpid(pid,0)
            for lock in reversed(locks):lock.release()
            reporter.close()
        self.assertEqual(os.waitstatus_to_exitcode(status),0)

    def test_bad_metadata_does_not_change_secret_fetch_result_or_exception(self):
        with PacketServer() as server,server.reporter() as reporter:
            with reporter.job("one","orders") as work:
                self.assertEqual(reporter.observe_secret(work,object(),lambda:42),42)
            sentinel=RuntimeError("application error")
            with self.assertRaises(RuntimeError) as caught:
                with reporter.job("two","orders") as work:
                    reporter.observe_secret(work,object(),lambda:(_ for _ in ()).throw(sentinel))
            self.assertIs(caught.exception,sentinel)

    def test_packet_credentials_missing_and_passed_fds_are_rejected(self):
        with PacketServer() as server,server.reporter() as reporter:
            left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            try:
                right.send(b"{}")
                with self.assertRaises(TelemetryError):reporter._receive(left,time.monotonic()+1)
                left.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
                read,write=os.pipe()
                try:
                    right.sendmsg([b"{}"],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[read]))])
                    real_close=os.close;closed=[]
                    def close(fd):closed.append(fd);real_close(fd)
                    with mock.patch("xhelix_runtime.os.close",close):
                        with self.assertRaises(TelemetryError):reporter._receive(left,time.monotonic()+1)
                    self.assertTrue(closed)
                    for fd in closed:
                        with self.assertRaises(OSError):os.fstat(fd)
                finally:os.close(read);os.close(write)
            finally:left.close();right.close()

    def test_packet_size_and_sequence_bounds(self):
        with PacketServer() as server,server.reporter() as reporter:
            work=reporter.begin("job","one","orders")
            reporter._sequence=MAX_UINT64
            with self.assertRaises(TelemetryError):reporter.keepalive(work)
        with PacketServer() as server,server.reporter() as reporter:
            left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            try:
                left.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
                right.send(b"x"*(MAX_FRAME+2))
                with self.assertRaises(TelemetryError):reporter._receive(left,time.monotonic()+1)
            finally:left.close();right.close()


if __name__=="__main__":unittest.main()
