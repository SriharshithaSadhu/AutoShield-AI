"""Finite already-written stdout must survive a concurrent stop request."""
import io,threading
from autoshield.network.providers import TsharkPacketProvider

def test_stop_drains_buffered_metadata_until_eof(monkeypatch):
    blocked=threading.Event();release=threading.Event()
    class Pipe:
        def __init__(self):self.lines=iter(('one\n','two\n',''))
        def readline(self,*args):
            blocked.set();assert release.wait(2)
            return next(self.lines,'')
    class Process:
        pid=999999
        stdout=Pipe();stderr=io.StringIO('')
        exited=False
        def poll(self):return 0 if self.exited else None
        def terminate(self):self.exited=True;release.set()
        def wait(self,timeout=None):return 0
    class Parent:
        def children(self,recursive=False):return []
    monkeypatch.setattr('autoshield.network.providers.tshark_binary',lambda:'fixture-only')
    monkeypatch.setattr('autoshield.network.providers.subprocess.Popen',lambda *a,**k:Process())
    monkeypatch.setattr('autoshield.network.providers.psutil.Process',lambda pid:Parent())
    monkeypatch.setattr('autoshield.network.providers.parse_tshark_fields',lambda line,session:line.strip())
    provider=TsharkPacketProvider('fixture0',authorized=True)
    provider.start();assert blocked.wait(2)
    provider.stop()
    assert provider.health()['parsed_packets']==2
    assert provider.health()['metadata_reader_finished']
    assert [v[0] for v in provider.poll()]==['one','two']
