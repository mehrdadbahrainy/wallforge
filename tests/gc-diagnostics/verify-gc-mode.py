#!/usr/bin/env python3
"""Disposable native GC-mode verification; no output of other process environment."""
import argparse,json,os,pathlib,socket,subprocess
p=argparse.ArgumentParser();p.add_argument('mode',choices=['server','workstation']);a=p.parse_args()
assert os.geteuid()==0 and os.environ.get('WALLFORGE_DISPOSABLE_VM')=='1' and socket.gethostname()=='wf-native' and not pathlib.Path('/.dockerenv').exists()
assert subprocess.run(['systemd-detect-virt'],capture_output=True,check=False).returncode==0
pid=int(subprocess.check_output(['systemctl','show','wallforge-api','--property=MainPID','--value'],text=True).strip());assert pid>0
values={}
for entry in pathlib.Path('/proc',str(pid),'environ').read_bytes().split(b'\0'):
    if entry.startswith((b'DOTNET_gcServer=',b'COMPlus_gcServer=')):
        k,v=entry.split(b'=',1);values[k.decode()]=v.decode()
config=json.loads(pathlib.Path('/opt/wallforge/api/WallForge.Api.runtimeconfig.json').read_text())
assert config['runtimeOptions']['configProperties']['System.GC.Server'] is True
if a.mode=='server':assert not values
else:assert values=={'DOTNET_gcServer':'0'}
# The separate probe has the same server-default runtime configuration and .NET runtime,
# and receives the same explicit override; actual API process env was checked above.
command=['runuser','-u','wallforge-api','--','env','DOTNET_ROOT=/opt/wf17-runtime']
if a.mode=='workstation':command.append('DOTNET_gcServer=0')
command+=['/opt/wf17-runtime/dotnet','/opt/wf-gc-probe/GcProbe.dll']
actual=json.loads(subprocess.check_output(command,text=True));assert actual['serverGC']==(a.mode=='server') and actual['processorCount']>=2,actual
print(json.dumps({'mode':a.mode,'apiRuntimeConfigServerDefault':True,'apiGcOverride':values,'sameRuntimeProbe':actual,'apiPid':pid}),flush=True)
