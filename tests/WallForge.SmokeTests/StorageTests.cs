using WallForge.Api;
internal static class StorageTests
{
    internal static async Task RunAsync(Action<bool,string> verify)
    {
        const string host = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:2 / /data\\040disk rw - ext4 /dev/sda2 rw\n3 1 8:2 / /alias rw - ext4 /dev/sda2 rw\n4 1 0:45 / /remote rw - nfs server:/share rw\n5 1 0:46 / /tmp rw - tmpfs tmpfs rw\n6 1 8:3 / /home rw - ext4 /dev/sda3 rw\n";
        string service = host.Replace("6 1 8:3 / /home rw - ext4 /dev/sda3 rw", "6 1 0:99 / /home ro - tmpfs tmpfs ro");
        var disk = new StorageDevice("sda","8:0","disk",1000,null,[],"unknown");
        var fixture = new[]{disk,new StorageDevice("sda1","8:1","partition",100,"sda",[],"unknown"),new StorageDevice("sda2","8:2","partition",200,"sda",[],"unknown"),new StorageDevice("sdb","8:16","disk",500,null,[],"unknown")};
        var paths = new List<string>();
        var reads = new List<string>();
        var inspector = new StorageInspector((path,_)=>{reads.Add(path);return path switch{"/proc/1/comm"=>"systemd\n","/proc/1/mountinfo"=>host,"/proc/self/mountinfo"=>service,_=>null};},
            ()=>fixture,(mount,_)=>{paths.Add(mount.Path);return Task.FromResult(StorageInspector.ParseStat("4096 100 40 30 80 20"));});
        var result=await inspector.CollectAsync("native",default);
        verify(result.MountState=="observed"&&result.Filesystems.Length==4&&result.VirtualMounts==1,"native mounts, nonphysical mount count");
        var data=result.Filesystems.Single(x=>x.DeviceId=="8:2");
        verify(data.Mounts.Length==2&&data.Mounts.Any(m=>m.Path=="/data disk")&&data.MeasurementState=="measured"&&paths.SequenceEqual(new[]{"/","/alias"}),"aliases measured once; protected and remote mounts not probed");
        verify(data.Usage is {TotalBytes:409600,UsedBytes:245760,FreeBytes:163840,AvailableBytes:122880,ReservedBytes:40960,TotalInodes:80,FreeInodes:20},"exact capacity and inode arithmetic");
        verify(result.Filesystems.Single(x=>x.DeviceId=="0:45") is {Source:null,Usage:null,MeasurementState:"not-probed"}&&result.Filesystems.Single(x=>x.DeviceId=="8:3").MeasurementState=="not-visible","remote source suppressed, masked mount unknown");
        verify(result.Devices.Single(x=>x.Name=="sda").MountState=="related"&&result.Devices.Single(x=>x.Name=="sda1").MountState=="direct"&&result.Devices.Single(x=>x.Name=="sdb").MountState=="not-observed","observed topology and unmounted device");
        paths.Clear();reads.Clear();
        var unknown = new StorageInspector((_,_)=>{throw new InvalidOperationException("container read");},()=>throw new InvalidOperationException("container devices"),(_,_)=>throw new InvalidOperationException("container probe"),_=>Task.FromResult("container"));
        verify((await unknown.CollectAsync("native",default)).Scope=="container","native mode alone cannot disclose another known container's blocks");
        var remote = new StorageInspector((path,_)=>path switch{"/proc/1/comm"=>"systemd\n","/proc/1/mountinfo"=>host,"/proc/self/mountinfo"=>service,_=>null},()=>fixture,async (mount,ct)=>{if(mount.Type=="nfs")await Task.Delay(Timeout.Infinite,ct);return null;});
        using var bound = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        verify((await remote.CollectAsync("native",bound.Token)).Filesystems.Single(f=>f.DeviceId=="0:45").MeasurementState=="not-probed"&&!bound.IsCancellationRequested,"remote stall probe never dispatched");
        verify((await inspector.CollectAsync("container",default)).Scope=="container"&&paths.Count==0&&reads.Count==0,"container never inspects host data");
        verify(StorageInspector.ParseMountInfo(host.Replace("/alias","/../escape")) is null&&StorageInspector.ParseMountInfo(host.Replace("/alias","/broken\\012name")) is null&&StorageInspector.ParseMountInfo(host.TrimEnd()) is null,"malformed/traversal/control/incomplete mountinfo rejected");
        verify(StorageInspector.ParseStat("4096 100 101 30 80 20") is null&&StorageInspector.ParseStat("4096 100 40 41 80 20") is null&&StorageInspector.ParseStat("4096 100 40 30 0 0")?.TotalInodes is null,"invalid arithmetic and unavailable inodes explicit");
        if (OperatingSystem.IsLinux())
        {
            var pending = new TaskCompletionSource<StorageUsage?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var held = new StorageInspector((path,_)=>path switch{"/proc/1/comm"=>"systemd\n","/proc/1/mountinfo"=>host,"/proc/self/mountinfo"=>service,_=>null},()=>fixture,(_,_)=>pending.Task);
            var first=held.SampleAsync(new DeploymentMode(false,false),default);
            verify(await held.SampleAsync(new DeploymentMode(false,false),default) is null,"one storage sample in flight, contention immediately refused");
            pending.SetResult(null); verify(await first is not null,"first storage sample completes");
            var clock=System.Diagnostics.Stopwatch.StartNew();
            var blocked=await new StorageInspector().RunFixedAsync("/usr/bin/python3",["-I","-c","import time; time.sleep(10)"],default);
            verify(blocked is null && clock.Elapsed>=TimeSpan.FromMilliseconds(250) && clock.Elapsed<TimeSpan.FromSeconds(2),"hard child deadline without waiting for pipe EOF");
            var childInfo=new System.Diagnostics.ProcessStartInfo("/usr/bin/python3"){UseShellExecute=false};
            foreach(var arg in new[]{"-I","-c","import time; time.sleep(10)"}) childInfo.ArgumentList.Add(arg);
            System.Diagnostics.Process? child=System.Diagnostics.Process.Start(childInfo);
            try
            {
                verify(child is not null && StorageInspector.IsProbeStalled(ref child),"live previously stalled child prevents a second probe");
                child!.Kill(); await child.WaitForExitAsync();
                verify(!StorageInspector.IsProbeStalled(ref child)&&child is null,"exited stalled child is reaped before next read");
            }
            finally { if(child is not null){if(!child.HasExited)child.Kill();child.Dispose();} }
        }
        var noMountInfo = new StorageInspector((path,_)=>path=="/proc/1/comm"?"systemd\n":null,()=>fixture,(_,_)=>throw new InvalidOperationException("invalid mountinfo probe"));
        var missingHost=await noMountInfo.CollectAsync("native",default);
        verify(missingHost is {MountState:"unavailable",DeviceState:"observed",Filesystems.Length:0}&&missingHost.Devices.All(d=>d.MountState=="unknown"),"missing host mountinfo refuses measurements but retains raw inventory without inferring unmounted");
        var missingService=new StorageInspector((path,_)=>path switch{"/proc/1/comm"=>"systemd\n","/proc/1/mountinfo"=>host,_=>null},()=>fixture,(_,_)=>throw new InvalidOperationException("missing service mountinfo probe"));
        var partial=await missingService.CollectAsync("native",default);
        verify(partial.MountState=="observed"&&partial.Filesystems.Any(f=>f.Mounts.Any(m=>m.IsSystemRoot))&&partial.Filesystems.All(f=>f.Usage is null)&&partial.Filesystems.Single(f=>f.DeviceId=="8:1").MeasurementState=="not-visible","host inventory retained when service mountinfo missing; all capacity explicitly unknown");
        var cancelledProbe=new StorageInspector((path,_)=>path switch{"/proc/1/comm"=>"systemd\n","/proc/1/mountinfo"=>host,"/proc/self/mountinfo"=>service,_=>null},()=>fixture,(_,_)=>throw new OperationCanceledException());
        verify((await cancelledProbe.CollectAsync("native",default)).Filesystems.Single(f=>f.DeviceId=="8:1") is {Usage:null,MeasurementState:"unavailable"},"local probe cancellation does not fabricate capacity");
        verify(StorageInspector.ParseMountInfo(host.Replace("2 1 8:2","1 1 8:2")) is null &&
               StorageInspector.ParseMountInfo(host.Replace("8:1","invalid")) is null &&
               StorageInspector.ParseMountInfo(host.Replace("ext4","ext4$")) is null,"malformed mount id, device and type denied");
        var pseudo = host+"77 1 0:4 net:[4026531234] /run/netns/wf-test rw - nsfs nsfs rw\n";
        verify(StorageInspector.ParseMountInfo(pseudo)?.Last() is {Type:"nsfs",Root:"<namespace>",Path:"/run/netns/wf-test"},"kernel non-directory namespace mount root retained safely, never displayed as storage");
        verify(StorageInspector.ParseMountInfo(pseudo.Replace(" - nsfs nsfs"," - ext4 /dev/sdz")) is null &&
               StorageInspector.ParseMountInfo(pseudo.Replace("net:[4026531234]","net:[bad]")) is null &&
               StorageInspector.ParseMountInfo(pseudo.Replace("/run/netns/wf-test","/")) is null,"opaque roots permitted only for valid non-root nsfs pseudo mounts");
        verify(StorageInspector.IsNamespaceRoot("mnt:[4]") && StorageInspector.IsNamespaceRoot("pid_for_children:[123]") &&
               !StorageInspector.IsNamespaceRoot("bad:[4]") && !StorageInspector.IsNamespaceRoot("net:[]") &&
               !StorageInspector.IsNamespaceRoot("net:[-1]") && !StorageInspector.IsNamespaceRoot("net:[1") &&
               !StorageInspector.IsNamespaceRoot(new string('x',100)),"namespace syntax exact and bounded");
        var namespaceInventory=new StorageInspector((path,_)=>path switch{"/proc/1/comm"=>"systemd\n","/proc/1/mountinfo"=>pseudo,"/proc/self/mountinfo"=>service,_=>null},()=>fixture,(mount,_)=>{if(mount.Type=="nsfs")throw new InvalidOperationException("namespace probe");return Task.FromResult(StorageInspector.ParseStat("4096 100 40 30 80 20"));});
        var namespaceSample=await namespaceInventory.CollectAsync("native",default);
        verify(namespaceSample.MountState=="observed"&&namespaceSample.VirtualMounts==2&&namespaceSample.Filesystems.All(f=>f.FileSystem!="nsfs"),"valid namespace pseudo row cannot suppress ordinary capacity or be probed");
        var regexClock=System.Diagnostics.Stopwatch.StartNew();
        var validNames=new[]{"nvme0n1p2","dm-0","cciss!c0d0","md_raid+1","a.b",new string('a',128)};
        var invalidNames=new string?[]{null,"",".","..","a/b","a\\b","bad name","دیسک",new string('a',129),new string('a',20000)+"!"};
        verify(validNames.All(StorageInspector.IsSafeDeviceName)&&invalidNames.All(n=>!StorageInspector.IsSafeDeviceName(n)),"device name exact positive/negative and adversarial lengths");
        verify(StorageInspector.ParseMountInfo(host.Replace("8:1","4294967295:4294967295")) is not null &&
               StorageInspector.ParseMountInfo(host.Replace("8:1","42949672950:1")) is null &&
               StorageInspector.ParseMountInfo(host.Replace("8:1",new string('8',20000)+":1")) is null &&
               StorageInspector.ParseMountInfo(host.Replace("ext4",new string('x',65))) is null &&
               StorageInspector.ParseMountInfo(host.Replace("ext4","fuse.sshfs")) is not null,"device/type syntax exact and adversarial input bounded");
        verify(StorageInspector.ParseMountInfo(host.Replace("/dev/sda1","/dev/mapper/wf-foo+."))?.First().Source=="/dev/mapper/wf-foo+." &&
               StorageInspector.ParseMountInfo(host.Replace("/dev/sda1","user@server:/secret"))?.First().Source is null &&
               StorageInspector.ParseMountInfo(host.Replace("/dev/sda1","/dev/"+new string('a',241)))?.First().Source is null &&
               StorageInspector.ParseMountInfo(host.Replace("/dev/sda1","/dev/"+new string('a',20000)+"@"))?.First().Source is null &&
               regexClock.Elapsed<TimeSpan.FromSeconds(2),"equivalent source acceptance/redaction and bounded adversarial regex");
        verify(StorageInspector.ReadBounded(Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"),"absent"),32) is null,"read failure explicit");
        verify(StorageInspector.ReadDevices(()=>throw new IOException("fixture disappeared")) is null,"device enumeration failure explicit");
        verify(StorageInspector.ScopeFromDetection((1,"none"))=="native"&&StorageInspector.ScopeFromDetection((0,"lxc"))=="container"&&StorageInspector.ScopeFromDetection((2,"error"))=="unknown"&&StorageInspector.ScopeFromDetection(null)=="unknown","container detection does not infer a native scope on errors");
        var calls=0;
        var moved=new StorageInspector((path,_)=>path switch{"/proc/1/comm"=>"systemd\n","/proc/1/mountinfo"=>++calls==1?host:host.Replace("/alias","/new"),"/proc/self/mountinfo"=>service,_=>null},()=>null,(_,_)=>Task.FromResult<StorageUsage?>(null));
        verify((await moved.CollectAsync("native",default)) is {MountState:"changed-retry",DeviceState:"unavailable",Filesystems.Length:0},"topology changed invalidates all measurements");
    }
}
