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
            verify(blocked is null && clock.Elapsed<TimeSpan.FromSeconds(2),"hard child deadline without waiting for pipe EOF");
        }
        var calls=0;
        var moved=new StorageInspector((path,_)=>path switch{"/proc/1/comm"=>"systemd\n","/proc/1/mountinfo"=>++calls==1?host:host.Replace("/alias","/new"),"/proc/self/mountinfo"=>service,_=>null},()=>null,(_,_)=>Task.FromResult<StorageUsage?>(null));
        verify((await moved.CollectAsync("native",default)) is {MountState:"changed-retry",DeviceState:"unavailable",Filesystems.Length:0},"topology changed invalidates all measurements");
    }
}
