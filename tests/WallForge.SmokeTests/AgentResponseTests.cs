using System.Buffers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using WallForge.Api;

internal static class AgentResponseTests
{
    private static readonly JsonSerializerOptions JsonOptions=new(JsonSerializerDefaults.Web);
    internal static async Task<(int Status,string? ContentType,byte[] Body)> ExecuteAsync(IResult result)
    {
        using var services=new ServiceCollection().AddLogging().BuildServiceProvider();
        var context=new DefaultHttpContext{RequestServices=services};
        using var body=new MemoryStream(); context.Response.Body=body;
        await result.ExecuteAsync(context);
        return (context.Response.StatusCode,context.Response.ContentType,body.ToArray());
    }
    private static async Task<IResult> Read(string wire,TrackingPool pool,int chunk=4096,CancellationToken cancel=default)
    {
        using var stream=new ChunkedStream(Encoding.UTF8.GetBytes(wire),chunk);
        return await SafeApplyClient.ReadResponseAsync(stream,cancel,pool);
    }
    internal static async Task RunAsync(Action<bool,string> verify)
    {
        var pool=new TrackingPool();
        var result=await Read("{\"ok\":true,\"data\":{\"text\":\"سلام\",\"items\":[1,null,true]}}\n",pool,7);
        verify(pool.Rented==1&&pool.Returned==1&&pool.Cleared==1&&pool.Outstanding==0,"pooled buffer returned and cleared even before HTTP result execution");
        // Change every returned byte. Successful JSON must own separate storage, not borrow pooled data.
        pool.OverwriteReturned();var rendered=await ExecuteAsync(result);using var doc=JsonDocument.Parse(rendered.Body);
        verify(rendered.Status==200&&rendered.ContentType!.StartsWith("application/json",StringComparison.Ordinal)&&doc.RootElement.GetProperty("text").GetString()=="سلام"&&doc.RootElement.GetProperty("items")[1].ValueKind==JsonValueKind.Null,"fragmented UTF-8 success preserves JSON contract after pool reuse");
        var errorPool=new TrackingPool();var conflict=await ExecuteAsync(await Read("{\"ok\":false,\"error\":\"conflict\"}\n",errorPool,3));
        using var message=JsonDocument.Parse(conflict.Body);verify(conflict.Status==409&&message.RootElement.GetProperty("error").GetString()=="conflict"&&errorPool.Outstanding==0&&errorPool.Cleared==1,"agent conflict translated and pooled data cleared");
        const string prefix="{\"ok\":true,\"data\":\"",suffix="\"}\n";
        var exact=prefix+new string('x',SafeApplyClient.MaxResponseBytes-prefix.Length-suffix.Length)+suffix;
        var exactPool=new TrackingPool();var full=await Read(exact,exactPool,3001);
        verify(exact.Length==SafeApplyClient.MaxResponseBytes&&exactPool.Outstanding==0&&exactPool.Rented==8&&exactPool.Cleared==exactPool.Rented&&exactPool.MaxRent==SafeApplyClient.MaxResponseBytes,"exact maximum framed response accepted with bounded doubling and all buffers cleared");
        exactPool.OverwriteReturned();using var fullDoc=JsonDocument.Parse((await ExecuteAsync(full)).Body);
        verify(fullDoc.RootElement.GetString()!.Length==SafeApplyClient.MaxResponseBytes-prefix.Length-suffix.Length,"maximum valid response remains owned through HTTP execution");
        async Task Fails<T>(string wire,string name,int chunk=7,CancellationToken cancel=default) where T:Exception
        {
            var p=new TrackingPool();try{_=await Read(wire,p,chunk,cancel);throw new Exception("Expected rejection");}catch(T){verify(p.Outstanding==0&&p.Returned==p.Rented&&p.Cleared==p.Rented,name);}
        }
        // The P5A0 fixed route has its own smaller on-wire cap, while existing
        // agent requests retain the exact former maximum and pooling behavior.
        var frameworkExact=prefix+new string('x',SafeApplyClient.FrameworkResponseBytes-prefix.Length-suffix.Length)+suffix;
        var frameworkPool=new TrackingPool();
        using(var frameworkStream=new ChunkedStream(Encoding.UTF8.GetBytes(frameworkExact),3001))
        {
            var frameworkBody=await ExecuteAsync(await SafeApplyClient.ReadResponseAsync(frameworkStream,CancellationToken.None,frameworkPool,frameworkRead:true));
            verify(frameworkBody.Status==200&&frameworkPool.Outstanding==0&&frameworkPool.Cleared==frameworkPool.Rented&&frameworkPool.MaxRent==SafeApplyClient.FrameworkResponseBytes,"framework exact cap accepted and pools cleared");
        }
        var overFrameworkPool=new TrackingPool();
        using(var tooLargeFramework=new ChunkedStream(Encoding.UTF8.GetBytes(prefix+new string('x',SafeApplyClient.FrameworkResponseBytes)+suffix),3001))
        {
            try{_=await SafeApplyClient.ReadResponseAsync(tooLargeFramework,CancellationToken.None,overFrameworkPool,frameworkRead:true);throw new Exception("Expected framework oversize rejection");}
            catch(IOException){verify(overFrameworkPool.Outstanding==0&&overFrameworkPool.Cleared==overFrameworkPool.Rented&&overFrameworkPool.MaxRent==SafeApplyClient.FrameworkResponseBytes,"framework oversize rejected without exceeding cap or retaining buffers");}
        }
        await Fails<IOException>(prefix+new string('x',SafeApplyClient.MaxResponseBytes)+suffix,"over-limit response rejected and every grown buffer cleared",8192);
        await Fails<IOException>("partial","truncated response rejected and pool cleared");
        await Fails<JsonException>("invalid\n","invalid JSON rejected and pool cleared");
        await Fails<JsonException>("{\"ok\":true,\"data\":1}\n{\"ok\":true,\"data\":2}\n","multiple framed values rejected, pool cleared",4096);
        await Fails<KeyNotFoundException>("{}\n","missing protocol status rejected");
        await Fails<KeyNotFoundException>("{\"ok\":true}\n","missing success data rejected");
        await Fails<InvalidOperationException>("{\"ok\":\"true\"}\n","wrong protocol status type rejected");
        using var cts=new CancellationTokenSource();cts.Cancel();await Fails<OperationCanceledException>("{\"ok\":true,\"data\":1}\n","cancelled read returns and clears rented buffer",7,cts.Token);
        using var midCancel=new CancellationTokenSource();var expandedPool=new TrackingPool();
        using(var partial=new CancelAfterStream(Encoding.UTF8.GetBytes(prefix+new string('x',20000)+suffix),midCancel))
        {
            try{_=await SafeApplyClient.ReadResponseAsync(partial,midCancel.Token,expandedPool);throw new Exception("Expected in-flight cancellation");}
            catch(OperationCanceledException){verify(expandedPool.Rented>=3&&expandedPool.Outstanding==0&&expandedPool.Cleared==expandedPool.Rented,"mid-read cancellation after buffer growth returns and clears every buffer");}
        }
        // Shared production pool also exercised independently of the tracking fixture.
        using var defaultStream=new MemoryStream(Encoding.UTF8.GetBytes("{\"ok\":true,\"data\":null}\n"));
        var defaultResult=await ExecuteAsync(await SafeApplyClient.ReadResponseAsync(defaultStream,CancellationToken.None));
        verify(defaultResult.Status==200&&Encoding.UTF8.GetString(defaultResult.Body)=="null","default shared pool preserves null JSON response");
        var delayedPool=new TrackingPool();var delayed=new List<IResult>();
        for(int i=0;i<50;i++) delayed.Add(await Read($"{{\"ok\":true,\"data\":{{\"index\":{i},\"text\":\"fixture-{i}\"}}}}\n",delayedPool,5));
        verify(delayedPool.Outstanding==0&&delayedPool.Cleared==delayedPool.Rented,"50 unexecuted HTTP responses retain no rented buffers");
        delayedPool.OverwriteReturned();
        for(int i=0;i<delayed.Count;i++)
        {
            using var delayedDoc=JsonDocument.Parse((await ExecuteAsync(delayed[i])).Body);
            verify(delayedDoc.RootElement.GetProperty("index").GetInt32()==i&&delayedDoc.RootElement.GetProperty("text").GetString()==$"fixture-{i}",$"independent response {i+1} survives subsequent buffer reuse");
        }
    }

    internal static async Task MeasureAllocationAsync(Action<bool,string> verify)
    {
        // Exact old #28 response algorithm as a test-only baseline, same fixture bytes and HTTP execution path.
        var units=Enumerable.Range(0,200).Select(i=>new {unit=$"fixture-{i}.service",load="loaded",active="active",sub="running",boot="enabled",actions=new[]{"start","stop","restart"}}).ToArray();
        var payload=Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new{ok=true,data=new{units,catalog=Array.Empty<object>()}},JsonOptions)+"\n");
        static async Task<IResult> Baseline(Stream stream)
        {
            using var buffer=new MemoryStream();byte[] chunk=new byte[4096];while(true){int count=await stream.ReadAsync(chunk);if(count==0)throw new IOException();buffer.Write(chunk,0,count);if(buffer.Length>524288)throw new IOException();if(chunk[count-1]==(byte)'\n')break;}
            using var response=JsonDocument.Parse(buffer.ToArray());return Results.Json(response.RootElement.GetProperty("data").Clone());
        }
        async Task<long> Wave(bool old,int n)
        {
            long before=GC.GetTotalAllocatedBytes(precise:true);
            for(int i=0;i<n;i++)
            {
                using var stream=new ChunkedStream(payload,4096);var result=old?await Baseline(stream):await SafeApplyClient.ReadResponseAsync(stream,CancellationToken.None);
                var rendered=await ExecuteAsync(result);if(rendered.Status!=200||rendered.Body.Length==0)throw new IOException();
            }
            return GC.GetTotalAllocatedBytes(precise:true)-before;
        }
        _=await Wave(true,20);_=await Wave(false,20);
        var oldBytes=new List<long>();var newBytes=new List<long>();for(int i=0;i<3;i++){oldBytes.Add(await Wave(true,100));newBytes.Add(await Wave(false,100));}
        Console.WriteLine(JsonSerializer.Serialize(new{description="Synthetic fixed 200-unit agent JSON response, real IResult HTTP execution; old exact algorithm vs candidate; allocation volume, not retention or native RSS",payloadBytes=payload.Length,requestsPerWave=100,oldBytes,newBytes}));
        verify(newBytes.Order().ElementAt(1)*4<oldBytes.Order().ElementAt(1)*3,"median synthetic agent response allocation volume reduced by more than 25 percent");
        // Separate synthetic managed-retention diagnostic only; not native RSS or a product GC call.
        var retained=new List<long>();for(int wave=0;wave<7;wave++)
        {
            _=await Wave(false,100);
            GC.Collect(2,GCCollectionMode.Forced,blocking:true,compacting:true);GC.WaitForPendingFinalizers();GC.Collect(2,GCCollectionMode.Forced,blocking:true,compacting:true);
            retained.Add(GC.GetTotalMemory(false));
        }
        Console.WriteLine(JsonSerializer.Serialize(new{description="Synthetic owned agent response retained-managed diagnostic, two full compacting collections after each wave, not native RSS",requestsPerWave=100,retainedBytes=retained}));
        verify(retained[^1]-retained[1]<4*1024*1024&&retained.Skip(1).Take(3).Average()+2*1024*1024>retained.TakeLast(3).Average(),"synthetic agent response managed retention bounded after warmup");
    }

    private sealed class ChunkedStream(byte[] bytes,int chunk):MemoryStream(bytes)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer,CancellationToken cancellationToken=default)=>base.ReadAsync(buffer[..Math.Min(chunk,buffer.Length)],cancellationToken);
    }
    private sealed class CancelAfterStream(byte[] bytes,CancellationTokenSource cts):MemoryStream(bytes)
    {
        private int reads;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer,CancellationToken cancellationToken=default)
        {
            if(++reads==3)cts.Cancel();
            return base.ReadAsync(buffer,cancellationToken);
        }
    }
    private sealed class TrackingPool:ArrayPool<byte>
    {
        private readonly HashSet<byte[]> active=[];private readonly List<byte[]> returned=[];
        public int Rented{get;private set;} public int Returned{get;private set;} public int Cleared{get;private set;} public int MaxRent{get;private set;}
        public int Outstanding=>active.Count;
        public override byte[] Rent(int minimumLength){var result=new byte[minimumLength];Array.Fill(result,(byte)0xCC);active.Add(result);Rented++;MaxRent=Math.Max(MaxRent,minimumLength);return result;}
        public override void Return(byte[] array,bool clearArray=false){if(!active.Remove(array))throw new InvalidOperationException("double return");Returned++;if(clearArray){Array.Clear(array);Cleared++;}returned.Add(array);}
        public void OverwriteReturned(){foreach(var array in returned)Array.Fill(array,(byte)'x');}
    }
}
