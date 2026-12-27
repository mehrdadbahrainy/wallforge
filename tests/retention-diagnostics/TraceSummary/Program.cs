using System.Text.Json;
using Microsoft.Diagnostics.Tracing.Etlx;
using Microsoft.Diagnostics.Tracing.Parsers.Clr;

// Offline on the disposable VM. Aggregate sampled allocation types and symbolic frames only.
if (args.Length != 1) return 2;
string input = args[0];
string etlx = input + ".etlx";
var types = new Dictionary<string, (long Samples, long Bytes)>(StringComparer.Ordinal);
var stacks = new Dictionary<string, (long Samples, long Bytes)>(StringComparer.Ordinal);
var collections = new Dictionary<int, int>();
long total = 0, sampledBytes = 0, resolved = 0;
static string SafeName(string? name) => string.IsNullOrWhiteSpace(name) ? "[unresolved]" : new string(name.Where(c => !char.IsControl(c)).Take(250).ToArray());
static void Add(Dictionary<string,(long Samples,long Bytes)> map, string key, long bytes)
{
    // Bounded cardinality, preserve uncategorized samples instead of retaining arbitrary traces.
    if (!map.ContainsKey(key) && map.Count >= 10000) key = "[other]";
    var old = map.GetValueOrDefault(key);
    map[key] = (old.Samples + 1, old.Bytes + bytes);
}
try
{
    TraceLog.CreateFromEventPipeDataFile(input, etlx);
    using var log = new TraceLog(etlx);
    foreach (var ev in log.Events)
    {
        if (ev is GCStartTraceData gc)
        {
            int depth = gc.Depth;
            collections[depth] = collections.GetValueOrDefault(depth) + 1;
        }
        if (ev is not GCAllocationTickTraceData allocation) continue;
        long bytes = Math.Max(0L, (long)allocation.AllocationAmount64);
        var type = SafeName(allocation.TypeName);
        total++; sampledBytes += bytes; Add(types, type, bytes);
        var frames = new List<string>(10);
        for (var frame = allocation.CallStack(); frame != null && frames.Count < 10; frame = frame.Caller)
        {
            string name = SafeName(frame.CodeAddress.FullMethodName);
            // Never emit raw machine addresses, stack data, or request values.
            if (name.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) name = "[unresolved]";
            frames.Add(name);
        }
        if (frames.Any(f => f != "[unresolved]")) resolved++;
        Add(stacks, type + " | " + (frames.Count>0 ? string.Join(" <- ",frames) : "[unresolved]"), bytes);
    }
    object Top(Dictionary<string,(long Samples,long Bytes)> map) => map.OrderByDescending(x=>x.Value.Bytes).Take(30).Select(x=>new{key=x.Key,samples=x.Value.Samples,sampledBytes=x.Value.Bytes}).ToArray();
    Console.WriteLine(JsonSerializer.Serialize(new{allocationSamples=total,resolvedStackSamples=resolved,sampledBytes,collections,topTypes=Top(types),topStacks=Top(stacks),note="Allocation tick threshold sampling: type is the object crossing the threshold, not all allocated bytes of that type. Stack symbols may be incomplete; estimates are directional, not exact counts or retained objects."}));
    return total>0 && resolved>0 ? 0 : 1;
}
finally
{
    if (File.Exists(etlx)) File.Delete(etlx);
}
