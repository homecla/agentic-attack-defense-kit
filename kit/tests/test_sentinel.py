"""The generated Sentinel queries through Microsoft's own KQL parser (container), with the tables and column types they use. It finds
wrong names, types and syntax. It does not run the queries: Microsoft has no engine for ARM computers."""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

kit = Path(__file__).resolve().parents[1]
ENGINE, IMAGE = "podman", "mcr.microsoft.com/dotnet/sdk:10.0-alpine"
PROGRAM = '''
using System.Text.Json; using Kusto.Language; using Kusto.Language.Symbols;
var tables = JsonDocument.Parse(File.ReadAllText("/w/tables.json")).RootElement.GetProperty("resources").EnumerateArray().Select(r => {
    var s = r.GetProperty("properties").GetProperty("schema");
    return (Symbol)new TableSymbol(s.GetProperty("name").GetString(), "(" + string.Join(", ", s.GetProperty("columns").EnumerateArray().Select(c => c.GetProperty("name") + ":" + c.GetProperty("type"))) + ")");
}).ToList();
tables.Add(new TableSymbol("SigninLogs", "(TimeGenerated:datetime, UserPrincipalName:string, IPAddress:string)"));
tables.Add(new TableSymbol("AKSAudit", "(TimeGenerated:datetime, Verb:string, ObjectRef:dynamic, User:dynamic, UserAgent:string)"));
tables.Add(new TableSymbol("_Im_Dns", "(TimeGenerated:datetime, DnsQuery:string, SrcHostname:string)"));
var globals = GlobalState.Default.WithDatabase(new DatabaseSymbol("db", tables));
int bad = 0, n = 0;
void Check(string name, string query, string[] want) {
    n++;
    var code = KustoCode.ParseAndAnalyze(query, globals);
    var cols = (code.ResultType as TableSymbol)?.Columns.Select(c => c.Name).ToList() ?? new();
    var errors = code.GetDiagnostics().Where(d => d.Severity == "Error" || d.Severity == "Warning").Select(d => $"{d.Severity} {d.Message} at: {query.Substring(d.Start, Math.Min(60, query.Length - d.Start))}").Concat(want.Where(w => !cols.Contains(w)).Select(w => "no column " + w)).ToList();
    if (errors.Count > 0) { bad++; Console.WriteLine("FAIL " + name + "\\n  " + string.Join("\\n  ", errors)); }
}
foreach (var r in JsonDocument.Parse(File.ReadAllText("/w/analytics-rules.json")).RootElement.GetProperty("resources").EnumerateArray()) {
    var p = r.GetProperty("properties");
    Check(p.GetProperty("displayName").GetString(), p.GetProperty("query").GetString(), p.GetProperty("entityMappings").EnumerateArray().SelectMany(e => e.GetProperty("fieldMappings").EnumerateArray()).Select(f => f.GetProperty("columnName").GetString()).ToArray());
}
int before = bad; Console.WriteLine("counter-check, this must fail:"); Check("wrong column", tables[0].Name + " | where no_such_column == 1", new string[0]);
if (bad != before + 1) { Console.WriteLine("the parser finds nothing: the test is worthless"); return 1; }
Console.WriteLine(before == 0 ? $"all ok ({n - 1} queries)" : $"{before} FAILED"); return before;
'''
PROJECT = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup><ItemGroup><PackageReference Include="Microsoft.Azure.Kusto.Language" Version="12.4.1" /></ItemGroup></Project>'


def main():
    root = Path(tempfile.mkdtemp())
    for f in ("decoys", "elk", "ingress", "rules", "secops", "sentinel", "splunk", "tools", "wazuh"):
        shutil.copytree(kit / f, root / f)
    s = root / "sites/x"; s.mkdir(parents=True)
    (s / "site.toml").write_text('name="x"\nhosts=["h"]\nbase_url="http://h"\n[proxy]\nclient_from_right=0\n[decoy_accounts]\nnames=["example-user-a", "example.user-b"]\n[detection]\nexclude_ips=["192.0.2.77", "192.0.2.78"]\nai_clients=["ml-1"]\n')
    (s / "headers.json").write_text('{"h":{"headers":{},"random_headers":[],"json_content_type":"application/json","missing_status":[404, 500]}}')
    (s / "paths.json").write_text('[{"path":"/","kind":"exact","from":"t"},{"path":"\\\\.php$","kind":"regex","from":"t"}]')
    subprocess.run([sys.executable, str(root / "tools/build.py"), str(s)], check=True, stdout=subprocess.DEVNULL)
    w = root / "w"; shutil.copytree(s / "out/sentinel", w)
    (w / "Program.cs").write_text(PROGRAM); (w / "t.csproj").write_text(PROJECT)
    # Behind a proxy that opens TLS: EXTRA_CA=/path/to/ca.pem, added to the authorities of the container.
    ca = os.environ.get("EXTRA_CA")
    if ca:
        shutil.copy(ca, w / "extra-ca.pem")
    r = subprocess.run([ENGINE, "run", "--rm", "--memory", "2g", "-v", f"{w}:/w", "-w", "/w", "-e", "DOTNET_CLI_TELEMETRY_OPTOUT=1", "-e", "DOTNET_NOLOGO=1", IMAGE, "sh", "-c",
                        "[ -f extra-ca.pem ] && cat extra-ca.pem >> /etc/ssl/certs/ca-certificates.crt; dotnet run"], capture_output=True, text=True)
    print(r.stdout[-6000:], r.stderr[-1500:])
    shutil.rmtree(root, ignore_errors=True)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
