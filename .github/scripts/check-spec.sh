#!/usr/bin/env bash
# Fails if a JSON example in SPEC.md is not valid, or if its C# types do not compile together.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

python3 - "$work/Api.cs" <<'PY'
import json, pathlib, re, sys

spec = pathlib.Path("SPEC.md").read_text(encoding="utf-8")
examples = re.findall(r"```json\n(.*?)```", spec, re.S)
types = re.findall(r"<!-- api -->\n```csharp\n(.*?)```", spec, re.S)
if not examples or not types:
    sys.exit("SPEC.md has no examples to check. Did its layout change?")
for example in examples:
    json.loads(example)

# The spec shows methods without bodies, so give each one a body that compiles.
lines, kind = [], None
for line in "\n".join(types).split("\n"):
    found = re.search(r"\b(class|record|interface|enum)\b", line)
    if found and "///" not in line:
        kind = found.group(1)
    is_method = re.match(r"\s{8}public .*\)( where .*)?;$", line) and " record " not in line and " class " not in line and " = " not in line.split("(")[0]
    lines.append(line[:-1] + " => throw null!;" if is_method and kind != "interface" else line)
pathlib.Path(sys.argv[1]).write_text("\n".join(lines), encoding="utf-8")
print(f"{len(examples)} JSON examples OK")
PY

version() { sed -n "s/.*Include=\"$1\" Version=\"\([^\"]*\)\".*/\1/p" src/*/*.csproj | head -1; }
cat > "$work/Api.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <NoWarn>CS8618;CS1591;CS1573</NoWarn>
    <GenerateDocumentationFile>true</GenerateDocumentationFile>
  </PropertyGroup>
  <ItemGroup>
    <FrameworkReference Include="Microsoft.AspNetCore.App" />
    <PackageReference Include="StackExchange.Redis" Version="$(version StackExchange.Redis)" />
    <PackageReference Include="AWSSDK.KeyManagementService" Version="$(version AWSSDK.KeyManagementService)" />
  </ItemGroup>
</Project>
XML
dotnet build "$work/Api.csproj" -nologo -v quiet
echo "C# types OK"
