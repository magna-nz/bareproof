#!/usr/bin/env bash
# check-packages.sh <folder of .nupkg files>
# Fails if a package is missing or lacks its page and icon for nuget.org, or if a new project that uses only the packages cannot run the sample.
set -euo pipefail
cd "$(dirname "$0")/../.."
packages=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

version=$(basename "$packages"/Bareproof.Core.*.nupkg .nupkg)
version=${version#Bareproof.Core.}
references=
for project in src/*/*.csproj; do
  name=$(basename "$project" .csproj)
  for kind in nupkg snupkg; do
    [ -f "$packages/$name.$version.$kind" ] || { echo "::error::$name.$version.$kind is missing"; exit 1; }
  done
  for file in README.md icon.png; do
    unzip -p "$packages/$name.$version.nupkg" "$file" | cmp - "src/nuget/$file" || { echo "::error::$name has the wrong $file"; exit 1; }
  done
  references="$references<PackageReference Include=\"$name\" Version=\"[$version]\" />"
done

cp samples/Over18/*.cs "$work"
cat > "$work/Fresh.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>
  <ItemGroup><FrameworkReference Include="Microsoft.AspNetCore.App" />$references</ItemGroup>
</Project>
XML
# Ours may come only from the folder, so that a published version cannot stand in for one that is broken.
cat > "$work/NuGet.config" <<XML
<configuration>
  <packageSources><clear /><add key="built" value="$packages" /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources>
  <packageSourceMapping>
    <packageSource key="built"><package pattern="Bareproof.*" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
XML
dotnet run --project "$work/Fresh.csproj"
echo "Packages $version OK"
