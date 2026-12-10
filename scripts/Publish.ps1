param([string[]]$Runtimes = @('win-x64','linux-x64'), [string]$OutputDirectory = 'artifacts/publish')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {

    foreach ($rid in $Runtimes) {
        dotnet publish src/backend/Dorbit.Hub/Dorbit.Hub.csproj -c Release -r $rid --self-contained true -p:PublishSingleFile=true -o (Join-Path $OutputDirectory $rid)
        if ($LASTEXITCODE -ne 0) { throw "Publish failed: $rid" }
    }
} finally { Pop-Location }
