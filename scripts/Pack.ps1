param([string]$OutputDirectory = 'artifacts/compact')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    $output = [IO.Path]::GetFullPath($OutputDirectory, $root)
    New-Item -ItemType Directory -Force $output | Out-Null
    # Fresh staging prevents stale DLLs from being included in a compact deployment.
    $stage = Join-Path $output ('.staging-' + [Guid]::NewGuid().ToString('N'))
    $build = Join-Path $stage 'build'
    $targets = @(
        @('Hub','win-x64','src/backend/Dorbit.Hub/Dorbit.Hub.csproj','Dorbit.Hub.exe'),
        @('Hub','linux-x64','src/backend/Dorbit.Hub/Dorbit.Hub.csproj','Dorbit.Hub')
    )
    $checksums = @()
    foreach ($target in $targets) {
        $publish = Join-Path $stage "$($target[1])"
        dotnet publish $target[2] -c Release -r $target[1] --self-contained true --artifacts-path $build -o $publish -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=embedded -p:DebugSymbols=false -p:PublishIISAssets=false
        if ($LASTEXITCODE -ne 0) { throw "Publish failed: $($target[0]) $($target[1])" }
        $files = @(Get-ChildItem -LiteralPath $publish -File -Recurse)
        $webRootPrefix = (Join-Path $publish 'wwwroot') + [IO.Path]::DirectorySeparatorChar
        $extra = @($files | Where-Object { $_.FullName -ne (Join-Path $publish $target[3]) -and $_.FullName -ne (Join-Path $publish 'appsettings.json') -and -not $_.FullName.StartsWith($webRootPrefix, [StringComparison]::OrdinalIgnoreCase) })
        if ($extra.Count -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $publish $target[3]))) {
            throw "Unexpected deployment files in ${publish}: $($extra.Name -join ', ')"
        }
        if (@($files | Where-Object Extension -eq '.dll').Count -ne 0) { throw "Loose DLLs remain in $publish" }
        foreach ($asset in @('index.html', 'admin.js', 'style.css')) {
            if (-not (Test-Path -LiteralPath (Join-Path $publish "wwwroot/$asset"))) { throw "Missing panel asset: $asset" }
        }
        $package = Join-Path $output "$($target[1])"
        New-Item -ItemType Directory -Force $package | Out-Null
        foreach ($item in Get-ChildItem -LiteralPath $publish) { Copy-Item -LiteralPath $item.FullName -Destination $package -Recurse -Force }
        $executable = Join-Path $package $target[3]
        $hash = (Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant()
        $checksums += "$hash  $($target[1])/$($target[3])"
        Write-Output "Published $($target[0]) $($target[1]): executable, appsettings.json and wwwroot, 0 loose DLLs"
    }
    Set-Content -LiteralPath (Join-Path $output 'SHA256SUMS.txt') -Value $checksums -Encoding ascii
    # Remove only this script's verified, randomly named build staging directory.
    $resolvedStage = [IO.Path]::GetFullPath($stage)
    if (-not $resolvedStage.StartsWith($output.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($resolvedStage) -notlike '.staging-*') { throw 'Unsafe staging cleanup path.' }
    Remove-Item -LiteralPath $resolvedStage -Recurse -Force
} finally { Pop-Location }
