param(
    [Parameter(Mandatory)][string]$VM,
    [string]$Binary = "$PSScriptRoot/../dist/mago-windows-amd64.exe"
)

$ErrorActionPreference = 'Stop'
$VM = (Resolve-Path -LiteralPath $VM).Path
$Binary = (Resolve-Path -LiteralPath $Binary).Path
$marker = "/Users/Shared/mago-test-$([guid]::NewGuid().ToString('N'))"

function Invoke-MagoCheck {
    & $Binary @args
    if ($LASTEXITCODE -ne 0) { throw "mago $($args[0]) failed ($LASTEXITCODE)" }
}

$state = & $Binary status $VM --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $state.running -or $state.phase -ne 'ready') {
    throw 'Expected a stopped test machine'
}

$root = Join-Path ([IO.Path]::GetTempPath()) "mago shares $([guid]::NewGuid().ToString('N'))"
$src = Join-Path $root 'input'
$out = Join-Path $root 'output'
$check = 'grep -q from-host /Volumes/mago-src/input && ! touch /Volumes/mago-src/forbidden 2>/dev/null'
$owner = $null

try {
    [IO.Directory]::CreateDirectory($src) | Out-Null
    [IO.Directory]::CreateDirectory($out) | Out-Null

    # Exercise unattended transfer independently of guest Network Volumes access.
    $archive = Join-Path $root 'results.tar'
    Set-Content -LiteralPath "$src/hello.txt" -Value 'from-host' -Encoding ascii
    & $Binary run $VM --source $src --artifacts $archive -- /bin/sh -c 'grep -q from-host hello.txt && echo changed > hello.txt && echo Success > ../artifacts/result.txt'
    if ($LASTEXITCODE -ne 0) { throw "Snapshot job failed ($LASTEXITCODE)" }
    $result = & tar.exe -xOf $archive ./result.txt
    if ($LASTEXITCODE -ne 0 -or $result -ne 'Success' -or (Get-Content -LiteralPath "$src/hello.txt" -Raw).Trim() -ne 'from-host') {
        throw 'Expected an isolated source and a returned artifact'
    }

    $boot = @('start', ('"' + $VM + '"'), '--temporary', '--headless',
        '--mount', ('"src=' + $src + '"'), '--mount-rw', ('"out=' + $out + '"'))
    $owner = Start-Process -FilePath $Binary -ArgumentList $boot -NoNewWindow -PassThru
    try {
        Invoke-MagoCheck wait $VM --timeout 600
        $state = & $Binary status $VM --json | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or $state.active.pid -ne $owner.Id -or !$state.active.temporary -or $state.active.mounts.Count -ne 2) {
            throw 'Unexpected owner, disk or mounts'
        }

        # Write after readiness to distinguish a live directory from a snapshot.
        Set-Content -LiteralPath "$src/input" -Value 'from-host' -Encoding ascii
        Invoke-MagoCheck ssh $VM "sw_vers && touch $marker && test -f $marker && $check && echo started > /Volumes/mago-out/result"
        if ((Get-Content -LiteralPath "$out/result" -Raw).Trim() -ne 'started') {
            throw 'Expected a live guest write on the host'
        }
    } finally {
        if (!$owner.HasExited) {
            $state = & $Binary status $VM --json | ConvertFrom-Json
            if ($state.active.pid -eq $owner.Id) { Invoke-MagoCheck stop $VM }
        }
    }

    if (!$owner.WaitForExit(30000) -or $owner.ExitCode -ne 0) {
        throw 'The supervisor did not exit cleanly'
    }

    $job = "test ! -e $marker && $check && grep -q started /Volumes/mago-out/result && echo ran > /Volumes/mago-out/result && exit 37"
    & $Binary run $VM --mount "src=$src" --mount-rw "out=$out" -- /bin/sh -c $job
    if ($LASTEXITCODE -ne 37) { throw "Expected exit code 37, got $LASTEXITCODE" }
    if ((Test-Path -LiteralPath "$src/forbidden") -or (Get-Content -LiteralPath "$out/result" -Raw).Trim() -ne 'ran') {
        throw 'Unexpected host changes after disposable job'
    }

    $state = & $Binary status $VM --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $state.running) { throw 'VM still running' }
} finally {
    if ((!$owner -or $owner.HasExited) -and (Test-Path -LiteralPath $root)) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
exit 0
