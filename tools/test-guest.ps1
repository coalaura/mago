param(
    [Parameter(Mandatory)][string]$VM,
    [string]$Binary = "$PSScriptRoot/../dist/mago-windows-amd64.exe",
    [switch]$VirtioFS
)

$ErrorActionPreference = 'Stop'
$VM = (Resolve-Path -LiteralPath $VM).Path
$Binary = (Resolve-Path -LiteralPath $Binary).Path
$marker = "/Users/Shared/mago-test-$([guid]::NewGuid().ToString('N'))"

function Invoke-MagoCheck {
    & $Binary @args
    if ($LASTEXITCODE -ne 0) { throw "mago $($args[0]) failed ($LASTEXITCODE)" }
}

function Get-MagoState {
    $state = & $Binary status $VM --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or !$state) {
        throw 'Cannot read VM status'
    }

    return $state
}

$state = Get-MagoState
if ($state.running -or $state.phase -ne 'ready') {
    throw 'Expected a stopped test machine'
}

$root = Join-Path ([IO.Path]::GetTempPath()) "mago shares $([guid]::NewGuid().ToString('N'))"
$src = Join-Path $root 'input'
$out = Join-Path $root 'output'
$owner = $null
$shares = @()

try {
    [IO.Directory]::CreateDirectory($src) | Out-Null

    if ($VirtioFS) {
        [IO.Directory]::CreateDirectory($out) | Out-Null
        $shares = @('--mount', "src=$src", '--mount-rw', "out=$out")
        $checkReadOnly = 'grep -q from-host /Volumes/mago-src/input && ! touch /Volumes/mago-src/forbidden 2>/dev/null'
    } else {
        $archive = Join-Path $root 'results.tar'
        $snapshotJob = 'grep -q from-host hello.txt && echo changed > hello.txt && echo Success > ../artifacts/result.txt'
        Set-Content -LiteralPath "$src/hello.txt" -Value 'from-host' -Encoding ascii

        & $Binary run $VM --source $src --artifacts $archive -- /bin/sh -c $snapshotJob
        if ($LASTEXITCODE -ne 0) {
            throw "Snapshot job failed ($LASTEXITCODE)"
        }

        $result = & tar.exe -xOf $archive ./result.txt
        if ($LASTEXITCODE -ne 0 -or $result -ne 'Success' -or (Get-Content -LiteralPath "$src/hello.txt" -Raw).Trim() -ne 'from-host') {
            throw 'Expected an isolated source and a returned artifact'
        }
    }

    $boot = [Diagnostics.ProcessStartInfo]::new($Binary)
    $boot.UseShellExecute = $false
    $arguments = @('start', $VM, '--temporary', '--headless') + $shares

    foreach ($argument in $arguments) {
        $boot.ArgumentList.Add($argument)
    }

    $owner = [Diagnostics.Process]::Start($boot)

    try {
        # Let mago start own the progress line while the commands share a terminal.
        Invoke-MagoCheck wait $VM --timeout 600 --quiet

        $state = Get-MagoState
        if ($state.active.pid -ne $owner.Id -or !$state.active.temporary -or !$state.active.ready) {
            throw 'Unexpected owner, disk or readiness state'
        }

        if ($state.active.audio -ne 'silent') {
            throw 'Expected a silent guest audio device for headless startup'
        }

        Invoke-MagoCheck ssh $VM '/usr/bin/afplay /System/Library/Sounds/Glass.aiff'
        Invoke-MagoCheck ssh $VM "sw_vers && touch $marker && test -f $marker"

        if ($VirtioFS) {
            if ($state.active.mounts.Count -ne 2) {
                throw 'Expected two live shares'
            }

            # Write after readiness to distinguish a live directory from a snapshot.
            Set-Content -LiteralPath "$src/input" -Value 'from-host' -Encoding ascii
            Invoke-MagoCheck ssh $VM "$checkReadOnly && echo started > /Volumes/mago-out/result"

            if ((Get-Content -LiteralPath "$out/result" -Raw).Trim() -ne 'started') {
                throw 'Expected a live guest write on the host'
            }
        }
    } finally {
        if (!$owner.HasExited -and (Get-MagoState).active.pid -eq $owner.Id) {
            Invoke-MagoCheck stop $VM --quiet
        }
    }

    if (!$owner.WaitForExit(30000) -or $owner.ExitCode -ne 0) {
        throw 'The supervisor did not exit cleanly'
    }

    $job = "test ! -e $marker"

    if ($VirtioFS) {
        $job += " && $checkReadOnly && grep -q started /Volumes/mago-out/result && echo ran > /Volumes/mago-out/result"
    }

    & $Binary run $VM @shares -- /bin/sh -c "$job && exit 37"
    if ($LASTEXITCODE -ne 37) {
        throw "Expected exit code 37, got $LASTEXITCODE"
    }

    if ($VirtioFS -and ((Test-Path -LiteralPath "$src/forbidden") -or (Get-Content -LiteralPath "$out/result" -Raw).Trim() -ne 'ran')) {
        throw 'Unexpected host changes after disposable job'
    }

    if ((Get-MagoState).running) {
        throw 'VM still running'
    }
} finally {
    if ((!$owner -or $owner.HasExited) -and (Test-Path -LiteralPath $root)) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
exit 0
