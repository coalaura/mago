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

$owner = Start-Process -FilePath $Binary -ArgumentList @('start', ('"' + $VM + '"'), '--temporary', '--headless') -NoNewWindow -PassThru
try {
    Invoke-MagoCheck wait $VM --timeout 600
    $state = & $Binary status $VM --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $state.active.pid -ne $owner.Id -or !$state.active.temporary) {
        throw 'Unexpected owner or persistent disk'
    }
    Invoke-MagoCheck ssh $VM "sw_vers && touch $marker && test -f $marker"
} finally {
    if (!$owner.HasExited) {
        $state = & $Binary status $VM --json | ConvertFrom-Json
        if ($state.active.pid -eq $owner.Id) { Invoke-MagoCheck stop $VM }
    }
}
if (!$owner.WaitForExit(30000) -or $owner.ExitCode -ne 0) {
    throw 'The supervisor did not exit cleanly'
}
& $Binary run $VM -- /bin/sh -c "test ! -e $marker && exit 37"
if ($LASTEXITCODE -ne 37) { throw "Expected exit code 37, got $LASTEXITCODE" }
$state = & $Binary status $VM --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $state.running) { throw 'VM still running' }
exit 0
