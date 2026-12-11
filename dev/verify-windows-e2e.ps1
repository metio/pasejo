# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD
#
# End-to-end run of a built pasejo.exe on Windows. It copies the binary into a
# directory whose path holds a space and a non-ASCII character, puts it on
# PATH, and drives it the way a user and a browser would: a file store with an
# identity, recipients and secrets, `secret show`, `otp show`, `secret
# resolve`, `exec` (with and without `--redact`), `browser query`, and
# `browser install-manifest` for Chrome, Edge and Firefox. Each installed
# `.cmd` wrapper is then started through cmd.exe, as the browsers start it,
# and spoken to in the native-messaging framing (a little-endian u32 length,
# then UTF-8 JSON) with `list_stores`, `query` and `reveal`; the release log
# must record every reveal with its caller. The clipboard check copies a
# secret and waits for pasejo to clear it.
#
# CI runs it on windows-latest and windows-11-arm (the windows-e2e job in
# .github/workflows/verify.yml). By hand, from a Windows checkout:
#
#   cargo build --release --bin pasejo
#   pwsh ./dev/verify-windows-e2e.ps1 -Binary target/release/pasejo.exe
#
# It uses a throwaway host name and its own configuration, data directory and
# stores, so it never touches a real pasejo installation, and it removes its
# registry keys afterwards.

param(
    [Parameter(Mandatory)]
    [string] $Binary,
    [switch] $SkipClipboard
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$HostName = 'wtf.metio.pasejo.e2etest'
$ChromiumId = 'abcdefghijklmnopabcdefghijklmnop'
$ForeignId = 'ponmlkjihgfedcbaponmlkjihgfedcba'
$FirefoxId = 'pasejo@metio.wtf'
# The fixed, passphrase-less test key of tests/common/mod.rs.
$PublicKey = 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd'
$PrivateKey = 'AGE-SECRET-KEY-14LGKWZMHDDWMLCL5EUU2FSQNEX33DZYR3F8VEPZSA670QRC3DA3SNSD535'
$RegistrySubkeys = @{
    chrome  = 'Software\Google\Chrome\NativeMessagingHosts'
    edge    = 'Software\Microsoft\Edge\NativeMessagingHosts'
    firefox = 'Software\Mozilla\NativeMessagingHosts'
}
$HostTimeoutMs = 20000
# The host must speak the protocol version of the checkout it was built from.
$ProtocolVersion = [int] [regex]::Match(
    (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src\browser\protocol.rs') -Raw),
    'PROTOCOL_VERSION: u32 = (\d+)').Groups[1].Value

function Assert-Equal($Actual, $Expected, [string] $What) {
    if ($Actual -cne $Expected) {
        throw "${What}: expected '$Expected', got '$Actual'"
    }
    Write-Host "[ok] $What"
}

function Assert-True([bool] $Condition, [string] $What) {
    if (-not $Condition) { throw "${What}: assertion failed" }
    Write-Host "[ok] $What"
}

# Runs pasejo with the given arguments and optional stdin lines, and returns
# its stdout as one string with the line endings normalised to "`n". A
# non-zero exit fails the run unless it is the expected one.
function Invoke-Pasejo {
    param(
        [Parameter(Mandatory)] [string[]] $Arguments,
        [string[]] $Stdin,
        [int] $ExpectExit = 0
    )
    if ($PSBoundParameters.ContainsKey('Stdin')) {
        $output = $Stdin | & pasejo @Arguments
    } else {
        $output = & pasejo @Arguments
    }
    $code = $LASTEXITCODE
    if ($code -ne $ExpectExit) {
        throw "pasejo $($Arguments -join ' ') exited with $code, expected $ExpectExit"
    }
    return (@($output) -join "`n")
}

function Read-Exactly([IO.Stream] $Stream, [int] $Count, [Diagnostics.Process] $Process) {
    $buffer = [byte[]]::new($Count)
    $offset = 0
    while ($offset -lt $Count) {
        $task = $Stream.ReadAsync($buffer, $offset, $Count - $offset)
        if (-not $task.Wait($HostTimeoutMs)) {
            $Process.Kill($true)
            throw "the host sent no reply within $HostTimeoutMs ms"
        }
        if ($task.Result -eq 0) {
            throw "the host closed stdout after $offset of $Count bytes"
        }
        $offset += $task.Result
    }
    return $buffer
}

# Starts a native-messaging wrapper the way Chrome does
# (cmd.exe /d /s /c ""<wrapper>" <arguments>"), sends each request framed as
# the browsers frame it and returns the parsed replies in order. The child
# environment lacks PASEJO_CONFIG and PASEJO_DATA_DIR, so the host finds its
# configuration only through the variables the wrapper sets.
function Invoke-NativeHost {
    param(
        [Parameter(Mandatory)] [string] $Wrapper,
        [Parameter(Mandatory)] [string[]] $BrowserArguments,
        [Parameter(Mandatory)] [object[]] $Requests
    )
    $quoted = $BrowserArguments | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }
    $startInfo = [Diagnostics.ProcessStartInfo]::new($env:ComSpec)
    $startInfo.Arguments = "/d /s /c `"`"$Wrapper`" $($quoted -join ' ')`""
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    [void] $startInfo.Environment.Remove('PASEJO_CONFIG')
    [void] $startInfo.Environment.Remove('PASEJO_DATA_DIR')
    $process = [Diagnostics.Process]::Start($startInfo)
    $stderr = $process.StandardError.ReadToEndAsync()
    $stdin = $process.StandardInput.BaseStream
    $stdout = $process.StandardOutput.BaseStream
    $replies = @()
    try {
        foreach ($request in $Requests) {
            $payload = [Text.Encoding]::UTF8.GetBytes(($request | ConvertTo-Json -Compress))
            $length = [BitConverter]::GetBytes([uint32] $payload.Length)
            if (-not [BitConverter]::IsLittleEndian) { [Array]::Reverse($length) }
            $stdin.Write($length, 0, 4)
            $stdin.Write($payload, 0, $payload.Length)
            $stdin.Flush()
            $prefix = Read-Exactly $stdout 4 $process
            if (-not [BitConverter]::IsLittleEndian) { [Array]::Reverse($prefix) }
            $size = [BitConverter]::ToUInt32($prefix, 0)
            $body = Read-Exactly $stdout ([int] $size) $process
            $replies += [Text.Encoding]::UTF8.GetString($body) | ConvertFrom-Json
        }
        $stdin.Close()
        if (-not $process.WaitForExit($HostTimeoutMs)) {
            $process.Kill($true)
            throw 'the host did not exit after stdin closed'
        }
        Assert-Equal $process.ExitCode 0 "host exit code after EOF ($Wrapper)"
    } finally {
        if (-not $process.HasExited) { $process.Kill($true) }
        if ($stderr.Wait(5000) -and $stderr.Result) {
            Write-Host "host stderr: $($stderr.Result)"
        }
    }
    return , $replies
}

function Remove-Registration {
    foreach ($subkey in $RegistrySubkeys.Values) {
        $key = "HKCU:\$subkey\$HostName"
        if (Test-Path -LiteralPath $key) {
            Remove-Item -LiteralPath $key -Force
        }
    }
}

$work = Join-Path ([IO.Path]::GetTempPath()) "pasejo e2e J$([char]0x00FC)rgen"
$originalPath = $env:PATH
try {
    Remove-Registration
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    $bin = New-Item -ItemType Directory -Path (Join-Path $work 'bin')
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Binary) -Destination (Join-Path $bin 'pasejo.exe')

    Write-Host '==> PATH lookup'
    $env:PATH = "$bin;$env:PATH"
    Assert-Equal (Get-Command pasejo).Source (Join-Path $bin 'pasejo.exe') 'pasejo resolves through PATH'
    $version = Invoke-Pasejo -Arguments @('--version')
    Assert-True ($version -match '^pasejo ') "pasejo --version prints '$version'"

    $env:PASEJO_CONFIG = Join-Path $work 'config.toml'
    $env:PASEJO_DATA_DIR = Join-Path $work 'data'
    $env:EDITOR = ''
    $env:VISUAL = ''
    $identity = Join-Path $work 'identity.txt'
    Set-Content -LiteralPath $identity -Value @("# public key: $PublicKey", $PrivateKey)

    Write-Host '==> file stores'
    Invoke-Pasejo -Arguments @('store', 'add', '--path', (Join-Path $work 'stores\personal.age'), '--name', 'personal', '--default') | Out-Null
    Invoke-Pasejo -Arguments @('store', 'add', '--path', (Join-Path $work 'stores\work.age'), '--name', 'work') | Out-Null
    Invoke-Pasejo -Arguments @('identity', 'add', '--global', '--file', $identity) | Out-Null
    Invoke-Pasejo -Arguments @('recipient', 'add', '--store', 'personal', '--allow-classic', '--public-key', $PublicKey) | Out-Null
    Invoke-Pasejo -Arguments @('recipient', 'add', '--store', 'work', '--allow-classic', '--public-key', $PublicKey) | Out-Null
    Assert-True (Test-Path -LiteralPath (Join-Path $work 'stores\personal.age')) 'store file created'

    # PowerShell pipes each line with CRLF, as it does for a user.
    Invoke-Pasejo -Arguments @('secret', 'add', '--store', 'personal', 'alice') `
        -Stdin @('hunter2', 'url: https://example.com', 'login: alice@example.com') | Out-Null
    Invoke-Pasejo -Arguments @('secret', 'add', '--store', 'work', 'build/token') `
        -Stdin @('s3cr3t-token') | Out-Null
    Invoke-Pasejo -Arguments @('otp', 'add', '--store', 'personal', '--secret', 'JBSWY3DPEHPK3PXP', 'alice') | Out-Null

    Write-Host '==> reading secrets'
    $shown = Invoke-Pasejo -Arguments @('secret', 'show', 'alice')
    # The piped input ends with a line break, which the secret keeps.
    Assert-Equal ($shown -replace "`r", '').TrimEnd("`n") "hunter2`nurl: https://example.com`nlogin: alice@example.com" 'secret show prints the secret'
    Assert-Equal (Invoke-Pasejo -Arguments @('secret', 'show', '--line', '1', 'alice')) 'hunter2' 'secret show --line 1'
    Assert-Equal (Invoke-Pasejo -Arguments @('secret', 'show', '--field', 'login', 'alice')) 'alice@example.com' 'secret show --field login'
    Assert-Equal (Invoke-Pasejo -Arguments @('secret', 'show', '--store', 'work', '--line', '1', 'build/token')) 's3cr3t-token' 'secret show in a second store'
    $list = Invoke-Pasejo -Arguments @('secret', 'list')
    Assert-True ($list -match 'alice') 'secret list names alice'
    $code = Invoke-Pasejo -Arguments @('otp', 'show', 'alice')
    Assert-True ($code -match '^\d{6}$') "otp show prints a six-digit code ($code)"

    $resolved = Invoke-Pasejo -Arguments @('secret', 'resolve') `
        -Stdin @('{"pass":{"secret":"alice"},"login":{"secret":"alice","field":"login"},"token":{"secret":"build/token","store":"work"}}') |
        ConvertFrom-Json
    Assert-Equal $resolved.pass 'hunter2' 'secret resolve reads a line'
    Assert-Equal $resolved.login 'alice@example.com' 'secret resolve reads a field'
    Assert-Equal $resolved.token 's3cr3t-token' 'secret resolve reads another store'

    Write-Host '==> exec'
    $pwsh = (Get-Process -Id $PID).Path
    $execOut = Invoke-Pasejo -Arguments @('exec', '--no-redact', '--env', 'PASS=alice', '--env-field', 'LOGIN=alice=login', '--',
        $pwsh, '-NoProfile', '-Command', 'Write-Output "$env:PASS|$env:LOGIN"')
    Assert-Equal $execOut 'hunter2|alice@example.com' 'exec passes line and field values'
    $redacted = Invoke-Pasejo -Arguments @('exec', '--redact', '--env', 'PASS=alice', '--',
        $pwsh, '-NoProfile', '-Command', 'Write-Output "pw=$env:PASS"')
    Assert-Equal $redacted 'pw=${PASS}' 'exec --redact replaces the value'
    Invoke-Pasejo -Arguments @('exec', '--env', 'PASS=alice', '--', $pwsh, '-NoProfile', '-Command', 'exit 7') -ExpectExit 7 | Out-Null
    Write-Host '[ok] exec exits with the command''s exit code'

    Write-Host '==> browser query'
    $query = Invoke-Pasejo -Arguments @('browser', 'query', 'example.com') | ConvertFrom-Json
    Assert-Equal $query.results[0].name 'alice' 'browser query finds alice'
    Assert-True (-not ($query.results[0].PSObject.Properties.Name -contains 'password')) 'browser query carries no password'

    Write-Host '==> browser install-manifest'
    $pinned = @('--host-name', $HostName,
        '--env', "PASEJO_CONFIG=$env:PASEJO_CONFIG", '--env', "PASEJO_DATA_DIR=$env:PASEJO_DATA_DIR")
    # An extension id belongs to one browser, so each browser gets its own run.
    foreach ($browser in 'chrome', 'edge') {
        Invoke-Pasejo -Arguments (@('browser', 'install-manifest', '--browser', $browser,
            '--extension-id', $ChromiumId) + $pinned) | Out-Null
    }
    # Firefox falls back to the bundled add-on's id.
    Invoke-Pasejo -Arguments (@('browser', 'install-manifest', '--browser', 'firefox') + $pinned) | Out-Null

    $releaseCallers = @()
    foreach ($browser in 'chrome', 'edge', 'firefox') {
        Write-Host "==> native messaging through the $browser wrapper"
        $key = "HKCU:\$($RegistrySubkeys[$browser])\$HostName"
        Assert-True (Test-Path -LiteralPath $key) "$browser registry key exists"
        $manifestPath = (Get-Item -LiteralPath $key).GetValue('')
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        Assert-Equal $manifest.name $HostName "$browser manifest name"
        Assert-True ($manifest.path.EndsWith('.cmd')) "$browser manifest points at a .cmd wrapper"
        if ($browser -eq 'firefox') {
            Assert-True ($manifest.allowed_extensions -contains $FirefoxId) 'firefox manifest allows the add-on'
            $arguments = @($manifestPath, $FirefoxId)
            $caller = $FirefoxId
        } else {
            Assert-True ($manifest.allowed_origins -contains "chrome-extension://$ChromiumId/") "$browser manifest allows the extension"
            $arguments = @("chrome-extension://$ChromiumId/", '--parent-window=0')
            $caller = "chrome-extension://$ChromiumId/"
        }

        $replies = Invoke-NativeHost -Wrapper $manifest.path -BrowserArguments $arguments -Requests @(
            [ordered] @{ request_id = 1; action = 'list_stores' },
            [ordered] @{ request_id = 2; action = 'query'; origin = 'https://example.com' },
            [ordered] @{ request_id = 3; action = 'reveal'; store = 'personal'; name = 'alice'; origin = 'https://example.com' },
            [ordered] @{ request_id = 4; action = 'reveal'; store = 'personal'; name = 'alice'; origin = 'https://example.org' }
        )
        Assert-Equal $replies.Count 4 "$browser host answered every request"
        Assert-Equal $replies[0].request_id 1 "$browser list_stores echoes request_id"
        Assert-Equal $replies[0].protocol_version $ProtocolVersion "$browser host speaks protocol version $ProtocolVersion"
        Assert-Equal (($replies[0].stores | ForEach-Object name) -join ',') 'personal,work' "$browser host lists both stores"
        Assert-Equal (@($replies[0].stores | Where-Object default).name) 'personal' "$browser host marks the default store"
        Assert-Equal $replies[1].results[0].name 'alice' "$browser query finds alice"
        Assert-Equal $replies[1].results[0].username 'alice@example.com' "$browser query names the username"
        Assert-True (-not ($replies[1].results[0].PSObject.Properties.Name -contains 'password')) "$browser query carries no password"
        Assert-Equal $replies[2].credential.password 'hunter2' "$browser reveal releases the password"
        Assert-Equal $replies[2].credential.username 'alice@example.com' "$browser reveal releases the username"
        Assert-True ($replies[2].credential.otp -match '^\d{6}$') "$browser reveal attaches the TOTP code on an exact host"
        Assert-Equal $replies[3].error 'not_matched' "$browser reveal for another domain is refused"
        $releaseCallers += $caller
    }

    Write-Host '==> a caller missing from --allowed-caller'
    $chromeManifest = Get-Content -LiteralPath ((Get-Item -LiteralPath "HKCU:\$($RegistrySubkeys.chrome)\$HostName").GetValue('')) -Raw | ConvertFrom-Json
    $refused = Invoke-NativeHost -Wrapper $chromeManifest.path -BrowserArguments @("chrome-extension://$ForeignId/", '--parent-window=0') -Requests @(
        [ordered] @{ request_id = 9; action = 'list_stores' }
    )
    Assert-Equal $refused[0].error 'caller_not_allowed' 'a foreign extension is refused'
    Assert-Equal $refused[0].request_id 9 'the refusal echoes request_id'

    Write-Host '==> release log'
    $logFile = Join-Path $env:PASEJO_DATA_DIR 'pasejo\browser-releases.jsonl'
    $releases = @(Get-Content -LiteralPath $logFile | ForEach-Object { $_ | ConvertFrom-Json })
    Assert-Equal $releases.Count 3 'one release per successful reveal'
    Assert-Equal (($releases | ForEach-Object caller) -join ',') ($releaseCallers -join ',') 'each release names its caller'
    Assert-True (@($releases | Where-Object { $_.name -ne 'alice' -or $_.store -ne 'personal' -or $_.domain -ne 'example.com' }).Count -eq 0) 'each release names the secret, store and domain'
    $log = Invoke-Pasejo -Arguments @('browser', 'log')
    Assert-True ($log -match 'alice' -and $log -match [regex]::Escape($FirefoxId)) 'browser log prints the releases'

    if (-not $SkipClipboard) {
        Write-Host '==> clipboard'
        Invoke-Pasejo -Arguments @('config', 'set', 'clipboard-timeout', '5') | Out-Null
        Invoke-Pasejo -Arguments @('config', 'set', 'clipboard-notify', 'false') | Out-Null
        Set-Clipboard -Value 'placeholder'
        $clip = Start-Process -FilePath (Join-Path $bin 'pasejo.exe') -ArgumentList 'secret', 'show', '--clip', '--line', '1', 'alice' `
            -NoNewWindow -PassThru
        # Reading the handle now keeps the exit code available after exit.
        $null = $clip.Handle
        $deadline = (Get-Date).AddSeconds(4)
        $copied = $null
        while ((Get-Date) -lt $deadline) {
            $copied = Get-Clipboard -Raw
            if ($copied -ceq 'hunter2') { break }
            Start-Sleep -Milliseconds 100
        }
        Assert-Equal $copied 'hunter2' 'secret show --clip copies the password'
        if (-not $clip.WaitForExit(30000)) {
            $clip.Kill()
            throw 'secret show --clip did not exit after its timeout'
        }
        Assert-Equal $clip.ExitCode 0 'secret show --clip exit code'
        $after = Get-Clipboard -Raw
        Assert-True ([string]::IsNullOrEmpty($after)) 'the clipboard is cleared after the timeout'
    }

    Write-Host '==> PASS: pasejo.exe end-to-end on Windows'
} finally {
    $env:PATH = $originalPath
    Remove-Registration
}
