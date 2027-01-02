# In-memory SYSTEM simulation. No provider, network or process invocation.
function Record-Removal($Path, $View) { @($Path, $View) }
function Test-Cleanup($UserRecord, $View) {
    Record-Removal "HKLM:\Synthetic\Apps\$($UserRecord.Id)" $View
}
function Test-Detection($Failed) {
    try { if ($Failed) { throw 'lookup' } } catch {}
    return 0
}
function Test-PrivateRoute($Headers, $AuthenticatedPrincipal) {
    $bytes = [Convert]::FromBase64String($Headers['X-MS-CLIENT-PRINCIPAL'])
    $principal = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
    return @($principal.claims | Where-Object {
        $_.typ -ceq 'name' -and $_.val -ceq 'fixture-reader'
    }).Count -gt 0
}
