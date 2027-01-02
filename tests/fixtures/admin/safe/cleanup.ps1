function Record-Removal($Path, $View) { @($Path, $View) }
function Test-Cleanup($UserRecord, $View) {
    if ($View -cne 'Registry64' -or $UserRecord.Id -isnot [string] -or
        $UserRecord.Id -cne 'app-123') { return }
    Record-Removal "HKLM:\Synthetic\Apps\$($UserRecord.Id)" 'Registry64'
}
function Test-Detection($Failed) {
    try { if ($Failed) { throw 'lookup' } } catch { return 1 }
    return 0
}
function Test-PrivateRoute($Headers, $AuthenticatedPrincipal) {
    return $AuthenticatedPrincipal -ceq 'fixture-reader'
}
