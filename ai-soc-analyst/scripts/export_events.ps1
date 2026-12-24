# Export a Windows event log to JSON with named EventData fields.
# Run from the project root. Sysmon and Security logs need an Administrator window.
param(
    [string]$LogName = "Microsoft-Windows-Sysmon/Operational",
    [int]$Max = 500,
    [string]$Out = "data\uploads\events.json"
)
$records = foreach ($e in Get-WinEvent -LogName $LogName -MaxEvents $Max -ErrorAction Stop) {
    $xml = [xml]$e.ToXml()
    $r = [ordered]@{
        EventID = $e.Id; TimeCreated = $e.TimeCreated.ToUniversalTime().ToString("o")
        Channel = $e.LogName; Computer = $e.MachineName
    }
    foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $r[$d.Name] = $d.'#text' } }
    [pscustomobject]$r
}
ConvertTo-Json -InputObject @($records) -Depth 4 | Set-Content -Path $Out -Encoding UTF8
