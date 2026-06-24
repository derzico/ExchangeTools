<#
.SYNOPSIS
    Ermittelt die Remote-SMTP-Server, die sich mit dem LOKALEN Exchange Server
    verbunden haben, durch Auswertung der SMTP-Receive-Protokolldateien.

.DESCRIPTION
    Das Skript wird direkt auf dem Exchange Server ausgefuehrt und liest die
    SMTP-Receive-Protokolldateien (Protocol Log) aus. Aus den Verbindungen werden
    die einliefernden Remote-IP-Adressen extrahiert, pro Receive Connector
    gruppiert und gezaehlt.

    Der Installationspfad wird automatisch ueber die Umgebungsvariable
    ExchangeInstallPath ermittelt - es gibt keine fest verdrahteten Laufwerks-
    oder Pfadangaben mehr. Die Exchange-Version (V14 = 2010, V15 = 2013/2016/2019)
    und der passende Log-Unterordner (FrontEnd / Hub / Legacy) werden anhand des
    tatsaechlich vorhandenen Verzeichnisses automatisch erkannt.

    Optional koennen die IP-Adressen per Reverse-DNS aufgeloest, das Ergebnis als
    CSV exportiert und ein HTML-Report erzeugt werden.

    Typischer Einsatzzweck: Vor einer Exchange-Migration oder Connector-Umstellung
    identifizieren, welche Applikationen / Hosts ueber welchen Receive Connector
    relayen, damit keine Einlieferer beim Umzug der SMTP-Endpunkte vergessen werden.

    Hinweis zur Namensaufloesung: Reverse-DNS nutzt den DNS-Resolver des
    Betriebssystems (also die in der NIC konfigurierten DNS-Server, lokaler
    DNS-Cache und hosts-Datei). Ein abweichender DNS-Server kann nicht angegeben
    werden.

.PARAMETER Backend
    Wertet die Hub-Transport-Logs (Backend) statt der FrontEnd-Logs aus.
    Nur fuer modernes Exchange (2013+). Standard ist FrontEnd, wo externe
    Einlieferungen normalerweise protokolliert werden.

.PARAMETER AddDays
    Negativer Zeitraum in Tagen (Rueckblick), basierend auf dem LastWriteTime
    der Logdateien. Standard: -10 (letzte 10 Tage).

.PARAMETER ResolveHostnames
    Fuehrt fuer jede eindeutige Remote-IP einen Reverse-DNS-Lookup durch
    (einmal pro IP). Nicht aufloesbare Adressen werden als "(not resolved)"
    ausgewiesen.

.PARAMETER ServersToExclude
    Optionale Liste von Remote-IP-Adressen, die aus dem Ergebnis ausgeschlossen
    werden (z. B. eigene Monitoring- oder Scanner-Hosts).

.PARAMETER ToCsv
    Exportiert das Ergebnis als CSV-Datei in das Skriptverzeichnis.

.PARAMETER ToHtml
    Erzeugt einen HTML-Report im Skriptverzeichnis (Zusammenfassung,
    Aufstellung pro Receive Connector und Detailtabelle).

.PARAMETER UniqueIPs
    Gibt nur eindeutige Remote-IP-Adressen zurueck (wirkt auf Pipeline-Ausgabe
    und CSV; der HTML-Report enthaelt unabhaengig davon immer die Detailansicht).

.EXAMPLE
    .\Get-RemoteSmtpServers.ps1 -AddDays -7 -ResolveHostnames -ToHtml

    FrontEnd-Logs der letzten 7 Tage auswerten, Hostnamen aufloesen, HTML-Report
    schreiben.

.EXAMPLE
    .\Get-RemoteSmtpServers.ps1 -Backend -AddDays -4 -ResolveHostnames -ToCsv -ToHtml

    Hub-(Backend)-Logs der letzten 4 Tage auswerten, Hostnamen aufloesen,
    CSV + HTML-Report schreiben.

.EXAMPLE
    .\Get-RemoteSmtpServers.ps1 -AddDays -14 -ServersToExclude '10.0.0.99','10.0.0.100' -UniqueIPs

    Letzte 14 Tage, zwei bekannte Hosts ausschliessen, nur eindeutige IPs
    zurueckgeben.

.NOTES
    Autor:        Niclas Schnell
    Basis:        Idee/Original von Thomas Stensitzki (Apoc70 / Granikos),
                  vollstaendig neu geschrieben fuer lokale Ausfuehrung.
    Kompatibel:   Windows PowerShell 5.1 (Exchange Management Shell)

    Voraussetzungen:
      - Lokale Ausfuehrung auf dem Exchange Server.
      - Protokoll-Logging muss auf dem Receive Connector aktiv sein:
        Get-ReceiveConnector | Format-List Name, ProtocolLoggingLevel
        (steht der Wert auf 'None', existieren keine auswertbaren Logs).
      - Leserechte auf das Protocol-Log-Verzeichnis.

    THIS CODE IS MADE AVAILABLE AS IS, WITHOUT WARRANTY OF ANY KIND.
#>

[CmdletBinding()]
param(
    [switch]$Backend,
    [int]$AddDays = -10,
    [switch]$ResolveHostnames,
    [string[]]$ServersToExclude = @(),
    [switch]$ToCsv,
    [switch]$ToHtml,
    [switch]$UniqueIPs
)

#region Setup

$ScriptDir = Split-Path -Path $script:MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($ScriptDir)) { $ScriptDir = (Get-Location).Path }

$ExchangeInstallPath = $env:ExchangeInstallPath

if ([string]::IsNullOrWhiteSpace($ExchangeInstallPath)) {
    throw 'Environment variable ExchangeInstallPath not found. Run this script locally on an Exchange Server.'
}

$ExchangeInstallPath = $ExchangeInstallPath.TrimEnd('\')

$logCandidates = @()
if ($Backend) {
    $logCandidates += Join-Path -Path $ExchangeInstallPath -ChildPath 'TransportRoles\Logs\Hub\ProtocolLog\SmtpReceive'
}
else {
    $logCandidates += Join-Path -Path $ExchangeInstallPath -ChildPath 'TransportRoles\Logs\FrontEnd\ProtocolLog\SmtpReceive'
}
# Legacy Exchange 2010 layout (no FrontEnd/Hub split)
$logCandidates += Join-Path -Path $ExchangeInstallPath -ChildPath 'TransportRoles\Logs\ProtocolLog\SmtpReceive'

$LogPath = $logCandidates | Where-Object { Test-Path -Path $_ } | Select-Object -First 1

if (-not $LogPath) {
    Write-Warning 'No SMTP Receive protocol log folder found. Checked:'
    $logCandidates | ForEach-Object { Write-Warning ('  {0}' -f $_) }
    throw 'SMTP Receive protocol logging may be disabled, or this transport role is not present on this server.'
}

Write-Verbose ('Using log path: {0}' -f $LogPath)

$ServerName = $env:COMPUTERNAME
$RoleName   = if ($Backend) { 'Backend' } else { 'FrontEnd' }

#endregion

#region Gather log files

$ThresholdDate = (Get-Date).AddDays($AddDays)

$LogFiles = @(Get-ChildItem -Path $LogPath -Filter '*.log' -File |
    Where-Object { $_.LastWriteTime -gt $ThresholdDate } |
    Sort-Object -Property LastWriteTime)

$LogFileCount = $LogFiles.Count

if ($LogFileCount -eq 0) {
    Write-Warning ('No log files newer than {0:yyyy-MM-dd} found in {1}.' -f $ThresholdDate, $LogPath)
    return
}

Write-Verbose ('Found {0} log file(s) to parse.' -f $LogFileCount)

#endregion

#region Parse log files

$Results   = New-Object -TypeName System.Collections.Generic.List[object]
$FileCount = 0

foreach ($File in $LogFiles) {

    $FileCount++
    Write-Progress -Activity ('{0} | Parsing log files' -f $ServerName) `
        -Status ('File [{0}/{1}] : {2}' -f $FileCount, $LogFileCount, $File.Name) `
        -PercentComplete (($FileCount / $LogFileCount) * 100)

    $rawLines = Get-Content -Path $File.FullName -ErrorAction SilentlyContinue
    if (-not $rawLines) { continue }

    $fieldsLine = $rawLines | Where-Object { $_ -like '#Fields:*' } | Select-Object -First 1
    if (-not $fieldsLine) { continue }

    $headers = ($fieldsLine -replace '^#Fields:\s*', '').Split(',')

    $dataLines = $rawLines | Where-Object { $_ -and ($_ -notlike '#*') }
    if (-not $dataLines) { continue }

    $records = $dataLines | ConvertFrom-Csv -Header $headers

    foreach ($record in $records) {

        $remoteEndpoint = $record.'remote-endpoint'
        if ([string]::IsNullOrWhiteSpace($remoteEndpoint)) { continue }

        if ($remoteEndpoint -match '^\[?(?<ip>[0-9a-fA-F:.]+?)\]?:\d+$') {
            $remoteIp = $Matches['ip']
        }
        else {
            $remoteIp = ($remoteEndpoint -split ':')[0]
        }

        if ([string]::IsNullOrWhiteSpace($remoteIp)) { continue }
        if ($ServersToExclude -contains $remoteIp) { continue }

        $Results.Add([PSCustomObject]@{
            RemoteIP    = $remoteIp
            ConnectorId = $record.'connector-id'
        })
    }
}

Write-Progress -Activity ('{0} | Parsing log files' -f $ServerName) -Completed

if ($Results.Count -eq 0) {
    Write-Warning 'No remote SMTP connections found in the parsed log files.'
    return
}

#endregion

#region Aggregate (count connections per IP + connector)

$Aggregated = $Results |
    Group-Object -Property RemoteIP, ConnectorId |
    ForEach-Object {
        $first = $_.Group[0]
        [PSCustomObject]@{
            RemoteIP    = $first.RemoteIP
            ConnectorId = $first.ConnectorId
            Hostname    = ''
            Connections = $_.Count
        }
    }

#endregion

#region Resolve hostnames (once per unique IP)

if ($ResolveHostnames) {
    $uniqueIpList = $Aggregated | Select-Object -ExpandProperty RemoteIP -Unique
    $hostnameMap  = @{}
    $ipIndex = 0
    $ipTotal = @($uniqueIpList).Count

    foreach ($ip in $uniqueIpList) {
        $ipIndex++
        Write-Progress -Activity 'Resolving hostnames' `
            -Status ('[{0}/{1}] {2}' -f $ipIndex, $ipTotal, $ip) `
            -PercentComplete (($ipIndex / $ipTotal) * 100)
        try {
            $resolved = [System.Net.Dns]::GetHostEntry($ip)
            $hostnameMap[$ip] = $resolved.HostName
        }
        catch {
            $hostnameMap[$ip] = '(not resolved)'
        }
    }
    Write-Progress -Activity 'Resolving hostnames' -Completed

    foreach ($row in $Aggregated) {
        $row.Hostname = $hostnameMap[$row.RemoteIP]
    }
}

#endregion

#region Output objects

if ($UniqueIPs) {
    $Output = $Aggregated |
        Group-Object -Property RemoteIP |
        ForEach-Object {
            [PSCustomObject]@{
                RemoteIP    = $_.Name
                Hostname    = $_.Group[0].Hostname
                Connections = ($_.Group | Measure-Object -Property Connections -Sum).Sum
            }
        } |
        Sort-Object -Property RemoteIP
}
else {
    $Output = $Aggregated | Sort-Object -Property RemoteIP, ConnectorId
}

#endregion

#region CSV export

$timeStamp = (Get-Date).ToString('s').Replace(':', '-')

if ($ToCsv) {
    $CsvFileName = Join-Path -Path $ScriptDir -ChildPath ('RemoteSMTPServers-{0}-{1}-{2}.csv' -f $ServerName, $RoleName, $timeStamp)
    $Output | Export-Csv -Path $CsvFileName -Encoding UTF8 -NoTypeInformation -Force
    Write-Host ('CSV report written to: {0}' -f $CsvFileName)
}

#endregion

#region HTML report

if ($ToHtml) {

    $totalConnections = ($Aggregated | Measure-Object -Property Connections -Sum).Sum
    $uniqueIpCount    = (@($Aggregated | Select-Object -ExpandProperty RemoteIP -Unique)).Count
    $connectorCount   = (@($Aggregated | Select-Object -ExpandProperty ConnectorId -Unique)).Count

    # Per-connector breakdown
    $byConnector = $Aggregated |
        Group-Object -Property ConnectorId |
        ForEach-Object {
            [PSCustomObject]@{
                ConnectorId   = $_.Name
                RemoteServers = (@($_.Group | Select-Object -ExpandProperty RemoteIP -Unique)).Count
                Connections   = ($_.Group | Measure-Object -Property Connections -Sum).Sum
            }
        } |
        Sort-Object -Property Connections -Descending

    function ConvertTo-HtmlEncoded {
        param([string]$Text)
        if ($null -eq $Text) { return '' }
        return [System.Net.WebUtility]::HtmlEncode($Text)
    }

    $sb = New-Object -TypeName System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html>')
    [void]$sb.AppendLine('<html lang="en"><head><meta charset="utf-8">')
    [void]$sb.AppendLine('<meta name="viewport" content="width=device-width, initial-scale=1">')
    [void]$sb.AppendLine(('<title>Remote SMTP Servers - {0}</title>' -f (ConvertTo-HtmlEncoded $ServerName)))
    [void]$sb.AppendLine('<style>')
    [void]$sb.AppendLine('body{font-family:Segoe UI,Arial,sans-serif;margin:0;padding:0;background:#f4f5f7;color:#1f2933;}')
    [void]$sb.AppendLine('header{background:#1f3a5f;color:#fff;padding:24px 32px;}')
    [void]$sb.AppendLine('header h1{margin:0;font-size:22px;font-weight:600;}')
    [void]$sb.AppendLine('header .meta{margin-top:6px;font-size:13px;opacity:.85;}')
    [void]$sb.AppendLine('.wrap{padding:24px 32px;}')
    [void]$sb.AppendLine('.cards{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:28px;}')
    [void]$sb.AppendLine('.card{background:#fff;border:1px solid #e1e5ea;border-radius:8px;padding:16px 20px;min-width:150px;box-shadow:0 1px 2px rgba(0,0,0,.04);}')
    [void]$sb.AppendLine('.card .num{font-size:28px;font-weight:700;color:#1f3a5f;}')
    [void]$sb.AppendLine('.card .lbl{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:#52606d;margin-top:4px;}')
    [void]$sb.AppendLine('h2{font-size:16px;color:#1f3a5f;border-bottom:2px solid #e1e5ea;padding-bottom:6px;margin-top:32px;}')
    [void]$sb.AppendLine('table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e1e5ea;border-radius:8px;overflow:hidden;font-size:13px;}')
    [void]$sb.AppendLine('th{background:#eef1f5;text-align:left;padding:10px 12px;font-weight:600;color:#334e68;border-bottom:1px solid #e1e5ea;}')
    [void]$sb.AppendLine('td{padding:8px 12px;border-bottom:1px solid #f0f2f5;}')
    [void]$sb.AppendLine('tr:last-child td{border-bottom:none;}')
    [void]$sb.AppendLine('tr:hover td{background:#f8fafc;}')
    [void]$sb.AppendLine('td.num,th.num{text-align:right;}')
    [void]$sb.AppendLine('footer{padding:16px 32px;font-size:11px;color:#9aa5b1;}')
    [void]$sb.AppendLine('</style></head><body>')

    [void]$sb.AppendLine('<header>')
    [void]$sb.AppendLine(('<h1>Remote SMTP Servers connecting to {0}</h1>' -f (ConvertTo-HtmlEncoded $ServerName)))
    [void]$sb.AppendLine(('<div class="meta">Role: {0} &nbsp;|&nbsp; Period: last {1} day(s) &nbsp;|&nbsp; Generated: {2}</div>' -f `
        (ConvertTo-HtmlEncoded $RoleName), [Math]::Abs($AddDays), (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')))
    [void]$sb.AppendLine('</header>')

    [void]$sb.AppendLine('<div class="wrap">')

    # Summary cards
    [void]$sb.AppendLine('<div class="cards">')
    [void]$sb.AppendLine(('<div class="card"><div class="num">{0}</div><div class="lbl">Unique Remote IPs</div></div>' -f $uniqueIpCount))
    [void]$sb.AppendLine(('<div class="card"><div class="num">{0}</div><div class="lbl">Receive Connectors</div></div>' -f $connectorCount))
    [void]$sb.AppendLine(('<div class="card"><div class="num">{0}</div><div class="lbl">Total Connections</div></div>' -f $totalConnections))
    [void]$sb.AppendLine(('<div class="card"><div class="num">{0}</div><div class="lbl">Log Files Parsed</div></div>' -f $LogFileCount))
    [void]$sb.AppendLine('</div>')

    # Per-connector table
    [void]$sb.AppendLine('<h2>Summary by Receive Connector</h2>')
    [void]$sb.AppendLine('<table><thead><tr><th>Connector</th><th class="num">Remote Servers</th><th class="num">Connections</th></tr></thead><tbody>')
    foreach ($c in $byConnector) {
        [void]$sb.AppendLine(('<tr><td>{0}</td><td class="num">{1}</td><td class="num">{2}</td></tr>' -f `
            (ConvertTo-HtmlEncoded $c.ConnectorId), $c.RemoteServers, $c.Connections))
    }
    [void]$sb.AppendLine('</tbody></table>')

    # Detail table
    [void]$sb.AppendLine('<h2>Remote SMTP Servers (Detail)</h2>')
    $hostnameHeader = if ($ResolveHostnames) { '<th>Hostname</th>' } else { '' }
    [void]$sb.AppendLine(('<table><thead><tr><th>Remote IP</th>{0}<th>Connector</th><th class="num">Connections</th></tr></thead><tbody>' -f $hostnameHeader))
    foreach ($row in ($Aggregated | Sort-Object -Property @{Expression='Connections';Descending=$true}, RemoteIP)) {
        $hostnameCell = if ($ResolveHostnames) { ('<td>{0}</td>' -f (ConvertTo-HtmlEncoded $row.Hostname)) } else { '' }
        [void]$sb.AppendLine(('<tr><td>{0}</td>{1}<td>{2}</td><td class="num">{3}</td></tr>' -f `
            (ConvertTo-HtmlEncoded $row.RemoteIP), $hostnameCell, (ConvertTo-HtmlEncoded $row.ConnectorId), $row.Connections))
    }
    [void]$sb.AppendLine('</tbody></table>')

    [void]$sb.AppendLine('</div>')
    [void]$sb.AppendLine(('<footer>Generated by Get-RemoteSmtpServers.ps1 on {0} &mdash; log source: {1}</footer>' -f `
        (ConvertTo-HtmlEncoded $ServerName), (ConvertTo-HtmlEncoded $LogPath)))
    [void]$sb.AppendLine('</body></html>')

    $HtmlFileName = Join-Path -Path $ScriptDir -ChildPath ('RemoteSMTPServers-{0}-{1}-{2}.html' -f $ServerName, $RoleName, $timeStamp)
    $sb.ToString() | Out-File -FilePath $HtmlFileName -Encoding UTF8 -Force
    Write-Host ('HTML report written to: {0}' -f $HtmlFileName)
}

#endregion

# Return objects to the pipeline
$Output
