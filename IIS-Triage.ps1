#requires -Version 4.0
# IIS-Triage.ps1 v1.0 | Windows Server 2012 R2+ | run elevated in 64-bit Windows PowerShell.
# Reads local evidence. Writes only reports. No downloads, remediation or policy changes.
# Run from a private folder OUTSIDE the web roots. Do not put reports on a website.
# Sources: https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/
# https://www.acronis.com/en/tru/posts/nemesiis-48-hours-in-who-is-exploiting-cve-2026-142748-and-what-they-want/
[CmdletBinding()]
param(
    [ValidateRange(1,365)][int]$Days=30,
    [string[]]$ExtraLogRoot=@(),
    [string[]]$ExtraWebRoot=@(),
    [ValidateRange(1000,5000000)][int]$MaxEvents=250000
)
$ErrorActionPreference='Stop'
$start=[DateTime]::UtcNow
$since=$start.AddDays(-$Days)
$counts=@{}
$notes=New-Object 'System.Collections.Generic.List[string]'
$seen=@{}
$toolRx='(?i)(^|[\\/])(cmd|powershell|pwsh|mshta|certutil|curl|whoami|wscript|cscript|bitsadmin|rundll32|regsvr32|net1?|nltest|wmic)\.exe$'
$iocRx='(?i)NEMESIIS|GoogleUpdeter|watchdog\.vbs\b|[\\/]ProgramData[\\/]winsvc\.exe\b'
function Note([string]$s) { $notes.Add($s); Write-Host $s }
function Record($level,$rule,$detail,$when=$null) {
    $key="$level : $rule"
    $counts[$key]=1+[int]$counts[$key]
    if($counts[$key] -gt 500){return}
    $utc=''
    if($when -is [datetime]){$utc=$when.ToUniversalTime().ToString('o')}
    $row=[ordered]@{Level=$level;Rule=$rule;EventUTC=$utc;Detail=$detail}
    $writer.WriteLine((ConvertTo-Json -InputObject $row -Depth 4 -Compress))
}
function Section($label,[scriptblock]$action) {
    Write-Host "Checking $label ..."
    try { & $action } catch {Record GAP $label $_.Exception.Message}
}
function CheckLine([string]$line,$path,$number,$columns) {
    if(!$line -or $line.StartsWith('#')){return}
    $time=$null
    if($line -match '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d'){
        $stamp=$Matches[0]
        if($stamp -lt $since.ToString('yyyy-MM-dd HH:mm:ss')){return}
        $time=[datetime]::ParseExact($stamp,'yyyy-MM-dd HH:mm:ss',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)
    }
    if($line.Contains('%')){
        try { $lineDecoded=[Uri]::UnescapeDataString([Uri]::UnescapeDataString($line)) }
        catch { $lineDecoded=$line; Record GAP 'URL decoding' "$path line $number" }
    }else{$lineDecoded=$line}
    if($lineDecoded -match 'NEMESIIS'){ $rule='NemesIIS text in request' }
    elseif($lineDecoded -match 'WinSxS' -and $lineDecoded -match '\.aspx|\.\.[\\/]|[\\/]\.\.'){ $rule='WinSxS and ASP.NET or traversal' }
    elseif($lineDecoded -match '[\\/]\([SX]\(' -and $lineDecoded -match '[\\/]\.\.'){ $rule='Session path and traversal' }
    elseif($lineDecoded -match 'WinSxS'){ $rule='WinSxS reference' }
    else{return}
    $detail=@{File=$path;Line=$number}
    if($columns.Count){
        $parts=$line -split '\s+'
        foreach($field in 'c-ip','sc-status','cs-method','s-sitename'){
            if($columns.ContainsKey($field)){$detail[$field]=$parts[$columns[$field]]}
        }
    }
    Record REQUEST $rule $detail $time
}
function ReadLog($file) {
    $stream=[IO.File]::Open($file.FullName,'Open','Read','ReadWrite, Delete')
    try {
        $reader=New-Object IO.StreamReader($stream)
        $n=0; $fields=@{}
        while($null -ne ($line=$reader.ReadLine())){
            $n++
            if($line -match '^#Fields:\s*(.*)'){
                $fields=@{};$i=0
                foreach($f in ($Matches[1] -split '\s+')){$fields[$f]=$i;$i++}
            }elseif($line -and $line[0] -ne '#' -and $line -match 'WinSxS|nemesiis|%[0-9a-f]{2}|[\\/]\([SX]\('){
                CheckLine $line $file.FullName $n $fields
            }
        }
        $script:logCount++
        if($file.FullName -notmatch '\\HTTPERR\\'){$script:siteLogs++}
        Record INFO 'Text log read' @{Path=$file.FullName;Lines=$n;ModifiedUTC=$file.LastWriteTimeUtc.ToString('o')}
        if(!$fields.Count){Record GAP 'No W3C field header' $file.FullName}
    }finally{$stream.Dispose()}
}
function Walk($root,$mode) {
    $root=[Environment]::ExpandEnvironmentVariables([string]$root)
    if($root -notmatch '^[A-Za-z]:\\' -or $root.Length -le 3){Record GAP 'Nonlocal or broad root skipped' $root;return}
    $stack=New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($root)
    while($stack.Count){
        $dir=$stack.Pop()
        $key=$mode+':'+$dir.TrimEnd('\')
        if($seen[$key]){continue}
        $seen[$key]=$true
        try {
            $item=Get-Item -LiteralPath $dir -Force
            if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){Record GAP 'Link skipped' $dir;continue}
            $items=Get-ChildItem -LiteralPath $dir -Force
        } catch {Record GAP 'Directory not read' $_.Exception.Message;continue}
        foreach($file in $items){
            if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){Record GAP 'Link skipped' $file.FullName;continue}
            if($file.PSIsContainer){$stack.Push($file.FullName);continue}
            try {
                if($mode -eq 'logs'){
                    if($file.LastWriteTimeUtc -lt $since){continue}
                    if($file.Extension -eq '.log'){ ReadLog $file }
                    elseif($file.Extension -match '^\.(zip|gz|etl|blg)$'){ Record GAP 'Archive or binary log skipped' $file.FullName }
                }else{
                    $script:webCount++
                    if($file.Name -match '^watchdog\.vbs$'){Record HIGH 'Watchdog filename' $file.FullName $file.LastWriteTimeUtc}
                    if(($file.LastWriteTimeUtc -ge $since -or $file.CreationTimeUtc -ge $since) -and
                       $file.Extension -match '^\.(aspx?|ascx|asmx|ashx|asax|cshtml|vbhtml|cs|vb|dll|config|php\d*|exe|ps1|vbs|bat|cmd|jsp)$'){
                        Record REVIEW 'Recent web executable or config' @{Path=$file.FullName;CreatedUTC=$file.CreationTimeUtc.ToString('o');Bytes=$file.Length} $file.LastWriteTimeUtc
                    }
                }
            }catch{Record GAP 'File not processed' @{File=$file.FullName;Error=$_.Exception.Message}}
        }
    }
}
function CheckEvent($channel,$id,$recordId,$when,$data) {
    $ref=@{Log=$channel;Id=$id;Record=$recordId}
    $values=$data.Values -join ' '
    if($id -in 4688,1,7045,4698,4702,13 -and $values -match $iocRx){
        Record HIGH 'Campaign marker in event' $ref $when
    }
    switch($id){
        1 {
            if($data.ParentImage -match '\\w3wp\.exe$' -and $data.Image -match $toolRx){
                $ref.Image=$data.Image; Record HIGH 'Sysmon IIS child tool' $ref $when
            }
        }
        4688 {
            if($data.NewProcessName -match $toolRx){
                $ref.Image=$data.NewProcessName; $ref.CreatorPID=$data.ProcessId
                if($data.ParentProcessName -match '\\w3wp\.exe$'){Record HIGH 'Security IIS child tool' $ref $when}
                elseif($data.SubjectDomainName -eq 'IIS APPPOOL' -or $data.TargetDomainName -eq 'IIS APPPOOL'){
                    Record REVIEW 'Tool under application pool identity' $ref $when
                }
            }
        }
        1102 {Record HIGH 'Security log cleared' $ref $when}
        1116 {Record REVIEW 'Defender detection' $ref $when}
        4720 {Record REVIEW 'Account created' $ref $when}
        4732 {Record REVIEW 'Local group member added' $ref $when}
        7045 {Record REVIEW 'Service installed' $ref $when}
        4698 {Record REVIEW 'Task created' $ref $when}
        4702 {Record REVIEW 'Task changed' $ref $when}
        4624 {if($data.LogonType -eq '10'){Record INFO 'Remote interactive logon' $ref $when}}
    }
}
function Events($channel,$ids) {
    try {
        $meta=Get-WinEvent -ListLog $channel
        if(!$meta.IsEnabled -or !$meta.RecordCount){Record GAP 'Log disabled or empty' $channel;return}
        $old=(Get-WinEvent -LogName $channel -Oldest -MaxEvents 1).TimeCreated.ToUniversalTime()
        Note "$channel oldest available UTC: $($old.ToString('s'))"
        if($old -gt $since){Record GAP 'Retention may not cover window' $channel}
        $tally=@{};$total=0
        try {
            Get-WinEvent -FilterHashtable @{LogName=$channel;Id=$ids;StartTime=$since.ToLocalTime();EndTime=$start.ToLocalTime()} -MaxEvents $MaxEvents |
            ForEach-Object {
                $evt=$_
                $total++
                $id=[int]$evt.Id
                $tally[$id]=1+[int]$tally[$id]
                try {
                    $data=@{}
                    if($id -in 1,13,4688,7045,4698,4702,4624){
                        $xml=[xml]$evt.ToXml()
                        foreach($node in $xml.Event.EventData.Data){$data[$node.GetAttribute('Name')]=$node.InnerText}
                    }
                    CheckEvent $channel $id $evt.RecordId $evt.TimeCreated $data
                } catch {Record GAP 'Event parse failure' "$channel/$($evt.RecordId) $($_.Exception.Message)"}
            }
        }catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
        if($total -ge $MaxEvents){Record GAP 'Event limit reached. Older events may be missing' $channel}
        $stats=foreach($code in $ids){"$code=$([int]$tally[$code])"}
        Note "$channel events examined: $($stats -join ', ')"
        if(($ids -contains 4688 -and !$tally[4688]) -or ($ids -contains 1 -and !$tally[1])){Record GAP 'No process history in channel' $channel}
    }catch{Record GAP 'Event channel unavailable' "$channel : $($_.Exception.Message)";Note "$channel unavailable or incomplete"}
}

# Main
if($env:OS -ne 'Windows_NT' -or ![Environment]::Is64BitProcess){throw 'Use 64-bit Windows PowerShell on the server.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as administrator.'}
$out=Join-Path $PSScriptRoot ('IIS-Report-'+$start.ToString('yyyyMMdd-HHmmss')+'-'+$PID)
$null=New-Item -ItemType Directory -Path $out
$writer=New-Object IO.StreamWriter((Join-Path $out 'LocalDetails.jsonl'),$false,[Text.Encoding]::UTF8)
$logCount=0;$webCount=0;$siteLogs=0
$logRoots=@($ExtraLogRoot)
$webRoots=@($ExtraWebRoot)
$complete=$false
try {
    Note "IIS triage v1.0 | UTC start $($start.ToString('s')) | lookback $Days days"
    Note 'Counts only. HIGH needs urgent investigation. REQUEST is not proof of execution.'
    Note 'REVIEW may be legitimate. GAP means limited coverage. INFO is inventory.'
    Note 'No matches cannot rule out compromise, including in-memory execution.'
    Note '2012 R2 event 4688 lacks parent image. Sysmon must already have been logging for historical parent checks.'
    Section 'Operating system' {
        $os=Get-CimInstance Win32_OperatingSystem
        Record INFO 'OS' @{Name=$os.Caption;Version=$os.Version;Boot=$os.LastBootUpTime.ToUniversalTime().ToString('o')}
    }
    $procs=@{}
    Section 'Running processes' {
        foreach($proc in Get-CimInstance Win32_Process){$procs[[int]$proc.ProcessId]=$proc}
        foreach($proc in $procs.Values){
            $parent=$procs[[int]$proc.ParentProcessId]
            $d=@{Name=$proc.Name;Image=$proc.ExecutablePath;PID=$proc.ProcessId;Parent=$parent.Name;ParentPID=$proc.ParentProcessId}
            if($proc.Name -eq 'w3wp.exe'){Record INFO 'Current IIS worker' $d}
            if($parent.Name -eq 'w3wp.exe' -and $parent.CreationDate -le $proc.CreationDate){
                if($proc.Name -match $toolRx){Record HIGH 'Live IIS child tool' $d $proc.CreationDate}
                else{Record INFO 'Other IIS child' $d $proc.CreationDate}
            }
            if($proc.CommandLine -match $iocRx -or $proc.ExecutablePath -match $iocRx){Record HIGH 'Running process marker' $d}
        }
    }
    Section 'Network snapshot' {
        Get-NetTCPConnection | Where-Object {$_.State -eq 'Established'} | ForEach-Object {
            $owner=$procs[[int]$_.OwningProcess]
            $d=@{Image=$owner.Name;PID=$_.OwningProcess;LocalPort=$_.LocalPort;Remote=$_.RemoteAddress;RemotePort=$_.RemotePort}
            if($_.RemoteAddress -eq '179.43.175.22'){Record HIGH 'Reported campaign IP' $d}
            elseif($owner.Name -match $toolRx){Record REVIEW 'Tool with TCP connection' $d}
            else{Record INFO 'Established TCP' $d}
        }
    }
    Section 'IIS configuration' {
        Import-Module WebAdministration
        foreach($pool in Get-ChildItem IIS:\AppPools){
            $d=@{Name=$pool.Name;Runtime=$pool.managedRuntimeVersion;State=[string]$pool.state;AutoStart=[bool]$pool.autoStart}
            if($pool.managedRuntimeVersion -and ($pool.state -eq 'Started' -or $pool.autoStart -eq $true)){Record REVIEW 'Managed pool running or autoStart' $d}
            else{Record INFO 'Application pool' $d}
        }
        foreach($site in Get-Website){
            $script:webRoots+=[string]$site.physicalPath
            if($site.logFile.directory){$script:logRoots+=[string]$site.logFile.directory}
            else{Record GAP 'Unresolved site log path' $site.Name}
            Record INFO 'IIS site' @{Name=$site.Name;Id=$site.Id;Path=$site.physicalPath;Logs=$site.logFile.directory}
            if($site.logFile.enabled -eq $false){Record GAP 'Site logging disabled' $site.Name}
        }
        $dirs=Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/sites/site/application/virtualDirectory'
        foreach($vdir in $dirs){$script:webRoots+=[string]$vdir.physicalPath}
    }
    if(!$webRoots.Count){$webRoots+=("$env:SystemDrive\inetpub\wwwroot")}
    if(!$logRoots.Count){$logRoots+=("$env:SystemDrive\inetpub\logs\LogFiles")}
    if(Test-Path "$env:windir\System32\LogFiles\HTTPERR"){$logRoots+="$env:windir\System32\LogFiles\HTTPERR"}
    Section 'Startup entries' {
        foreach($base in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion','HKCU:\Software\Microsoft\Windows\CurrentVersion'){
            foreach($part in 'Run','RunOnce'){
                $rk=Join-Path $base $part
                if(!(Test-Path -LiteralPath $rk)){continue}
                $reg=Get-Item -LiteralPath $rk
                foreach($name in $reg.GetValueNames()){
                    $val="$name "+$reg.GetValue($name)
                    if($val -match $iocRx){Record HIGH 'Startup marker' "$rk : $name"}
                    elseif($val -match '\\Temp\\|powershell|mshta|wscript|cscript'){Record REVIEW 'Startup script or temp path' "$rk : $name"}
                }
            }
        }
    }
    Section 'Services' {
        foreach($svc in Get-CimInstance Win32_Service){
            if($svc.PathName -match $iocRx){Record HIGH 'Service marker' $svc.Name}
            elseif($svc.PathName -match '\\Temp\\|\\Users\\Public\\|powershell\.exe|mshta\.exe'){Record REVIEW 'Unusual service path' $svc.Name}
        }
    }
    Section 'Scheduled tasks' {
        foreach($task in Get-ScheduledTask){
            foreach($action in $task.Actions){
                $cmd="$($action.Execute) $($action.Arguments)"
                $name=$task.TaskPath+$task.TaskName
                if($cmd -match $iocRx){Record HIGH 'Scheduled task marker' $name}
                elseif($cmd -match '\\Temp\\|\\Users\\Public\\|mshta\.exe|-(enc|encodedcommand)\s'){Record REVIEW 'Unusual scheduled task' $name}
            }
        }
    }
    Section 'Temporary file indicators' {
        foreach($path in "$env:ProgramData\winsvc.exe","$env:ProgramData\watchdog.vbs","$env:windir\Temp\watchdog.vbs","$env:TEMP\watchdog.vbs"){
            if(Test-Path -LiteralPath $path -PathType Leaf){Record HIGH 'Reported filename' $path (Get-Item -LiteralPath $path -Force).LastWriteTimeUtc}
        }
        Get-ChildItem -LiteralPath "$env:windir\Temp" -Filter 'o_*.txt' -Force -File | Where-Object {$_.LastWriteTimeUtc -ge $since} |
            ForEach-Object {Record REVIEW 'Temporary output filename' $_.FullName $_.LastWriteTimeUtc}
    }
    Section 'Event logs' {
        Events 'Security' @(1102,4720,4732,4698,4702)
        Events 'Security' @(4688)
        Events 'Security' @(4624)
        Events 'System' @(7045)
        Events 'Microsoft-Windows-Sysmon/Operational' @(1,13)
        Events 'Microsoft-Windows-Windows Defender/Operational' @(1116)
    }
    $writer.Flush()
    Section 'Web files' {foreach($root in $webRoots){Walk $root 'web'}}
    Section 'IIS and HTTPERR logs' {foreach($root in $logRoots){Walk $root 'logs'}}
    if(!$webCount){Record GAP 'No web files examined' 'Check roots'}
    if(!$siteLogs){Record GAP 'No recent non-HTTPERR logs examined' 'Check roots'}
    Note "Web files enumerated: $webCount. Recent text log files read (including HTTPERR): $logCount."
    Note 'W3C dates use UTC. Other formats use file modification time. Verify site coverage in local details.'
    $complete=$true
}finally{
    $writer.Dispose()
    if(!$complete){Note 'INCOMPLETE: stopped before all checks finished.'}
    Note 'LocalDetails.jsonl contains up to 500 examples per rule. Counts below include all matches examined.'
    foreach($key in ($counts.Keys | Sort-Object)){Note "$key = $($counts[$key])"}
    $notes | Set-Content -LiteralPath (Join-Path $out 'Summary.txt') -Encoding UTF8
    Write-Host "Reports: $out"
}

