<#
 CrossGuard Windows agent (PowerShell 5.1+). Run as Administrator (needs to read the Security log).
 Sends failed-logon events (ID 4625) to the Linux CrossGuard receiver over TCP.
 Line format: TOKEN|epoch|host|eventid|ip|user
 Usage: .\agent.ps1 -Server 192.168.56.10 -Port 5514 -Token change-me
 NOTE: plain TCP + shared token = lab-grade. For production tunnel it (SSH/WireGuard/TLS).
#>
param(
  [Parameter(Mandatory=$true)][string]$Server,
  [int]$Port = 5514,
  [Parameter(Mandatory=$true)][string]$Token,
  [int]$IntervalSec = 5
)
$last = (Get-Date).AddSeconds(-$IntervalSec)
while ($true) {
  $now = Get-Date
  try {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$last} -ErrorAction SilentlyContinue
    if ($events) {
      $client = New-Object System.Net.Sockets.TcpClient($Server, $Port)
      $writer = New-Object System.IO.StreamWriter($client.GetStream())
      foreach ($e in $events) {
        $xml  = [xml]$e.ToXml()
        $data = @{}; foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
        $ip   = $data['IpAddress']; $user = $data['TargetUserName']
        if ($ip -and $ip -ne '-') {
          $epoch = [int][double]::Parse((Get-Date $e.TimeCreated.ToUniversalTime() -UFormat %s))
          $writer.WriteLine("$Token|$epoch|$env:COMPUTERNAME|4625|$ip|$user")
        }
      }
      $writer.Flush(); $writer.Close(); $client.Close()
    }
  } catch { Write-Warning "send failed: $_" }
  $last = $now
  Start-Sleep -Seconds $IntervalSec
}
