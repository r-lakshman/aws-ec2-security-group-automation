param(
    [ValidateRange(1, 60)]
    [int]$IntervalMinutes = 5
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$pythonPath = Join-Path $repoRoot ".venv\Scripts\python.exe"
$runnerPath = Join-Path $PSScriptRoot "run_update_hidden.ps1"
$powerShellPath = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$configPath = Join-Path $repoRoot "config.json"

if (-not (Test-Path $pythonPath)) {
    throw "Virtual environment Python not found at $pythonPath. Create .venv first."
}

if (-not (Test-Path $runnerPath)) {
    throw "Background runner not found at $runnerPath."
}

if (-not (Test-Path $configPath)) {
    throw "Configuration file not found at $configPath. Create config.json first."
}

$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$taskName = "AWS EC2 Security Group IP Automation"
$eventQuery = @"
<QueryList>
  <Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational">
    <Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[Provider[@Name='Microsoft-Windows-NetworkProfile'] and EventID=10000]]</Select>
  </Query>
</QueryList>
"@

$escapedUser = [System.Security.SecurityElement]::Escape($currentUser)
$escapedPowerShell = [System.Security.SecurityElement]::Escape($powerShellPath)
$escapedRepoRoot = [System.Security.SecurityElement]::Escape($repoRoot)
$runnerArguments = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$runnerPath`""
$escapedRunnerArguments = [System.Security.SecurityElement]::Escape($runnerArguments)
$escapedEventQuery = [System.Security.SecurityElement]::Escape($eventQuery)
$startBoundary = (Get-Date).AddMinutes(1).ToString("s")

$taskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Refresh the managed SSH ingress IP when the network reconnects, at logon, and periodically.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>$escapedUser</UserId>
    </LogonTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>$escapedEventQuery</Subscription>
      <Delay>PT15S</Delay>
    </EventTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>PT${IntervalMinutes}M</Interval>
        <Duration>P3650D</Duration>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>$startBoundary</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>$escapedUser</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$escapedPowerShell</Command>
      <Arguments>$escapedRunnerArguments</Arguments>
      <WorkingDirectory>$escapedRepoRoot</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@

Register-ScheduledTask -TaskName $taskName -Xml $taskXml -Force | Out-Null

Write-Host "Registered '$taskName'. It runs on network connection, at logon, and every $IntervalMinutes minute(s)."
Write-Host "To remove it: Unregister-ScheduledTask -TaskName '$taskName' -Confirm:`$false"
