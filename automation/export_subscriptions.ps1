# Exports every WMI subscription in root\subscription to JSON for the offline detector.
# Read-only: it does not create, change or remove any WMI object.
$ErrorActionPreference = "Stop"

$Namespace = "root\subscription"
$OutputPath = Join-Path (Split-Path -Parent $PSScriptRoot) "results\vm_subscriptions.json"

# The detector accepts the raw SID bytes, so no account name is looked up or stored
function Get-CreatorSid($Instance) {
    if ($null -eq $Instance.CreatorSID) { return $null }
    return , [int[]]$Instance.CreatorSID
}

$Filters = @(Get-CimInstance -Namespace $Namespace -ClassName "__EventFilter")
$Consumers = @(Get-CimInstance -Namespace $Namespace -ClassName "__EventConsumer")
$Bindings = @(Get-CimInstance -Namespace $Namespace -ClassName "__FilterToConsumerBinding")

$Records = @(foreach ($Binding in $Bindings) {
    $FilterName = $Binding.Filter.Name
    $ConsumerName = $Binding.Consumer.Name
    $ConsumerType = $Binding.Consumer.CimClass.CimClassName
    if (-not $ConsumerType) { $ConsumerType = $Binding.Consumer.CimSystemProperties.ClassName }

    $Filter = $Filters | Where-Object { $_.Name -eq $FilterName } | Select-Object -First 1
    $Consumer = $Consumers | Where-Object {
        $_.Name -eq $ConsumerName -and $_.CimSystemProperties.ClassName -eq $ConsumerType
    } | Select-Object -First 1

    $FilterPath = "${Namespace}:__EventFilter.Name=`"$FilterName`""
    $ConsumerPath = "${Namespace}:$ConsumerType.Name=`"$ConsumerName`""

    [ordered]@{
        subscription_id = "$FilterName"
        computer = $env:COMPUTERNAME
        namespace = $Namespace
        filter = if ($Filter) { [ordered]@{
            name = $Filter.Name
            query = $Filter.Query
            query_language = $Filter.QueryLanguage
            event_namespace = $Filter.EventNamespace
            path = $FilterPath
            creator_sid = Get-CreatorSid $Filter
        } } else { $null }
        consumer = if ($Consumer) { [ordered]@{
            name = $Consumer.Name
            type = $ConsumerType
            command_line = $Consumer.CommandLineTemplate
            executable_path = $Consumer.ExecutablePath
            script_text = $Consumer.ScriptText
            script_file_name = $Consumer.ScriptFileName
            scripting_engine = $Consumer.ScriptingEngine
            path = $ConsumerPath
            creator_sid = Get-CreatorSid $Consumer
        } } else { $null }
        binding = [ordered]@{
            filter = $FilterName
            consumer = $ConsumerName
            filter_path = $FilterPath
            consumer_path = $ConsumerPath
            creator_sid = Get-CreatorSid $Binding
        }
    }
})

ConvertTo-Json -InputObject $Records -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "Exported $($Records.Count) subscription(s) to: $OutputPath"
$Records | ForEach-Object { [pscustomobject]@{ Filter = $_.filter.name; Consumer = $_.consumer.type; Query = $_.filter.query } } | Format-Table -Wrap
