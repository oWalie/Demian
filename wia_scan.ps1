param(
    [Parameter(Mandatory = $true)]
    [string]$OutputPath
)

$deviceManager = New-Object -ComObject WIA.DeviceManager
if ($deviceManager.DeviceInfos.Count -eq 0) {
    throw "Kein Scanner über WIA gefunden."
}

$deviceInfo = $deviceManager.DeviceInfos.Item(1)
$device = $deviceInfo.Connect()
$item = $device.Items.Item(1)
$image = $item.Transfer("{B96B3CAB-0728-11D3-9D7B-0000F81EF32E}") # JPEG

$image.SaveFile($OutputPath)
Write-Host "Scan gespeichert: $OutputPath"
