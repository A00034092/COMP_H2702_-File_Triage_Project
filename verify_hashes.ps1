# verify_hashes.ps1 | checks the python hashes again with Get-FileHash
# run python triage.py first

$folder = "data"
if ($args.Count -gt 0) {
    $folder = $args[0]
}

$folderPath = Join-Path $PSScriptRoot $folder
$referenceFile = Join-Path $PSScriptRoot "data\hashes_reference.csv"
$reportFile = Join-Path $PSScriptRoot "reports\triage_report.json"
$outputFile = Join-Path $PSScriptRoot "reports\powershell_hash_check.csv"

function Show-Title {
    Write-Output "PowerShell hash check with Get-FileHash"
    Write-Output "Folder: $folder"
}

Show-Title

if (-not (Test-Path $folderPath)) {
    Write-Output "Folder not found: $folder"
    exit
}

$knownHashes = @()
if (Test-Path $referenceFile) {
    $validRows = Import-Csv -Path $referenceFile |
        Where-Object { $_.sha256 -match "^[0-9a-fA-F]{64}$" }
    foreach ($row in $validRows) {
        $knownHashes += $row.sha256.ToLower()
    }
} else {
    Write-Output "Reference file not found: data\hashes_reference.csv"
}

$report = $null
if (Test-Path $reportFile) {
    $report = Get-Content -Path $reportFile -Raw | ConvertFrom-Json
    if ($report.run.target_folder -ne $folder) {
        Write-Output "The Python report is for $($report.run.target_folder). Run: python triage.py $folder"
        $report = $null
    }
} else {
    Write-Output "Python report not found. Run: python triage.py $folder"
}

$files = Get-ChildItem -Path $folderPath -File |
    Where-Object { $_.Name -ne "README.txt" -and $_.Name -ne "hashes_reference.csv" } |
    Sort-Object Name

$results = @()
foreach ($file in $files) {
    $hash = (Get-FileHash -Path $file.FullName -Algorithm SHA256).Hash.ToLower()

    if ($knownHashes -contains $hash) {
        $status = "KNOWN"
    } else {
        $status = "UNKNOWN"
    }

    $pythonCheck = "NOT CHECKED"
    if ($report) {
        $pythonFile = $report.files | Where-Object { $_.filename -eq $file.Name }
        if (-not $pythonFile) {
            $pythonCheck = "MISSING IN REPORT"
        } elseif ($pythonFile.sha256 -eq $hash) {
            $pythonCheck = "MATCH"
        } else {
            $pythonCheck = "MISMATCH"
        }
    }

    $results += [PSCustomObject]@{
        Name        = $file.Name
        SHA256      = $hash
        Status      = $status
        PythonCheck = $pythonCheck
    }
}

$results | Select-Object Name, Status, PythonCheck | Format-Table -AutoSize | Out-String | Write-Output

# files with the same hash
$duplicates = $results | Group-Object SHA256 | Where-Object { $_.Count -gt 1 }
foreach ($group in $duplicates) {
    Write-Output "Same content: $($group.Group.Name -join ', ')"
}

$problems = $results | Where-Object { $_.PythonCheck -ne "MATCH" }
if (-not $report) {
    Write-Output "Comparison with the Python report was skipped"
} elseif ($problems) {
    Write-Output "Some hashes do not match the Python report"
} else {
    Write-Output "All $($results.Count) hashes match the Python report"
}

$results | Export-Csv -Path $outputFile -NoTypeInformation
Write-Output "Saved: reports\powershell_hash_check.csv"
