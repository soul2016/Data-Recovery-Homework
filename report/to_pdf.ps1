$ErrorActionPreference = 'Stop'
$src = "$env:TEMP\r.docx"
$dst = "$env:TEMP\r.pdf"

$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
try {
    $doc = $word.Documents.Open($src)
    $doc.ExportAsFixedFormat($dst, 17)
    $doc.Close($false)
    Write-Output "PDF saved: $dst"
} catch {
    Write-Output ("ERROR: " + $_.Exception.Message)
} finally {
    try { $word.Quit() } catch {}
}
