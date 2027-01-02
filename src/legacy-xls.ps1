#Requires -Version 7.2
$ErrorActionPreference='Stop'
$inputData=[Console]::In.ReadToEnd() | ConvertFrom-Json -Depth 30
$excel=$null; $book=$null; $sheet=$null; $range=$null
try {
    $excel=New-Object -ComObject Excel.Application
    $excel.Visible=$false
    $excel.DisplayAlerts=$false
    $excel.EnableEvents=$false
    $excel.AskToUpdateLinks=$false
    $excel.AutomationSecurity=3
    # UpdateLinks=0, no external links. Open a disposable local copy only.
    $scratch=$excel.Workbooks.Add()
    try {$excel.Calculation=-4135; $book=$excel.Workbooks.Open([string]$inputData.path,0,$false)} finally {$scratch.Close($false);[void][Runtime.InteropServices.Marshal]::ReleaseComObject($scratch)}
    if ($book.ReadOnly -or $book.HasVBProject -or $book.Excel4MacroSheets.Count -gt 0 -or $book.Excel4IntlMacroSheets.Count -gt 0) {throw 'Protected or macro-containing legacy workbook refused.'}
    $excel.Calculation=-4135
    if ($inputData.sheet) {$sheet=$book.Worksheets.Item([string]$inputData.sheet)} else {$sheet=$book.Worksheets.Item(1)}
    $rangeText=[string]$inputData.range
    if ($rangeText -cmatch '^[A-Za-z]{1,2}[1-9][0-9]{0,4}$') { $rangeText = "$rangeText`:$rangeText" }
    if ($rangeText -cnotmatch '^[A-Za-z]{1,2}[1-9][0-9]{0,4}:[A-Za-z]{1,2}[1-9][0-9]{0,4}$') {throw 'Expected a bounded A1 range.'}
    $range=$sheet.Range($rangeText)
    if (($range.Row + $range.Rows.Count - 1) -gt 65536 -or ($range.Column + $range.Columns.Count - 1) -gt 256 -or $range.Cells.Count -gt 10000) {throw 'Range exceeds legacy XLS limits.'}
    if ($inputData.rows.Count -gt $range.Rows.Count) {throw 'Content overflows range rows.'}
    for($y=0;$y -lt $inputData.rows.Count;$y++) {
        if ($inputData.rows[$y].Count -gt $range.Columns.Count) {throw 'Content overflows range columns.'}
        for($x=0;$x -lt $inputData.rows[$y].Count;$x++) {
            $cell=$range.Cells.Item($y+1,$x+1)
            try {
                if ($cell.MergeCells -or $cell.HasArray) {throw 'Merged or array-formula cells are not supported.'}
                $v=$inputData.rows[$y][$x]
                if ($null -eq $v) {$cell.ClearContents() | Out-Null}
                elseif ($v -is [string]) {
                    if ($inputData.allowFormulas -eq $true -and $v.StartsWith('=')) { $cell.Formula = $v }
                    else { $cell.Value2="'"+$v }
                }
                elseif ($v -is [bool]) {$cell.Value2=$v}
                else {$cell.Value2=[double]$v}
            } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($cell) }
        }
    }
    $excel.CalculateBeforeSave=$false
    $book.Save()
    [Console]::WriteLine('ok')
} finally {
    if($range){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($range)}
    if($sheet){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($sheet)}
    if($book){try{$book.Close($false)}finally{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($book)}}
    if($excel){try{$excel.Quit()}finally{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($excel)}}
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}
