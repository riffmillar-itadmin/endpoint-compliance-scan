# Pester tests for the Power BI project in powerbi\. Power BI Desktop is what
# opens it, so these check what can be checked without it: the files parse,
# every field a visual or filter uses exists in the model, the model reads the
# fields the scanner writes, and nothing local is in the files.
#
# Run through ..\Test-ComplianceScan.ps1, which pins the Pester version and can
# run both PowerShell editions.

BeforeDiscovery {
    $discoveryRoot = Split-Path $PSScriptRoot -Parent
    # Desktop leaves its own settings in .pbi\localSettings.json; git ignores them.
    $script:JsonFiles = @(Get-ChildItem -LiteralPath (Join-Path $discoveryRoot 'powerbi') -Recurse -File -Force |
        Where-Object { $_.Extension -in '.json', '.pbir', '.pbism', '.pbip', '.platform' -and $_.Name -ne 'localSettings.json' } |
        ForEach-Object {
            $name = $_.FullName.Substring($discoveryRoot.Length + 1)
            $doc = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
            # Desktop writes .pbip, .pbir, .pbism and its layout and editor
            # settings without a $schema. Report definition files always have one.
            $needsSchema = [bool]$doc.PSObject.Properties['$schema'] -or $name -match '[\\/]definition[\\/]'
            @{ Path = $_.FullName; Name = $name; NeedsSchema = $needsSchema }
        })
    $script:SchemaFiles = @($JsonFiles | Where-Object { $_.NeedsSchema })
}

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    $script:Project = Join-Path $Root 'powerbi'
    $script:Model = Join-Path $Project 'EndpointComplianceScan.SemanticModel/definition'
    $script:Report = Join-Path $Project 'EndpointComplianceScan.Report/definition'
    . (Join-Path $Root 'Invoke-EndpointComplianceScan.ps1')

    function ConvertFrom-TmdlName {
        # 'Fail count' -> Fail count; 'it''s' -> it's
        param([string]$Name)
        $Name = $Name.Trim()
        if ($Name.StartsWith("'")) { return $Name.Substring(1, $Name.Length - 2).Replace("''", "'") }
        $Name
    }

    function Get-ModelTable {
        # Each table file: its name, column names and measure names.
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $Model 'tables') -Filter '*.tmdl') {
            $lines = [IO.File]::ReadAllLines($file.FullName)
            $name = ConvertFrom-TmdlName (@($lines | Where-Object { $_ -match '^table ' })[0] -replace '^table ', '')
            [pscustomobject]@{
                Name     = $name
                File     = $file.FullName
                Text     = [IO.File]::ReadAllText($file.FullName)
                # A calculated column is `column Name = expression`.
                Columns  = @($lines | Where-Object { $_ -match '^\tcolumn ' } | ForEach-Object { ConvertFrom-TmdlName (($_ -replace '^\tcolumn ', '') -replace '\s*=.*$', '') })
                Measures = @($lines | Where-Object { $_ -match '^\tmeasure ' } | ForEach-Object { ConvertFrom-TmdlName (($_ -replace '^\tmeasure ', '') -replace '\s*=.*$', '') })
            }
        }
    }

    function Get-FieldReference {
        # Every Column and Measure reference in a report JSON object, as
        # Kind / Entity / Property. Filters name their table through an alias in
        # From, so the aliases are carried down.
        param($Node, [hashtable]$Alias = @{})
        if ($null -eq $Node -or $Node -is [string] -or $Node -is [ValueType]) { return }
        if ($Node -is [Collections.IEnumerable]) {
            foreach ($item in $Node) { Get-FieldReference $item $Alias }
            return
        }
        $props = @($Node.PSObject.Properties | ForEach-Object { $_.Name })
        if ($props -contains 'From' -and $props -contains 'Where') {
            $Alias = $Alias.Clone()
            foreach ($f in @($Node.From)) { $Alias[$f.Name] = $f.Entity }
        }
        foreach ($kind in 'Column', 'Measure') {
            if ($props -contains $kind) {
                $ref = $Node.$kind.Expression.SourceRef
                $entity = if ($ref.PSObject.Properties['Entity']) { $ref.Entity } else { $Alias[$ref.Source] }
                [pscustomobject]@{ Kind = $kind; Entity = $entity; Property = $Node.$kind.Property }
            }
        }
        foreach ($p in $Node.PSObject.Properties) { Get-FieldReference $p.Value $Alias }
    }

    function Get-CommittedProjectFile {
        # The project files git would commit: tracked, or new and not ignored.
        # Desktop keeps a data cache and local settings beside them, which a
        # plain folder listing would include. $null when git can't say.
        if (-not (Get-Command git -ErrorAction SilentlyContinue)) { return $null }
        $listed = @(& git -C $Root ls-files --cached --others --exclude-standard -- powerbi 2>$null)
        if ($LASTEXITCODE -ne 0) { return $null }
        @($listed | ForEach-Object { Join-Path $Root $_ } | Where-Object { Test-Path -LiteralPath $_ })
    }

    function Read-JsonFile {
        param([string]$Path)
        Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    }
}

Describe 'Power BI project files' {
    It '<Name> is JSON' -ForEach $JsonFiles {
        { Read-JsonFile $Path } | Should -Not -Throw
    }

    It '<Name> names a Fabric schema' -ForEach $SchemaFiles {
        (Read-JsonFile $Path).'$schema' | Should -Match '^https://developer\.microsoft\.com/json-schemas/fabric/'
    }

    It 'lists every model table it has a file for' {
        # Not $model: names aren't case-sensitive, and $Model is the folder.
        $modelText = [IO.File]::ReadAllText((Join-Path $Model 'model.tmdl'))
        $listed = @([regex]::Matches($modelText, '(?m)^ref table (.+)$') | ForEach-Object { ConvertFrom-TmdlName $_.Groups[1].Value })
        @(Get-ModelTable | ForEach-Object Name | Sort-Object) | Should -Be @($listed | Sort-Object)
    }

    It 'puts every doc comment directly above a table, column, measure or expression (regression: a stray /// line stopped Desktop opening the model)' {
        $files = @(Get-ChildItem -LiteralPath $Model -Recurse -Filter '*.tmdl')
        $files.Count | Should -BeGreaterThan 3
        foreach ($file in $files) {
            $lines = [IO.File]::ReadAllLines($file.FullName)
            for ($i = 0; $i -lt $lines.Count; $i++) {
                if ($lines[$i] -match '^\t*///') {
                    $next = if ($i + 1 -lt $lines.Count) { $lines[$i + 1] } else { '' }
                    $next | Should -Match '^\t*(///|table |column |measure |expression |relationship |partition )' -Because "$($file.Name) line $($i + 1)"
                }
            }
        }
    }

    It 'quotes the Status table in every DAX expression (regression: Status is a DAX keyword, so Status[Label] and REMOVEFILTERS(Status) broke every visual that used them)' {
        $bare = foreach ($file in Get-ChildItem -LiteralPath $Model -Recurse -Filter '*.tmdl') {
            $n = 0
            foreach ($line in [IO.File]::ReadAllLines($file.FullName)) {
                $n++
                # Skip doc comments and the relationship lines, which name tables without DAX.
                if ($line -match '^\s*///' -or $line -match '^\s*(from|to)Column:') { continue }
                if ($line -match "(?<!['\w])Status\s*\[" -or $line -match "\(\s*Status\s*\)") { '{0}:{1}: {2}' -f $file.Name, $n, $line.Trim() }
            }
        }
        @($bare) | Should -BeNullOrEmpty
    }

    It 'names every measure apart from every other measure and every column (regression: a Checks measure beside the Checks column stopped Desktop opening the model)' {
        $tables = @(Get-ModelTable)
        $measures = @($tables | ForEach-Object Measures)
        $columns = @($tables | ForEach-Object Columns)
        $measures.Count | Should -BeGreaterThan 10
        # Names aren't case-sensitive.
        $twice = @($measures | Group-Object { $_.ToLowerInvariant() } | Where-Object Count -gt 1 | ForEach-Object Name)
        $twice | Should -BeNullOrEmpty
        $lower = @($columns | ForEach-Object { $_.ToLowerInvariant() })
        @($measures | Where-Object { $lower -contains $_.ToLowerInvariant() }) | Should -BeNullOrEmpty
    }

    It 'relates columns that exist' {
        $tables = @(Get-ModelTable)
        $text = [IO.File]::ReadAllText((Join-Path $Model 'relationships.tmdl'))
        $ends = @([regex]::Matches($text, '(?m)^\t(?:fromColumn|toColumn): (''[^'']+''|\w+)\.(.+)$'))
        $ends.Count | Should -Be (2 * [regex]::Matches($text, '(?m)^relationship ').Count)
        $ends.Count | Should -BeGreaterOrEqual 16
        foreach ($e in $ends) {
            $t = $tables | Where-Object Name -eq (ConvertFrom-TmdlName $e.Groups[1].Value)
            $t | Should -Not -BeNullOrEmpty -Because $e.Value
            $t.Columns | Should -Contain (ConvertFrom-TmdlName $e.Groups[2].Value) -Because $e.Value
        }
    }

    It 'opens the report on the semantic model in the project, by relative path' {
        $pbir = Read-JsonFile (Join-Path $Project 'EndpointComplianceScan.Report/definition.pbir')
        $pbir.datasetReference.byPath.path | Should -Be '../EndpointComplianceScan.SemanticModel'
        Test-Path -LiteralPath (Join-Path $Project 'EndpointComplianceScan.SemanticModel/definition.pbism') | Should -BeTrue
    }

    It 'orders pages that exist, and names each page and visual after its folder' {
        $pages = Read-JsonFile (Join-Path $Report 'pages/pages.json')
        $folders = @(Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Directory | ForEach-Object Name)
        @($pages.pageOrder | Sort-Object) | Should -Be @($folders | Sort-Object)
        foreach ($folder in $folders) {
            (Read-JsonFile (Join-Path $Report "pages/$folder/page.json")).name | Should -Be $folder
            foreach ($v in @(Get-ChildItem -LiteralPath (Join-Path $Report "pages/$folder/visuals") -Directory)) {
                (Read-JsonFile (Join-Path $v.FullName 'visual.json')).name | Should -Be $v.Name
            }
        }
    }
}

Describe 'Power BI readability' {
    BeforeAll {
        $script:Visuals = @(Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Recurse -Filter 'visual.json' |
            ForEach-Object { Read-JsonFile $_.FullName })
    }

    It 'sets grid text to at least 11pt in every table and matrix' {
        $grids = @($Visuals | Where-Object { $_.visual.visualType -in 'tableEx', 'pivotTable' })
        $grids.Count | Should -BeGreaterThan 0
        foreach ($v in $grids) {
            foreach ($card in 'values', 'columnHeaders') {
                $size = $v.visual.objects.$card[0].properties.fontSize.expr.Literal.Value
                $size | Should -Not -BeNullOrEmpty -Because "$($v.name) $card"
                [double]($size -replace 'D$', '') | Should -BeGreaterOrEqual 11 -Because "$($v.name) $card"
            }
        }
    }

    It 'draws every line chart with lines thicker than the default' {
        $lines = @($Visuals | Where-Object { $_.visual.visualType -eq 'lineChart' })
        $lines.Count | Should -BeGreaterThan 0
        foreach ($v in $lines) {
            $width = $v.visual.objects.lineStyles[0].properties.strokeWidth.expr.Literal.Value
            $width | Should -Not -BeNullOrEmpty -Because $v.name
            [int]($width -replace 'L$', '') | Should -BeGreaterOrEqual 3 -Because $v.name
        }
    }
}

Describe 'Power BI fields' {
    BeforeAll {
        $script:Tables = @(Get-ModelTable)
        $script:Refs = @(Get-ChildItem -LiteralPath $Report -Recurse -Filter '*.json' |
            ForEach-Object { Get-FieldReference (Read-JsonFile $_.FullName) })
    }

    It 'finds the fields the report uses' {
        # A silent pass if the walk found nothing.
        @($Refs | Where-Object Kind -eq 'Column').Count | Should -BeGreaterThan 20
        @($Refs | Where-Object Kind -eq 'Measure').Count | Should -BeGreaterThan 10
    }

    It 'uses only columns and measures the model has' {
        $missing = @(foreach ($r in $Refs) {
            $t = $Tables | Where-Object Name -eq $r.Entity
            $names = if ($null -eq $t) { @() } elseif ($r.Kind -eq 'Column') { $t.Columns } else { $t.Measures }
            if ($names -notcontains $r.Property) { "$($r.Kind) $($r.Entity)[$($r.Property)]" }
        })
        $missing | Should -BeNullOrEmpty
    }

    It 'reads exactly the fields the scanner writes to .records.json' {
        $catalog = Resolve-Framework @(Get-FrameworkCatalog (Join-Path $Root 'frameworks')) 'CMMC'
        $snapshot = Read-Snapshot (Join-Path $Root 'tests/fixtures/compliant.json')
        $thresholds = Get-ScanThreshold -ExamplePath (Join-Path $Root 'ComplianceScan.example.psd1') -Catalog $catalog
        $evaluation = Invoke-ComplianceEvaluation -Snapshot $snapshot -Thresholds $thresholds -Catalog $catalog -Level 'L2'
        $record = @(ConvertTo-ScanRecord $evaluation $snapshot $catalog)[0]
        $records = ($Tables | Where-Object Name -eq 'Records').Text
        $m = [regex]::Match($records, 'Table\.ExpandRecordColumn\(Rows, "Rows", \{([^}]*)\}\)')
        $m.Success | Should -BeTrue
        $read = @([regex]::Matches($m.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
        $read | Should -Be @($record.Keys)
    }

    It 'gives every field it reads a column of the same name' {
        $records = $Tables | Where-Object Name -eq 'Records'
        $m = [regex]::Match($records.Text, 'Table\.ExpandRecordColumn\(Rows, "Rows", \{([^}]*)\}\)')
        foreach ($f in [regex]::Matches($m.Groups[1].Value, '"([^"]+)"')) {
            $records.Columns | Should -Contain $f.Groups[1].Value
        }
    }

    It 'counts every state the scanner can report' {
        $scans = $Tables | Where-Object Name -eq 'Scans'
        foreach ($state in 'Fail', 'Error', 'Accepted', 'Skipped', 'Manual', 'Pass', 'NotApplicable') {
            $scans.Text | Should -Match "x = ""$state"""
        }
        $records = $Tables | Where-Object Name -eq 'Records'
        foreach ($state in 'Fail', 'Error', 'Accepted', 'Skipped', 'Manual', 'Pass', 'NotApplicable') {
            $records.Text | Should -Match """$state"", ""[A-Z-]"""
        }
    }
}

Describe 'Power BI privacy' {
    It 'holds no local paths, accounts or email addresses' {
        $files = Get-CommittedProjectFile
        if ($null -eq $files) { Set-ItResult -Skipped -Because 'git is not available to list the files it would commit'; return }
        $files.Count | Should -BeGreaterThan 40
        $hits = @(Select-String -LiteralPath $files -Pattern @(
            '[A-Za-z]:\\', '\\Users\\', '/Users/', '/home/', '[\w.+-]+@[\w-]+\.[\w.]+') |
            ForEach-Object { "$($_.Path):$($_.LineNumber)" })
        $hits | Should -BeNullOrEmpty
    }

    It 'ships the example share as the report folder, not a real one' {
        $expr = [IO.File]::ReadAllText((Join-Path $Model 'expressions.tmdl'))
        $expr | Should -Match 'expression ReportFolder = "\\\\fileserver\\scans" meta'
    }

    It 'commits no Power BI cache, local settings or saved report' {
        $files = Get-CommittedProjectFile
        if ($null -eq $files) { Set-ItResult -Skipped -Because 'git is not available to list the files it would commit'; return }
        @($files | Where-Object { (Split-Path $_ -Leaf) -in 'cache.abf', 'localSettings.json' -or [IO.Path]::GetExtension($_) -in '.pbix', '.pbit' }) |
            Should -BeNullOrEmpty
    }

    It 'keeps them out of git' {
        $ignore = [IO.File]::ReadAllLines((Join-Path $Root '.gitignore'))
        foreach ($p in '**/.pbi/localSettings.json', '**/.pbi/cache.abf', '*.pbix', '*.pbit') {
            $ignore | Should -Contain $p
        }
    }
}

Describe 'Power BI template after the lab run of 1.3.5' {
    BeforeAll {
        $script:RecordsText = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl')) -replace "`r`n", "`n"
        $script:LabVisual = @{}
        Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Recurse -Filter 'visual.json' | ForEach-Object {
            $doc = Read-JsonFile $_.FullName
            $script:LabVisual[$doc.name] = $doc
        }
        function Get-ShownField {
            # The queryRef of every field a visual shows.
            param([string]$Name)
            @($LabVisual[$Name].visual.query.queryState.PSObject.Properties | ForEach-Object { $_.Value.projections } | ForEach-Object queryRef)
        }
        function Get-MeasureText {
            param([string]$Name)
            [regex]::Match($RecordsText, "(?ms)^\tmeasure '$([regex]::Escape($Name))' =.*?lineageTag").Value
        }
    }

    It 'plots the pass rate at each scan (regression: every scan of a day was one point)' {
        $fields = Get-ShownField 'OverviewPassRate'
        $fields | Should -Contain 'Scans.CollectedUtc'
        $fields | Should -Contain 'Records.Pass rate at scan'
        $m = Get-MeasureText 'Pass rate at scan'
        $m | Should -Match 'Scans\[CollectedUtc\] <= t'
        $m | Should -Match 'TREATAS\(latest, Scans\[ComputerName\], Scans\[Framework\], Scans\[CollectedUtc\]\)'
    }

    It 'shows scan times to the second in <_> (regression: two scans in a minute looked like one)' -ForEach @('Scans', 'Records') {
        $text = [IO.File]::ReadAllText((Join-Path $Model "tables/$_.tmdl"))
        $text | Should -Match 'formatString: yyyy-mm-dd hh:nn:ss\r?\n'
        $text | Should -Not -Match 'formatString: yyyy-mm-dd hh:nn\r?\n'
    }

    It 'leaves a family out of the chart when no scan shown has it (regression: every framework''s families were listed)' -ForEach @('Fail checks', 'Error checks') {
        $m = Get-MeasureText $_
        $m | Should -Match "present = CALCULATE\(COUNTROWS\(Records\), REMOVEFILTERS\('Status'\)\)"
        $m | Should -Match 'present > 0'
    }

    It 'labels the weekly chart with dates (regression: it showed a time of day)' {
        $LabVisual['TrendsFleet'].visual.objects.categoryAxis[0].properties.axisType.expr.Literal.Value | Should -Be "'Categorical'"
        $text = [IO.File]::ReadAllText((Join-Path $Model 'tables/FleetWeek.tmdl'))
        $text | Should -Match '"WeekEnding", each Date\.From\(e\), type date'
        $text | Should -Match '\{"WeekEnding", type date\}'
    }

    It 'ends the axis of <_> at 1 or more (regression: with only 0s it ran down to -0.06)' -ForEach @('TrendsFail', 'TrendsError', 'TrendsFleet') {
        $end = $LabVisual[$_].visual.objects.valueAxis[0].properties.end.expr.Measure.Property
        $end | Should -Not -BeNullOrEmpty
        Get-MeasureText $end | Should -Match '= 1\.06 \* MAX\(1, '
    }

    It 'has a Pass column in the Machines table' {
        Get-ShownField 'OverviewHosts' | Should -Contain 'Scans.Pass'
    }

    It 'counts one framework at a time on Trends (regression: every framework in a scan was added up)' {
        $select = $LabVisual['TrendsFramework'].visual.objects.selection[0].properties
        $select.singleSelect.expr.Literal.Value | Should -Be 'true'
        $select.strictSingleSelect.expr.Literal.Value | Should -Be 'true'
        foreach ($name in 'Fail by scan', 'Error by scan', 'Fail by week', 'Error by week', 'TrendsFail empty', 'TrendsError empty', 'TrendsFleet empty') {
            Get-MeasureText $name | Should -Match 'COUNTROWS\(ALLSELECTED\(Frameworks\[FrameworkName\]\)\) = 1' -Because $name
        }
        Get-ShownField 'TrendsFail' | Should -Contain 'Records.Fail by scan'
        Get-ShownField 'TrendsError' | Should -Contain 'Records.Error by scan'
        Get-ShownField 'TrendsFleet' | Should -Contain 'Records.Fail by week'
    }

    It 'asks for a machine or a requirement until one is chosen (regression: the detail pages added up everything)' {
        foreach ($state in 'Fail', 'Error', 'Manual', 'Pass') {
            Get-ShownField "Detail$state" | Should -Be "Records.Machine $state"
            Get-MeasureText "Machine $state" | Should -Match 'ALLSELECTED\(Scans\[ComputerName\]\)\) = 1'
        }
        $LabVisual['DetailRequirements'].filterConfig.filters.name | Should -Contain 'MachineChosen'
        Get-MeasureText 'DetailRequirements empty' | Should -Match 'Choose a machine'
        foreach ($name in 'In evidence', 'First open', 'Finding chosen', 'Finding machines failing', 'Finding machines checked', 'DetailEvidence empty', 'DetailHistory empty') {
            Get-MeasureText $name | Should -Match 'ALLSELECTED\(Records\[Reference\]\)\) = 1' -Because $name
        }
        Get-MeasureText 'DetailEvidence empty' | Should -Match 'Choose a requirement'
    }

    It 'counts machines, not results, on Finding detail (regression: Machines checked said 1K for 3 machines)' {
        $fields = Get-ShownField 'DetailFacts'
        foreach ($name in 'Finding machines failing', 'Finding machines checked') {
            $fields | Should -Contain "Records.$name"
            Get-MeasureText $name | Should -Match 'DISTINCTCOUNT\(Scans\[ComputerName\]\)'
        }
    }

    It 'shows long text with break places in <_> (regression: names broke in the middle of a word)' -ForEach @('FindingsTable', 'OverviewNotPassing', 'DetailEvidence', 'DetailHistory', 'DetailRequirements') {
        $plain = @(Get-ShownField $_ | Where-Object { $_ -in 'Records.Title', 'Records.Checks', 'Records.Findings', 'Records.Evidence' })
        $plain | Should -BeNullOrEmpty
        @(Get-ShownField $_ | Where-Object { $_ -match '^Records\.(Title|Checks|Findings|Evidence)Text$' }).Count | Should -BeGreaterThan 0
    }
}

Describe 'Power BI design' {
    # The shared audit-report design: one light and one dark theme for every
    # audit tool, a Status table for the colours the theme can't set by value,
    # status tiles with a reset tile, Fails only bookmarks and a Finding detail
    # drill-through.
    BeforeAll {
        $script:Themes = Join-Path $Project 'themes'
        $script:StatusText = [IO.File]::ReadAllText((Join-Path $Model 'tables/Status.tmdl'))
        $script:StatusRows = @([regex]::Matches($StatusText, '\{ "(\w+)", (\d+), "(#[0-9a-f]{6})", "(#[0-9a-f]{6})" \}') | ForEach-Object {
                [pscustomobject]@{ Status = $_.Groups[1].Value; Sort = [int]$_.Groups[2].Value; Light = $_.Groups[3].Value; Dark = $_.Groups[4].Value }
            })
        $script:LightTheme = Read-JsonFile (Join-Path $Themes 'audit-report-light.json')
        $script:DarkTheme = Read-JsonFile (Join-Path $Themes 'audit-report-dark.json')
        $script:DesignVisuals = @(Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Recurse -Filter 'visual.json' | ForEach-Object {
                [pscustomobject]@{ Page = $_.Directory.Parent.Parent.Name; Doc = (Read-JsonFile $_.FullName) }
            })
        $script:DataVisual = 'tableEx', 'pivotTable', 'barChart', 'lineChart', 'donutChart'
        $script:Bookmarks = @(Get-ChildItem -LiteralPath (Join-Path $Report 'bookmarks') -Filter '*.bookmark.json' | ForEach-Object { Read-JsonFile $_.FullName })

        function Get-ContrastRatio {
            # WCAG 2 contrast ratio of two #rrggbb colours.
            param([string]$A, [string]$B)
            $lum = foreach ($hex in $A, $B) {
                $c = foreach ($i in 1, 3, 5) {
                    $v = [Convert]::ToInt32($hex.Substring($i, 2), 16) / 255
                    if ($v -le 0.03928) { $v / 12.92 } else { [math]::Pow(($v + 0.055) / 1.055, 2.4) }
                }
                0.2126 * $c[0] + 0.7152 * $c[1] + 0.0722 * $c[2]
            }
            $hi = [math]::Max($lum[0], $lum[1]); $lo = [math]::Min($lum[0], $lum[1])
            ($hi + 0.05) / ($lo + 0.05)
        }

        function Get-LinkValue {
            # A button's action property, such as type or bookmark, without its quotes.
            param($Visual, [string]$Property)
            # Strict mode: most visuals have no visualContainerObjects or no link.
            $vco = $Visual.visual.PSObject.Properties['visualContainerObjects']
            if ($null -eq $vco -or -not $vco.Value.PSObject.Properties['visualLink']) { return $null }
            $link = @($vco.Value.visualLink)[0]
            if (-not $link.properties.PSObject.Properties[$Property]) { return $null }
            $link.properties.$Property.expr.Literal.Value.Trim("'")
        }
    }

    It 'ships the shared light and dark themes unchanged' {
        # The same two files are in every audit tool's powerbi\themes folder. A
        # change to one goes to all of them, with these hashes.
        $expected = @{
            'audit-report-light.json' = 'D461B71C367586103E3EE1EFCF3F07FBD34E54B17887832F422161E4273CC337'
            'audit-report-dark.json'  = '9803DD9FF4DFCE2F1CEC88EF751FE4E447F506DD08A9703391FCB9DEE2F35F68'
        }
        foreach ($name in $expected.Keys) {
            (Get-FileHash -LiteralPath (Join-Path $Themes $name) -Algorithm SHA256).Hash | Should -Be $expected[$name] -Because $name
        }
    }

    It 'applies the light theme, registered with the report' {
        $rj = Read-JsonFile (Join-Path $Report 'report.json')
        $rj.themeCollection.customTheme.name | Should -Be 'audit-report-light.json'
        $rj.themeCollection.customTheme.type | Should -Be 'RegisteredResources'
        $item = @(@($rj.resourcePackages | Where-Object name -eq 'RegisteredResources').items | Where-Object name -eq 'audit-report-light.json')
        $item.Count | Should -Be 1
        $item[0].type | Should -Be 'CustomTheme'
        $registered = Join-Path (Split-Path $Report -Parent) "StaticResources/RegisteredResources/$($item[0].path)"
        (Get-FileHash -LiteralPath $registered).Hash | Should -Be (Get-FileHash -LiteralPath (Join-Path $Themes 'audit-report-light.json')).Hash
    }

    It 'has a Status row, in order, for every status the scanner reports' {
        $StatusRows.Status | Should -Be @('Fail', 'Error', 'Pass', 'Skipped', 'Accepted', 'Manual', 'NotApplicable')
        @($StatusRows.Sort) | Should -Be @($StatusRows.Sort | Sort-Object)
        $StatusText | Should -Match '(?m)^\tcolumn Label = '
        $StatusText | Should -Match '(?m)^\t\tsortByColumn: Sort$'
    }

    It 'gives every status a glyph, so colour is never the only cue' {
        foreach ($row in $StatusRows) { $StatusText | Should -Match ('"{0}", UNICHAR\(\d+\)' -f $row.Status) -Because $row.Status }
    }

    It 'colours each status as the light and dark themes do' {
        # dataColors 8 to 12 are the status colours, after seven for categories.
        $index = @{ Fail = 7; Warn = 8; Pass = 9; Skipped = 10; Error = 11 }
        $checked = 0
        foreach ($row in @($StatusRows | Where-Object { $index.ContainsKey($_.Status) })) {
            $row.Light | Should -Be $LightTheme.dataColors[$index[$row.Status]] -Because $row.Status
            $row.Dark | Should -Be $DarkTheme.dataColors[$index[$row.Status]] -Because $row.Status
            $checked++
        }
        $checked | Should -BeGreaterThan 2
    }

    It 'keeps every status colour at 4.5:1 or more on the cards and table rows, light and dark' {
        foreach ($row in $StatusRows) {
            foreach ($bg in '#ffffff', '#f1f5f9') { Get-ContrastRatio $row.Light $bg | Should -BeGreaterOrEqual 4.5 -Because "$($row.Status) on $bg" }
            foreach ($bg in '#141e29', '#1a2532', '#0b1219') { Get-ContrastRatio $row.Dark $bg | Should -BeGreaterOrEqual 4.5 -Because "$($row.Status) on $bg" }
        }
    }

    It 'relates Status to the results, and starts in light mode' {
        [IO.File]::ReadAllText((Join-Path $Model 'relationships.tmdl')) | Should -Match '(?m)^\tfromColumn: Records\.State\r?\n\ttoColumn: Status\.Status$'
        [IO.File]::ReadAllText((Join-Path $Model 'tables/Report mode.tmdl')) | Should -Match 'DATATABLE\("Mode", STRING, \{ \{ "Light" \} \}\)'
    }

    It 'leaves status filters out of the pass rate' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        $m = [regex]::Match($fact, "(?ms)^\tmeasure 'Pass rate' =(.*?)^\t\tformatString")
        $m.Success | Should -BeTrue
        ([regex]::Matches($m.Groups[1].Value, "REMOVEFILTERS\('Status'\)")).Count | Should -Be 2
        $overview = Read-JsonFile (Join-Path $Report 'pages/Overview/page.json')
        foreach ($source in 'OverviewStatusTiles', 'OverviewStatusSlicer') {
            @($overview.visualInteractions | Where-Object { $_.source -eq $source -and $_.target -eq 'OverviewPassRate' -and $_.type -eq 'NoFilter' }).Count |
                Should -Be 1 -Because $source
        }
    }

    It 'shows the text of every button and gives header controls no padding (regression: show inside the default state hid button text, and the theme padding squeezed the page tabs to blank bars)' {
        $buttons = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -eq 'actionButton' } | ForEach-Object Doc)
        $buttons.Count | Should -BeGreaterThan 4
        foreach ($btn in $buttons) {
            $plain = @(@($btn.visual.objects.text) | Where-Object { -not $_.PSObject.Properties['selector'] })
            $plain.Count | Should -Be 1 -Because $btn.name
            $plain[0].properties.show.expr.Literal.Value | Should -Be 'true' -Because $btn.name
            foreach ($entry in @($btn.visual.objects.text) | Where-Object { $_.PSObject.Properties['selector'] }) {
                $entry.properties.PSObject.Properties['show'] | Should -BeNullOrEmpty -Because $btn.name
            }
        }
        $padded = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -in 'actionButton', 'pageNavigator' } | ForEach-Object Doc)
        foreach ($v in $padded) {
            $v.visual.visualContainerObjects.padding[0].properties.top.expr.Literal.Value | Should -BeIn @('0D', '2D') -Because $v.name
        }
    }

    It 'styles the Machine detail state cards like the tiles (regression: small numbers with no colour or glyph)' {
        $cards = @($DesignVisuals | Where-Object Page -eq 'MachineDetail' | ForEach-Object Doc | Where-Object { $_.name -in 'DetailFail', 'DetailError', 'DetailManual', 'DetailPass' })
        $cards.Count | Should -Be 4
        $machine = @($DesignVisuals | Where-Object Page -eq 'MachineDetail' | ForEach-Object Doc | Where-Object name -eq 'DetailMachine')
        $machine.Count | Should -Be 1
        $machine[0].visual.query.queryState.Data.projections[0].field.Measure.Property | Should -Be 'Machine heading'
        foreach ($c in $cards) {
            $c.visual.visualType | Should -Be 'cardVisual'
            $c.visual.query.queryState.Data.projections[0].displayName | Should -Match '^\S \w' -Because $c.name
            @($c.visual.objects.accentBar)[1].properties.color.solid.color.expr.Measure.Property | Should -Match ' colour$' -Because $c.name
        }
    }

    It 'draws the navy title band behind the header of every page' {
        $pages = @(Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Directory)
        $pages.Count | Should -BeGreaterThan 2
        foreach ($p in $pages) {
            $onPage = @($DesignVisuals | Where-Object Page -eq $p.Name | ForEach-Object Doc)
            $band = @($onPage | Where-Object { $_.visual.visualType -eq 'shape' -and $_.name -like '*Band' })
            $band.Count | Should -Be 1 -Because $p.Name
            $band[0].position.x | Should -Be 0 -Because $p.Name
            $band[0].position.y | Should -Be 0 -Because $p.Name
            $band[0].position.width | Should -Be 1280 -Because $p.Name
            @($band[0].visual.objects.fill)[1].properties.fillColor.solid.color.expr.Literal.Value | Should -Be "'#003b6f'" -Because $p.Name
            foreach ($v in @($onPage | Where-Object name -ne $band[0].name)) {
                $v.position.z | Should -BeGreaterThan $band[0].position.z -Because "$($v.name) sits on the band"
            }
        }
    }

    It 'fills each status tile with its bright colour and keeps the tile text dark enough to read' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        $fact | Should -Match "(?m)^\tmeasure 'Tile colour' = SELECTEDVALUE\('Status'\[Dark\]\)$"
        foreach ($row in $StatusRows) { Get-ContrastRatio $row.Dark '#10201a' | Should -BeGreaterOrEqual 4.5 -Because "$($row.Status) tile" }
        $tiles = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'advancedSlicerVisual' })
        $tiles.Count | Should -Be 2
        foreach ($t in $tiles) {
            $fills = @($t.visual.objects.fillCustom | Where-Object { $_.PSObject.Properties['selector'] })
            # At rest, chosen, pointed at and pressed.
            $fills.Count | Should -Be 4 -Because $t.name
            foreach ($f in $fills) { $f.properties.fillColor.solid.color.expr.Measure.Property | Should -Be 'Tile colour' -Because $t.name }
            @($t.visual.objects.value)[0].properties.fontColor.solid.color.expr.Literal.Value | Should -Be "'#10201a'" -Because $t.name
            @($t.visual.objects.label)[0].properties.fontColor.solid.color.expr.Literal.Value | Should -Be "'#10201a'" -Because $t.name
        }
    }

    It 'draws every button as a pill' {
        $buttons = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'actionButton' })
        $buttons.Count | Should -BeGreaterThan 4
        foreach ($btn in $buttons) {
            [int](@($btn.visual.objects.shape)[0].properties.roundEdge.expr.Literal.Value.TrimEnd('L')) | Should -BeGreaterOrEqual 12 -Because $btn.name
        }
    }

    It 'keeps the band controls readable (regression: tile text was clipped and the page tabs lost their top outline)' {
        foreach ($t in @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'advancedSlicerVisual' })) {
            $t.position.height | Should -BeGreaterOrEqual 70 -Because $t.name
            [double](@($t.visual.objects.label)[0].properties.fontSize.expr.Literal.Value.TrimEnd('D')) | Should -BeLessOrEqual 14 -Because $t.name
        }
        foreach ($n in @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'pageNavigator' })) {
            $n.visual.visualContainerObjects.padding[0].properties.top.expr.Literal.Value | Should -Be '2D' -Because $n.name
        }
    }

    It 'shows the drill buttons apart from the page, enabled or not (regression: an enabled button took the background colour)' {
        $drills = @($DesignVisuals | Where-Object { (Get-LinkValue $_.Doc 'type') -eq 'Drillthrough' } | ForEach-Object Doc)
        $drills.Count | Should -BeGreaterThan 0
        foreach ($btn in $drills) {
            $fill = @($btn.visual.objects.fill | Where-Object { $_.PSObject.Properties['selector'] })
            @($fill | Where-Object { $_.selector.id -eq 'default' })[0].properties.fillColor.solid.color.expr.Literal.Value | Should -Be "'#003b6f'" -Because $btn.name
            @($fill | Where-Object { $_.selector.id -eq 'disabled' }).Count | Should -Be 1 -Because $btn.name
        }
    }

    It 'gives the Overview tables room for several rows (regression: they showed two rows)' {
        foreach ($name in 'OverviewHosts', 'OverviewNotPassing') {
            @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq $name)[0].position.height | Should -BeGreaterOrEqual 200 -Because $name
        }
    }

    It 'puts each drill button in a title strip that no table reaches (regression: Desktop drew a selected table over the button, even with Maintain layer order)' {
        foreach ($page in 'Overview', 'Findings') {
            $onPage = @($DesignVisuals | Where-Object Page -eq $page | ForEach-Object Doc)
            $tables = @($onPage | Where-Object { $_.visual.visualType -eq 'tableEx' })
            $buttons = @($onPage | Where-Object { (Get-LinkValue $_ 'type') -eq 'Drillthrough' })
            $buttons.Count | Should -BeGreaterThan 0 -Because $page
            foreach ($btn in $buttons) {
                $b = $btn.position
                foreach ($t in $tables) {
                    $p = $t.position
                    $apart = ($b.x + $b.width -le $p.x) -or ($p.x + $p.width -le $b.x) -or ($b.y + $b.height -le $p.y) -or ($p.y + $p.height -le $b.y)
                    $apart | Should -BeTrue -Because "$($btn.name) and $($t.name)"
                }
                $frame = @($onPage | Where-Object { $_.name -like '*Frame' -and $b.x -ge $_.position.x -and ($b.x + $b.width) -le ($_.position.x + $_.position.width) -and $b.y -ge $_.position.y -and ($b.y + $b.height) -le ($_.position.y + 40) })
                $frame.Count | Should -Be 1 -Because "$($btn.name) sits in one frame's title strip"
                $b.z | Should -BeGreaterThan $frame[0].position.z -Because $btn.name
                @($frame[0].visual.visualContainerObjects.title)[0].properties.show.expr.Literal.Value | Should -Be 'true' -Because $frame[0].name
                # Same padding as the theme gives every other visual (regression: the frame's title sat flush left).
                $pad = @($frame[0].visual.visualContainerObjects.padding)[0].properties
                $themePad = @($LightTheme.visualStyles.'*'.'*'.padding)[0]
                foreach ($side in 'top', 'bottom', 'left', 'right') {
                    $pad.$side.expr.Literal.Value | Should -Be ('{0}D' -f $themePad.$side) -Because "$($frame[0].name) $side padding"
                }
                $table = @($tables | Where-Object { $_.name -eq ($frame[0].name -replace 'Frame$') })
                $table.Count | Should -Be 1 -Because "$($frame[0].name) frames a table"
                @($table[0].visual.visualContainerObjects.title)[0].properties.show.expr.Literal.Value | Should -Be 'false' -Because $table[0].name
                $table[0].position.y | Should -BeGreaterOrEqual ($frame[0].position.y + 40) -Because $table[0].name
            }
        }
    }

    It 'writes each tile as a count and a share in brackets, 0 (0%) when empty' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        $fact | Should -Match ([regex]::Escape('" (" & FORMAT(COALESCE([% of checks], 0), "0%") & ")"'))
    }

    It 'shows Finding detail headings on the band and its facts whole (regression: a white card hid the heading, and fact values were cut off)' {
        $heading = @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq 'DetailHeading')[0]
        @($heading.visual.objects.fillCustom)[0].properties.show.expr.Literal.Value | Should -Be 'false'
        $facts = @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq 'DetailFacts')[0]
        $facts.position.height | Should -BeGreaterOrEqual 100
        [double](@($facts.visual.objects.value)[0].properties.fontSize.expr.Literal.Value.TrimEnd('D')) | Should -BeLessOrEqual 16
    }

    It 'leaves the Findings ring visible around its total (regression: a white card covered the ring)' {
        $total = @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq 'FindingsDonutTotal')[0]
        @($total.visual.objects.fillCustom)[0].properties.show.expr.Literal.Value | Should -Be 'false'
        $total.position.width | Should -BeLessOrEqual 140
        $total.position.height | Should -BeLessOrEqual 96
        # Big enough for the number and its label (regression: the label was cut off).
        $total.position.height | Should -BeGreaterOrEqual 72
    }

    It 'gives the band on kept pages room for a title and a two-line standfirst (regression: the standfirst was cut off)' {
        $kept = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.name -like '*Band' -and $_.name -ne 'DetailBand' -and $_.position.height -lt 160 })
        $kept.Count | Should -BeGreaterThan 0
        foreach ($band in $kept) { $band.position.height | Should -BeGreaterOrEqual 96 -Because $band.name }
    }

    It 'spells out the status letters in the grid title' {
        $grid = @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq 'RequirementsGrid')[0]
        @($grid.visual.visualContainerObjects.title)[0].properties.text.expr.Literal.Value | Should -Be "'Requirements by machine: Fail (F), Error (E), Skipped (S), Accepted (A), Manual (M), Pass (P), N/A (-)'"
    }

    It 'shows status tiles, a reset tile and slicers on <_>' -ForEach @('Overview', 'Findings') {
        $onPage = @($DesignVisuals | Where-Object Page -eq $_ | ForEach-Object Doc)
        $tiles = @($onPage | Where-Object { $_.visual.visualType -eq 'advancedSlicerVisual' })
        $tiles.Count | Should -Be 1
        $tiles[0].visual.query.queryState.Values.projections[0].field.Column.Property | Should -Be 'Label'
        # The count and share come from Highlight label, and per-item colours carry the state id as Desktop
        # saves them (regression: a data-only selector was ignored and the tiles showed no count or colour).
        $tiles[0].visual.query.queryState.Label.projections[0].field.Measure.Property | Should -Be 'Tile value'
        # A selected tile keeps a light fill: the fill's show flag sits in its own entry (regression: selected tiles were black).
        @(@($tiles[0].visual.objects.fillCustom) | Where-Object { -not $_.PSObject.Properties['selector'] }).Count | Should -Be 1
        @(@($tiles[0].visual.objects.fillCustom) | Where-Object { $_.PSObject.Properties['selector'] -and $_.selector.id -eq 'selection:selected' }).Count | Should -Be 1
        foreach ($entry in @($tiles[0].visual.objects.accentBar) + @($tiles[0].visual.objects.value)) {
            if ($entry.selector.PSObject.Properties['data']) {
                $entry.selector.id | Should -Be 'default'
                $entry.selector.hierarchyMatching | Should -Be 1
            }
        }
        $reset = @($onPage | Where-Object name -eq "$($_)ResetTile")
        $reset.Count | Should -Be 1
        Get-LinkValue $reset[0] 'type' | Should -Be 'ClearAllSlicers'
        @($reset[0].visual.objects.text)[1].properties.text.expr.Measure.Property | Should -Be 'Reset label'
        $slicers = @($onPage | Where-Object { $_.visual.visualType -eq 'slicer' })
        $slicers.Count | Should -BeGreaterOrEqual 5
    }

    It 'links no slicer or tile to another page (regression: a choice on Overview narrowed Findings too)' {
        $all = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -in 'slicer', 'advancedSlicerVisual' })
        $all.Count | Should -BeGreaterThan 14
        foreach ($s in $all) { $s.visual.PSObject.Properties['syncGroup'] | Should -BeNullOrEmpty -Because $s.name }
    }

    It 'adds no row for a report file without records (regression: expanding an empty list gave a row of nulls, shown as (Blank) in the slicers)' {
        $records = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        $records | Should -Match 'WithRows = Table\.SelectRows\(.*each not List\.IsEmpty\(\[Rows\]\)\)'
        $records | Should -Match 'Rows = Table\.ExpandListColumn\(Loaded, "Rows"\)'
        $records | Should -Match 'Loaded = if Table\.IsEmpty\(WithRows\)\s+then error'
        $records | Should -Match 'each _ is record\)'
    }

    It 'lists the states chosen on Requirements (regression: the list kept to Fail and Error, so Manual left it empty)' {
        $doc = ($DesignVisuals | Where-Object { $_.Doc.name -eq 'RequirementsFailing' }).Doc
        $doc.visual.query.queryState.Values.projections.queryRef | Should -Contain 'Records.Machines to list'
        $doc.visual.query.sortDefinition.sort[0].field.Measure.Property | Should -Be 'Machines to list'
        $doc.visual.visualContainerObjects.title[0].properties.text.expr.Measure.Property | Should -Be 'Requirements list title'
        $records = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        $records | Should -Match "measure 'Machines to list' =\s+VAR chosen = ISFILTERED\(Records\[State\]\) \|\| SELECTEDVALUE\('State choice'\[Choice\], `"All`"\) <> `"All`"\s+RETURN IF\(chosen, DISTINCTCOUNT\(Records\[ScanKey\]\)"
        $records | Should -Match "measure 'RequirementsFailing empty' =\s+VAR shown = \[Machines to list\]"
    }

    It 'names every family code the catalogs use, for the Family slicers' {
        $slicers = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.name -in 'RequirementsFamily', 'OverviewAreaSlicer', 'FindingsAreaSlicer' })
        $slicers | Should -HaveCount 3
        foreach ($s in $slicers) {
            $shown = if ($s.name -eq 'RequirementsFamily') { 'Family choice.Choice' } else { 'Records.FamilyLabel' }
            $s.visual.query.queryState.Values.projections[0].queryRef | Should -Be $shown -Because $s.name
        }
        [IO.File]::ReadAllText((Join-Path $Model 'tables/Family choice.tmdl')) | Should -Match 'Records\[FamilyLabel\]'
        $records = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        $block = [regex]::Match($records, '(?s)FamilyNames = \[\r?\n(.*?)\r?\n\s*\],').Groups[1].Value
        $named = @([regex]::Matches($block, '(?:#"([^"]+)"|\b(\w+)) = "[^"]+"') | ForEach-Object { $_.Groups[1].Value + $_.Groups[2].Value })
        $named.Count | Should -BeGreaterThan 50
        @($named | Group-Object | Where-Object Count -gt 1) | Should -HaveCount 0 -Because 'a record can hold a name once'
        # Families that are already words show as they are.
        $words = 'Account', 'Admin', 'Audit', 'Data', 'Directory', 'Documentation', 'Feature', 'Malware', 'Organizational', 'Other', 'Physical', 'Technical'
        $used = @(Get-ChildItem -LiteralPath (Join-Path $Root 'frameworks') -Filter '*.psd1' | ForEach-Object {
                [regex]::Matches([IO.File]::ReadAllText($_.FullName), "Family\s*=\s*'([^']+)'") | ForEach-Object { $_.Groups[1].Value } } | Sort-Object -Unique)
        $used.Count | Should -BeGreaterThan 40
        foreach ($f in $used) { ($named + $words) | Should -Contain $f }
        $records | Should -Match "ISFILTERED\('Records'\[FamilyLabel\]\)" -Because 'the reset tile shows while a family is chosen'
    }

    It 'gives every empty message room for three lines (regression: messages were cut off after one)' {
        $cards = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.name -like '*Empty' })
        $cards | Should -HaveCount 15
        foreach ($c in $cards) {
            $pad = $c.visual.visualContainerObjects.padding[0].properties
            $room = $c.position.height - [double]($pad.top.expr.Literal.Value -replace 'D$') - [double]($pad.bottom.expr.Literal.Value -replace 'D$')
            $room | Should -BeGreaterOrEqual 78 -Because $c.name
            $c.visual.objects.value[0].properties.textWrap.expr.Literal.Value | Should -Be 'true' -Because $c.name
            foreach ($k in 'padding', 'layout', 'cardCalloutArea') { $c.visual.objects.$k[0].properties.paddingUniform.expr.Literal.Value | Should -Be '0L' -Because "$($c.name) $k" }
        }
    }

    It 'shows <Name> as radio buttons, opening on All' -ForEach @(
        @{ Name = 'RequirementsFramework'; Table = 'Framework choice'; Filters = 'Frameworks.Framework' }
        @{ Name = 'RequirementsFamily'; Table = 'Family choice'; Filters = 'Records.FamilyLabel' }
        @{ Name = 'RequirementsState'; Table = 'State choice'; Filters = 'Records.State' }
        @{ Name = 'TrendsMachine'; Table = 'Machine choice'; Filters = 'Scans.ComputerName' }
    ) {
        $doc = @($DesignVisuals | Where-Object { $_.Doc.name -eq $Name })[0].Doc
        $select = $doc.visual.objects.selection[0].properties
        $select.singleSelect.expr.Literal.Value | Should -Be 'true'
        $select.strictSingleSelect.expr.Literal.Value | Should -Be 'true'
        # A radio slicer always keeps one value, so without All it could never show everything.
        $doc.visual.query.queryState.Values.projections[0].queryRef | Should -Be "$Table.Choice"
        $start = $doc.visual.objects.general[0].properties.filter.filter
        $start.From[0].Entity | Should -Be $Table
        $start.Where[0].Condition.In.Values[0][0].Literal.Value | Should -Be "'All'"
        $doc.filterConfig.filters[0].field.Measure.Property | Should -Be 'Choice has results'
        $text = [IO.File]::ReadAllText((Join-Path $Model "tables/$Table.tmdl"))
        $text | Should -Match 'SELECTCOLUMNS\(each_one, "Choice", "All", "Order", "0", "Value", \[Key\]\)'
        $text | Should -Match '(?m)^\tcolumn Choice\r?$[\s\S]*?sortByColumn: Order'
        # VALUES and ALL here would make the relationship circular.
        $text | Should -Not -Match '\b(VALUES|ALL)\('
        $links = [IO.File]::ReadAllText((Join-Path $Model 'relationships.tmdl')) -replace '\r', ''
        $links | Should -Match "toCardinality: many\n\tfromColumn: $([regex]::Escape($Filters))\n\ttoColumn: '$Table'\.Value\n"
    }

    It 'keeps family names, levels and framework names whole (regression: Directory and CAT III broke inside a word)' {
        $width = { param($Visual, $Column)
            $doc = @($DesignVisuals | Where-Object { $_.Doc.name -eq $Visual })[0].Doc
            $set = @($doc.visual.objects.columnWidth | Where-Object { $_.selector.metadata -eq $Column })
            $set.Count | Should -Be 1 -Because "$Visual $Column"
            [double]($set[0].properties.value.expr.Literal.Value -replace 'D$')
        }
        # The longest family is Documentation, the longest level Moderate.
        & $width 'FindingsTable' 'Records.Family' | Should -BeGreaterOrEqual 100
        & $width 'FindingsTable' 'Records.RequirementLevel' | Should -BeGreaterOrEqual 66
        & $width 'OverviewHosts' 'Scans.Level' | Should -BeGreaterOrEqual 66
        & $width 'OverviewHosts' 'Scans.Framework' | Should -BeGreaterOrEqual 118
        # A date breaks at its hyphens; 82 px was too narrow for 2026-10-28.
        & $width 'OverviewHosts' 'Scans.ScanDate' | Should -BeGreaterOrEqual 90
    }

    It 'says None in Flags when there is nothing to flag (regression: a blank column looked broken)' {
        [IO.File]::ReadAllText((Join-Path $Model 'tables/Scans.tmdl')) | Should -Match 'if f = "" then "None" else f, type text\)'
        $frame = @($DesignVisuals | Where-Object { $_.Doc.name -eq 'OverviewHostsFrame' })[0].Doc
        $frame.visual.visualContainerObjects.subTitle[0].properties.text.expr.Literal.Value | Should -Match 'Flags: '
    }

    It 'keeps Flags wide enough for its longest word (regression: elevated broke after elevate)' {
        $hosts = ($DesignVisuals | Where-Object { $_.Doc.name -eq 'OverviewHosts' }).Doc
        $flags = @($hosts.visual.objects.columnWidth | Where-Object { $_.selector.metadata -eq 'Scans.Flags' })
        [double]($flags[0].properties.value.expr.Literal.Value -replace 'D$') | Should -BeGreaterOrEqual 70
    }

    It 'points every bookmark button at a bookmark, and every bookmark at visuals that exist' {
        $buttons = @($DesignVisuals | Where-Object { (Get-LinkValue $_.Doc 'type') -eq 'Bookmark' })
        $buttons.Count | Should -Be 2
        foreach ($b in $buttons) { $Bookmarks.name | Should -Contain (Get-LinkValue $b.Doc 'bookmark') }
        $listed = (Read-JsonFile (Join-Path $Report 'bookmarks/bookmarks.json')).items.name
        @($listed | Sort-Object) | Should -Be @($Bookmarks.name | Sort-Object)
        foreach ($bm in $Bookmarks) {
            $section = $bm.explorationState.activeSection
            foreach ($v in $bm.options.targetVisualNames) {
                @($DesignVisuals | Where-Object { $_.Page -eq $section -and $_.Doc.name -eq $v }).Count | Should -Be 1 -Because "$($bm.name) $v"
            }
            # Fails only selects the Fail status and nothing else.
            $values = @($bm.explorationState.sections.$section.visualContainers.PSObject.Properties.Value |
                    ForEach-Object { $_.singleVisual.objects.merge.general[0].properties.filter.filter.Where[0].Condition.In.Values[0][0].Literal.Value })
            $values.Count | Should -Be 2
            foreach ($value in $values) { $value | Should -Be ("'{0} Fail'" -f [char]0x2715) }
        }
    }

    It 'opens <_> with only the choice made, not the other filters of the row (regression: Machine detail listed one framework)' -ForEach @('MachineDetail', 'FindingDetail') {
        $binding = (Read-JsonFile (Join-Path $Report "pages/$_/page.json")).pageBinding
        $binding.acceptsFilterContext | Should -Be 'None'
        @($binding.parameters).Count | Should -Be 1
    }

    It 'drills through to Finding detail by the requirement, from a button and from the tables' {
        $detail = Read-JsonFile (Join-Path $Report 'pages/FindingDetail/page.json')
        $detail.type | Should -Be 'Drillthrough'
        $detail.pageBinding.parameters[0].fieldExpr.Column.Property | Should -Be 'Reference'
        $button = @($DesignVisuals | Where-Object { (Get-LinkValue $_.Doc 'type') -eq 'Drillthrough' })
        # Every drill-through is a labelled button named for its page: one drill method, not right-click for some.
        $toFinding = @($button | Where-Object { (Get-LinkValue $_.Doc 'drillthroughSection') -eq 'FindingDetail' })
        @($toFinding.Page | Sort-Object) | Should -Be @('Findings', 'Overview')
        foreach ($b in $button) {
            $target = Get-LinkValue $b.Doc 'drillthroughSection'
            $text = @(@($b.Doc.visual.objects.text) | Where-Object { $_.PSObject.Properties['selector'] })[0].properties.text.expr.Literal.Value
            $text | Should -Match ('^''{0} detail ' -f ($target -replace 'Detail$')) -Because $b.Doc.name
        }
        @($button | Where-Object { (Get-LinkValue $_.Doc 'drillthroughSection') -eq 'MachineDetail' }).Count | Should -Be 1
        $table = @($DesignVisuals | Where-Object { $_.Doc.name -eq 'FindingsTable' })[0].Doc
        $table.visual.query.queryState.Values.projections.field.Column.Property | Should -Contain 'Reference'
        $back = @($DesignVisuals | Where-Object { $_.Page -eq 'FindingDetail' -and (Get-LinkValue $_.Doc 'type') -eq 'Back' })
        $back.Count | Should -Be 1
    }

    It 'reads every scan for the trend, and only the latest for the rest of Overview' {
        $overview = @($DesignVisuals | Where-Object Page -eq 'Overview' | ForEach-Object Doc)
        $trend = @($overview | Where-Object name -eq 'OverviewPassRate')[0]
        $trend.PSObject.Properties['filterConfig'] | Should -BeNullOrEmpty
        $trend.visual.objects.lineStyles[0].properties.strokeWidth.expr.Literal.Value | Should -Be '3L'
        foreach ($name in 'OverviewByArea', 'OverviewHosts', 'OverviewNotPassing') {
            $v = @($overview | Where-Object name -eq $name)[0]
            @($v.filterConfig.filters.field | Where-Object { $_.PSObject.Properties['Column'] } | ForEach-Object { $_.Column.Property }) | Should -Contain 'IsLatest' -Because $name
        }
    }

    It 'counts only the latest scan of each machine in the status tiles (regression: a machine scanned six times counted six times)' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        $latest = [regex]::Escape('KEEPFILTERS(Scans[IsLatest] = TRUE())')
        $count = [regex]::Match($fact, "(?m)^\s*measure 'Result count' = (.+)$").Groups[1].Value
        $share = [regex]::Match($fact, "(?m)^\s*measure '% of checks' = (.+)$").Groups[1].Value
        [regex]::Matches($count, $latest).Count | Should -Be 1
        # Both halves of the share, or it divides the latest scan by every scan.
        [regex]::Matches($share, $latest).Count | Should -Be 2
        $fact | Should -Match "(?m)^\s*measure 'Tile value' = FORMAT\(\[Result count\].*\[% of checks\]"
    }

    It 'shows something for every status chosen (regression: the Pass and Manual tiles emptied the lists and charts)' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        # The whole table: with one column, a visual that groups by status sees its own row as the choice.
        $chosen = "VAR chosen = COUNTROWS(ALLSELECTED('Status')) < COUNTROWS(ALL('Status'))"
        foreach ($page in @{ Overview = 'OverviewNotPassing'; Findings = 'FindingsTable' }.GetEnumerator()) {
            $v = @($DesignVisuals | Where-Object { $_.Doc.name -eq $page.Value })[0].Doc
            $fields = @($v.filterConfig.filters | ForEach-Object { $_.field })
            @($fields | Where-Object { $_.PSObject.Properties['Column'] } | ForEach-Object { $_.Column.Property }) | Should -Not -Contain 'State' -Because $page.Value
            @($fields | Where-Object { $_.PSObject.Properties['Measure'] } | ForEach-Object { $_.Measure.Property }) | Should -Contain 'In status list' -Because $page.Value
        }
        $chart = @($DesignVisuals | Where-Object { $_.Doc.name -eq 'OverviewByArea' })[0].Doc
        $series = @($chart.visual.query.queryState.Y.projections.field.Measure.Property)
        $series.Count | Should -Be $StatusRows.Count
        foreach ($row in $StatusRows) {
            $label = if ($row.Status -eq 'NotApplicable') { 'N/A' } else { $row.Status }
            @($series | Where-Object { $_ -in "$label checks", "$label checks if chosen" }).Count | Should -Be 1 -Because $label
        }
        foreach ($name in @($series | Where-Object { $_ -like '*if chosen' }) + 'Checks to chart', 'In status list') {
            $body = [regex]::Match($fact, "(?s)measure '$([regex]::Escape($name))' =(.*?)lineageTag").Groups[1].Value
            $body.Contains($chosen) | Should -BeTrue -Because $name
        }
        foreach ($name in 'FindingsDonut', 'FindingsDonutTotal') {
            $v = @($DesignVisuals | Where-Object { $_.Doc.name -eq $name })[0].Doc
            $role = if ($name -eq 'FindingsDonut') { 'Y' } else { 'Data' }
            $v.visual.query.queryState.$role.projections[0].field.Measure.Property | Should -Be 'Checks to chart' -Because $name
        }
        # The count beside each requirement covers the status chosen, not only Fail and Error.
        $list = @($DesignVisuals | Where-Object { $_.Doc.name -eq 'OverviewNotPassing' })[0].Doc
        $columns = @($list.visual.query.queryState.Values.projections.queryRef)
        $columns | Should -Contain 'Records.Machines with result'
        $columns | Should -Not -Contain 'Records.Machines failing'
    }

    It 'filters nothing when a pass rate point is clicked (regression: the click filtered the page and Reset filters did not clear it)' {
        $page = Read-JsonFile (Join-Path $Report 'pages/Overview/page.json')
        $off = @($page.visualInteractions | Where-Object { $_.source -eq 'OverviewPassRate' -and $_.type -eq 'NoFilter' } | ForEach-Object target)
        $data = @($DesignVisuals | Where-Object { $_.Page -eq 'Overview' -and $_.Doc.name -ne 'OverviewPassRate' -and $_.Doc.visual.PSObject.Properties['query'] } | ForEach-Object { $_.Doc.name })
        $data.Count | Should -BeGreaterThan 5
        foreach ($name in $data) { $off | Should -Contain $name }
        foreach ($i in $page.visualInteractions) { @($DesignVisuals | Where-Object { $_.Page -eq 'Overview' }).Doc.name | Should -Contain $i.target }
    }

    It 'keeps the whole pass rate trend when a row or bar is clicked (regression: the latest-scan filter of the visual clicked came along and left one or two dates)' {
        $page = Read-JsonFile (Join-Path $Report 'pages/Overview/page.json')
        $off = @($page.visualInteractions | Where-Object { $_.target -eq 'OverviewPassRate' -and $_.type -eq 'NoFilter' } | ForEach-Object source)
        $latest = @($DesignVisuals | Where-Object { $_.Page -eq 'Overview' -and $_.Doc.PSObject.Properties['filterConfig'] } | ForEach-Object Doc |
                Where-Object { @($_.filterConfig.filters.name) -like '*Latest' } | ForEach-Object name)
        $latest.Count | Should -Be 3
        foreach ($name in $latest) { $off | Should -Contain $name }
        # The slicers still narrow it.
        foreach ($name in 'OverviewHostSlicer', 'OverviewGroupSlicer', 'OverviewDateSlicer') { $off | Should -Not -Contain $name }
    }

    It 'opens Finding detail on every scan (regression: the latest-scan filter of the table it opened from came along, so the history showed one scan)' {
        $detail = Read-JsonFile (Join-Path $Report 'pages/FindingDetail/page.json')
        $detail.pageBinding.acceptsFilterContext | Should -Be 'None'
        $history = @($DesignVisuals | Where-Object { $_.Doc.name -eq 'DetailHistory' })[0].Doc
        # Its only filter asks for one requirement; none picks the latest scan.
        @($history.filterConfig.filters | ForEach-Object name) | Should -Be 'HistoryChosen'
        $history.filterConfig | ConvertTo-Json -Depth 30 | Should -Not -Match 'IsLatest'
    }

    It 'shows the evidence of the scan chosen in the history on Finding detail (regression: choosing an older scan emptied the evidence and the facts)' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        $evidence = @($DesignVisuals | Where-Object { $_.Page -eq 'FindingDetail' -and $_.Doc.name -eq 'DetailEvidence' })[0].Doc
        # A fixed latest-scan filter would leave nothing once an older scan is chosen.
        @($evidence.filterConfig.filters).Count | Should -Be 1
        $evidence.filterConfig.filters[0].field.Measure.Property | Should -Be 'In evidence'
        $body = [regex]::Match($fact, "(?s)measure 'In evidence' =(.*?)lineageTag").Groups[1].Value
        $body | Should -Match 'chosen = ISFILTERED\(Scans\[CollectedUtc\]\)'
        $body | Should -Match 'KEEPFILTERS\(Scans\[IsLatest\] = TRUE\(\)\)'
        # The measure tells a choice by this column: the history has it, and the evidence doesn't.
        $history = @($DesignVisuals | Where-Object { $_.Page -eq 'FindingDetail' -and $_.Doc.name -eq 'DetailHistory' })[0].Doc
        $history.visual.query.queryState.Values.projections.queryRef | Should -Contain 'Scans.CollectedUtc'
        $evidence.visual.query.queryState.Values.projections.queryRef | Should -Not -Contain 'Scans.CollectedUtc'
        $page = Read-JsonFile (Join-Path $Report 'pages/FindingDetail/page.json')
        $off = @($page.visualInteractions | Where-Object { $_.type -eq 'NoFilter' -and $_.target -notlike '*Empty' } | ForEach-Object { "$($_.source) > $($_.target)" } | Sort-Object)
        $off | Should -Be @('DetailEvidence > DetailFacts', 'DetailEvidence > DetailHistory', 'DetailHistory > DetailFacts')
    }

    It 'fits the columns of every table in its card (regression: tables scrolled sideways)' {
        $tables = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'tableEx' })
        $tables.Count | Should -BeGreaterThan 5
        foreach ($t in $tables) {
            $columns = @($t.visual.query.queryState.Values.projections.queryRef)
            $set = @($t.visual.objects.columnWidth)
            @($set.selector.metadata | Sort-Object) | Should -Be @($columns | Sort-Object) -Because $t.name
            $sum = 0
            foreach ($w in $set) { $sum += [double]($w.properties.value.expr.Literal.Value -replace 'D$') }
            # 32 px of padding, and 12 for the vertical scroll bar.
            $sum | Should -BeLessOrEqual ($t.position.width - 44) -Because $t.name
            foreach ($part in 'values', 'columnHeaders') {
                @($t.visual.objects.$part | Where-Object { $_.properties.PSObject.Properties['wordWrap'] -and $_.properties.wordWrap.expr.Literal.Value -eq 'true' }).Count | Should -Be 1 -Because "$($t.name) $part"
            }
        }
    }

    It 'keeps the counts on the family bars at 4.5:1 or more (regression: dark counts on dark bars)' {
        $chart = @($DesignVisuals | Where-Object { $_.Doc.name -eq 'OverviewByArea' })[0].Doc
        $text = $chart.visual.objects.labels[0].properties.color.solid.color.expr.Literal.Value.Trim("'")
        $fills = @($chart.visual.objects.dataPoint)
        $fills.Count | Should -Be $StatusRows.Count
        foreach ($f in $fills) { Get-ContrastRatio $text $f.properties.fill.solid.color.expr.Literal.Value.Trim("'") | Should -BeGreaterOrEqual 4.5 -Because $f.selector.metadata }
    }

    It 'colours status series with the shared colours (regression: ThemeDataColor reaches only the first eight theme colours, so Fail showed orange)' {
        $light = @{}
        foreach ($row in $StatusRows) { $light["'$($row.Light)'"] = $row.Status }
        $series = @($DesignVisuals | ForEach-Object { $doc = $_.Doc
                if ($doc.visual.PSObject.Properties['objects'] -and $doc.visual.objects.PSObject.Properties['dataPoint']) {
                    foreach ($dp in @($doc.visual.objects.dataPoint)) {
                        $c = $dp.properties.fill.solid.color.expr
                        [pscustomobject]@{ Visual = $doc.name; Theme = [bool]$c.PSObject.Properties['ThemeDataColor']; Value = $(if ($c.PSObject.Properties['Literal']) { $c.Literal.Value }) }
                    }
                } })
        @($series | Where-Object Theme) | Should -BeNullOrEmpty
        @($series | Where-Object Value).Count | Should -BeGreaterThan 1
        foreach ($s in @($series | Where-Object Value)) { $light.ContainsKey($s.Value) | Should -BeTrue -Because "$($s.Visual) $($s.Value)" }
    }

    It 'keeps a tile readable while it is chosen, pointed at or pressed (regression: a plain "selected" is no state Desktop knows, so the theme''s own colours showed)' {
        # The ids of Microsoft's report theme schema, actionStates-advancedSlicerVisual.
        $known = 'default', 'selection:selected', 'interaction:hover', 'interaction:press'
        $tiles = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'advancedSlicerVisual' })
        $tiles.Count | Should -Be 2
        foreach ($t in $tiles) {
            foreach ($part in 'value', 'label', 'fillCustom', 'outline') {
                $ids = @($t.visual.objects.$part | Where-Object { $_.PSObject.Properties['selector'] } | ForEach-Object { $_.selector.id })
                (@($ids | Sort-Object) -join ' ') | Should -Be (@($known | Sort-Object) -join ' ') -Because "$($t.name) $part"
            }
            foreach ($part in 'value', 'label') {
                foreach ($e in $t.visual.objects.$part) { $e.properties.fontColor.solid.color.expr.Literal.Value | Should -Be "'#10201a'" -Because "$($t.name) $part" }
            }
        }
    }

    It 'draws a point at 0% for a scan where nothing passed (regression: it was blank, so the graph skipped it)' {
        [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl')) | Should -Match 'RETURN DIVIDE\(passed \+ 0, judged\)'
    }

    It 'leaves room below 0 on every line chart (regression: points at 0 were cut in half by the axis)' {
        $lines = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -eq 'lineChart' } | ForEach-Object Doc)
        $lines.Count | Should -Be 4
        $records = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        foreach ($doc in $lines) {
            $start = $doc.visual.objects.valueAxis[0].properties.start.expr
            if ($start.PSObject.Properties['Literal']) { [double]($start.Literal.Value.TrimEnd('D')) | Should -BeLessThan 0 -Because $doc.name }
            else { $records | Should -Match "measure '$($start.Measure.Property)' = -0\.\d+ \* MAX\(1, " -Because $doc.name }
        }
        $rate = @($lines | Where-Object name -eq 'OverviewPassRate')[0]
        [double]($rate.visual.objects.valueAxis[0].properties.end.expr.Literal.Value.TrimEnd('D')) | Should -BeGreaterThan 1
    }

    It 'reads the reports once for each table (regression: the weekly counts read them again for every week)' {
        $fleet = [IO.File]::ReadAllText((Join-Path $Model 'tables/FleetWeek.tmdl'))
        $fleet | Should -Match 'Source = Table\.Buffer\(Table\.SelectRows\(Table\.SelectColumns\(Scans,'
        # Scans is named once in the steps, in the buffer.
        [regex]::Matches([regex]::Match($fleet, '(?s)partition FleetWeek(.*)$').Groups[1].Value, '(?m)^(?!\s*//).*\(Scans\b').Count | Should -Be 1
        $scans = [regex]::Match([IO.File]::ReadAllText((Join-Path $Model 'tables/Scans.tmdl')), '(?s)partition Scans(.*)$').Groups[1].Value
        $scans | Should -Match 'Grouped = Table\.Buffer\(Table\.Group\(Records,'
        [regex]::Matches($scans, '\(Records\b').Count | Should -Be 1
        $scans | Should -Match 'Rows = List\.Buffer\(Table\.ToRecords\('
    }

    It 'says why a table or chart is empty (regression: an empty page looked like a fault)' {
        $data = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -in $DataVisual })
        $data.Count | Should -Be 15
        $records = [IO.File]::ReadAllText((Join-Path $Model 'tables/Records.tmdl'))
        foreach ($v in $data) {
            $name = $v.Doc.name
            $card = @($DesignVisuals | Where-Object { $_.Page -eq $v.Page -and $_.Doc.name -eq "${name}Empty" })
            $card.Count | Should -Be 1 -Because $name
            $card[0].Doc.visual.query.queryState.Data.projections[0].queryRef | Should -Be "Records.$name empty"
            $m = [regex]::Match($records, "(?s)measure '$name empty' =(.*?)lineageTag")
            $m.Success | Should -BeTrue -Because $name
            # The reason comes before any "none".
            $m.Groups[1].Value | Should -Match 'COALESCE\((\[(Latest scan|Scan) gap\]|IF\(ISEMPTY\(ALL\(Scans\)\))' -Because $name
            # "None" is never said for checks that couldn't be judged, and it names scans that skipped some.
            if ($m.Groups[1].Value -match '"No Fail') { $m.Groups[1].Value | Should -Match '(?s)Nothing to judge here.*"No Fail.*\[Elevation note\]' -Because $name }
            # Behind the visual, which lets it through, and over the same place.
            $card[0].Doc.position.z | Should -BeLessThan $v.Doc.position.z -Because $name
            foreach ($side in 'x', 'y', 'width', 'height') { $card[0].Doc.position.$side | Should -Be $v.Doc.position.$side -Because "$name $side" }
            $v.Doc.visual.visualContainerObjects.background[0].properties.show.expr.Literal.Value | Should -Be 'false' -Because $name
        }
    }

    It 'filters each message as its table or chart is filtered, except by a click in that table or chart' {
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Recurse -Filter 'page.json') {
            $doc = Read-JsonFile $file.FullName
            $quiet = @($doc.visualInteractions | Where-Object type -eq 'NoFilter' | ForEach-Object { "$($_.source) $($_.target)" })
            $names = @($DesignVisuals | Where-Object { $_.Page -eq $file.Directory.Name -and $_.Doc.visual.visualType -in $DataVisual } | ForEach-Object { $_.Doc.name })
            $names.Count | Should -BeGreaterThan 0
            foreach ($name in $names) {
                $quiet | Should -Contain "$name ${name}Empty"
                $own = @($quiet | Where-Object { $_ -like "* $name" } | ForEach-Object { "${_}Empty" }) + "$name ${name}Empty"
                (@($quiet | Where-Object { $_ -like "* ${name}Empty" } | Sort-Object) -join ', ') | Should -Be (@($own | Sort-Object) -join ', ')
            }
        }
    }

    It 'filters a bar or ring chart on a click elsewhere, or leaves it alone, and never only dims it (regression: a dimmed bar beside a message that there were none)' {
        $charts = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -in 'barChart', 'donutChart' })
        $charts.Count | Should -Be 2
        foreach ($chart in $charts) {
            $doc = Read-JsonFile (Join-Path $Report "pages/$($chart.Page)/page.json")
            $sources = @($DesignVisuals | Where-Object { $_.Page -eq $chart.Page -and $_.Doc.name -ne $chart.Doc.name -and $_.Doc.visual.visualType -in $DataVisual } | ForEach-Object { $_.Doc.name })
            $sources.Count | Should -BeGreaterThan 0
            foreach ($source in $sources) {
                @($doc.visualInteractions | Where-Object { $_.source -eq $source -and $_.target -eq $chart.Doc.name -and $_.type -in 'DataFilter', 'NoFilter' }).Count | Should -Be 1 -Because "$source to $($chart.Doc.name)"
            }
        }
    }

    It 'filters nothing when a family bar is clicked (regression: a bar a status tile brought in stayed chosen after Reset filters, with nothing left to click)' {
        $doc = Read-JsonFile (Join-Path $Report 'pages/Overview/page.json')
        $quiet = @($doc.visualInteractions | Where-Object { $_.source -eq 'OverviewByArea' -and $_.type -eq 'NoFilter' } | ForEach-Object target)
        foreach ($name in 'OverviewHosts', 'OverviewNotPassing', 'OverviewPassRate', 'OverviewStatusTiles', 'OverviewHostSlicer', 'OverviewGroupSlicer') { $quiet | Should -Contain $name }
        @($doc.visualInteractions | Where-Object { $_.source -eq 'OverviewByArea' -and $_.type -ne 'NoFilter' }).Count | Should -Be 0
    }

    It 'gives every chart and table alt text' {
        $needAlt = @($DesignVisuals | Where-Object { $_.Page -in 'Overview', 'Findings', 'FindingDetail' -and
                $_.Doc.visual.visualType -in 'lineChart', 'barChart', 'donutChart', 'tableEx', 'advancedSlicerVisual' })
        $needAlt.Count | Should -BeGreaterThan 5
        foreach ($v in $needAlt) { $v.Doc.visual.visualContainerObjects.general[0].properties.altText.expr.Literal.Value | Should -Not -BeNullOrEmpty -Because $v.Doc.name }
    }

    It 'uses the shared status colours in the HTML report' {
        $script = [IO.File]::ReadAllText((Join-Path $Root 'Invoke-EndpointComplianceScan.ps1'))
        foreach ($row in @($StatusRows | Where-Object Status -in 'Fail', 'Error', 'Pass', 'Skipped', 'Accepted', 'Manual', 'NotApplicable')) {
            $var = if ($row.Status -eq 'NotApplicable') { 'na' } else { $row.Status.ToLower() }
            $script | Should -Match ("--{0}:\s*{1}" -f $var, $row.Light) -Because "$($row.Status) light"
            $script | Should -Match ("--{0}:\s*{1}" -f $var, $row.Dark) -Because "$($row.Status) dark"
        }
    }
}
