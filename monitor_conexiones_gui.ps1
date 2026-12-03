<#
.SYNOPSIS
    Interfaz gráfica (WinForms) para monitorizar conexiones de red activas agrupadas por proceso
    y bloquear/desbloquear procesos mediante reglas del Firewall de Windows.
#>

param(
    [int]$Intervalo = 5
)

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$ErrorActionPreference = 'SilentlyContinue'

# Constantes
$script:FirewallGroup = 'MonitorConexiones_Bloqueos'
$script:ProcesosCriticos = @('System', 'System Idle Process', 'svchost', 'lsass', 'wininit', 'services', 'csrss', 'smss', 'winlogon')
$script:ActualizandoTabla = $false
$script:Pausado = $false
$script:RutaPorProceso = @{}
$script:ScriptPath = $PSCommandPath

function Test-EsAdministrador {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$script:EsAdmin = Test-EsAdministrador

function Get-CortafuegosTerceroActivo {
    try {
        $productos = Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'FirewallProduct' -ErrorAction Stop
        $activos = foreach ($prod in $productos) {
            $estado = [int]$prod.productState
            # En SecurityCenter2, el bit 0x1000 indica que el cortafuegos está habilitado/activo
            $habilitado = ($estado -band 0x1000) -ne 0
            if ($habilitado -and $prod.displayName -and ($prod.displayName -notmatch 'Windows')) {
                $prod.displayName
            }
        }
        return @($activos)
    }
    catch {
        return @()
    }
}

function Get-ReglasBloqueadas {
    # Devuelve un hashtable: NombreProceso -> RutaExe de procesos bloqueados por esta herramienta
    $bloqueados = @{}
    $reglas = Get-NetFirewallRule -Group $script:FirewallGroup 2>$null
    if (-not $reglas) { return $bloqueados }

    foreach ($regla in $reglas) {
        if ($regla.Enabled -eq 'True' -and $regla.Action -eq 'Block') {
            $appFilter = $regla | Get-NetFirewallApplicationFilter 2>$null
            $ruta = if ($appFilter -and $appFilter.Program) { $appFilter.Program } else { '' }
            # Nombre de regla: "MonitorConexiones_Block_<Proceso>_Out" o "_In"
            if ($regla.Name -match '^MonitorConexiones_Block_(.+)_(Out|In)$') {
                $procNombre = $Matches[1]
                $bloqueados[$procNombre] = $ruta
            }
        }
    }
    return $bloqueados
}

function Set-BloqueoProceso {
    param(
        [string]$NombreProceso,
        [string]$RutaExe,
        [bool]$Bloquear
    )

    if (-not $script:EsAdmin) {
        $resp = [System.Windows.Forms.MessageBox]::Show(
            "Para bloquear o desbloquear procesos en el Firewall de Windows necesitas permisos de Administrador.`n`n¿Quieres reiniciar la aplicacion como Administrador ahora?",
            "Permisos de Administrador requeridos",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )
        if ($resp -eq [System.Windows.Forms.DialogResult]::Yes) {
            Start-Process -FilePath 'powershell.exe' -ArgumentList "-ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script:ScriptPath`" -Intervalo $($numIntervalo.Value)" -Verb RunAs
            $form.Close()
        }
        return $false
    }

    $ruleOut = "MonitorConexiones_Block_${NombreProceso}_Out"
    $ruleIn  = "MonitorConexiones_Block_${NombreProceso}_In"

    if ($Bloquear) {
        if ([string]::IsNullOrWhiteSpace($RutaExe) -or -not (Test-Path -LiteralPath $RutaExe)) {
            [System.Windows.Forms.MessageBox]::Show(
                "No se pudo obtener la ruta ejecutable (.exe) del proceso '$NombreProceso'.`nLos procesos protegidos del sistema o sin ruta accesible no pueden bloquearse por ejecutable.",
                "Ruta no disponible",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            ) | Out-Null
            return $false
        }

        if ($script:ProcesosCriticos -contains $NombreProceso) {
            $resp = [System.Windows.Forms.MessageBox]::Show(
                "ATENCIÓN: '$NombreProceso' es un proceso crítico de Windows.`nBloquearlo puede dejarte sin conexión a Internet o provocar fallos en el sistema.`n`n¿Seguro que quieres bloquearlo?",
                "Proceso crítico del sistema",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Warning,
                [System.Windows.Forms.MessageBoxDefaultButton]::Button2
            )
            if ($resp -ne [System.Windows.Forms.DialogResult]::Yes) {
                return $false
            }
        }

        try {
            # Limpiar si existía previamente
            Remove-NetFirewallRule -Name $ruleOut -ErrorAction SilentlyContinue
            Remove-NetFirewallRule -Name $ruleIn  -ErrorAction SilentlyContinue

            New-NetFirewallRule -Name $ruleOut `
                -DisplayName "Bloquear $NombreProceso (Salida)" `
                -Group $script:FirewallGroup `
                -Direction Outbound `
                -Program $RutaExe `
                -Action Block `
                -Profile Any `
                -ErrorAction Stop | Out-Null

            New-NetFirewallRule -Name $ruleIn `
                -DisplayName "Bloquear $NombreProceso (Entrada)" `
                -Group $script:FirewallGroup `
                -Direction Inbound `
                -Program $RutaExe `
                -Action Block `
                -Profile Any `
                -ErrorAction Stop | Out-Null

            return $true
        }
        catch {
            [System.Windows.Forms.MessageBox]::Show(
                "Error al crear la regla de Firewall para '$NombreProceso':`n$($_.Exception.Message)",
                "Error de Firewall",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            ) | Out-Null
            return $false
        }
    }
    else {
        try {
            Remove-NetFirewallRule -Name $ruleOut -ErrorAction SilentlyContinue
            Remove-NetFirewallRule -Name $ruleIn  -ErrorAction SilentlyContinue
            return $true
        }
        catch {
            [System.Windows.Forms.MessageBox]::Show(
                "Error al eliminar la regla de Firewall para '$NombreProceso':`n$($_.Exception.Message)",
                "Error de Firewall",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            ) | Out-Null
            return $false
        }
    }
}

function Get-DatosConexiones {
    param(
        [bool]$IncluirLocal,
        [bool]$IncluirTimeWait,
        [string]$FiltroTexto
    )

    $mapaProcesos = @{
        0 = 'System Idle Process'
        4 = 'System'
    }
    $mapaRutas = @{}

    foreach ($p in (Get-Process)) {
        $mapaProcesos[$p.Id] = $p.ProcessName
        if (-not $mapaRutas.ContainsKey($p.ProcessName)) {
            $ruta = $null
            try { $ruta = $p.Path } catch { $ruta = $null }
            if ($ruta) {
                $mapaRutas[$p.ProcessName] = $ruta
            }
        }
    }

    $bloqueados = Get-ReglasBloqueadas

    # Guardar rutas conocidas
    foreach ($k in $mapaRutas.Keys) {
        $script:RutaPorProceso[$k] = $mapaRutas[$k]
    }
    foreach ($k in $bloqueados.Keys) {
        if ($bloqueados[$k] -and -not $script:RutaPorProceso.ContainsKey($k)) {
            $script:RutaPorProceso[$k] = $bloqueados[$k]
        }
    }

    $conexiones = Get-NetTCPConnection | Where-Object {
        $_.State -ne 'Listen' -and $_.State -ne 'Bound'
    }

    if (-not $IncluirTimeWait) {
        $conexiones = $conexiones | Where-Object { $_.State -ne 'TimeWait' }
    }

    if (-not $IncluirLocal) {
        $conexiones = $conexiones | Where-Object {
            $_.RemoteAddress -notin @('127.0.0.1', '::1', '0.0.0.0', '::')
        }
    }

    $registros = foreach ($c in $conexiones) {
        $nombre = if ($mapaProcesos.ContainsKey([int]$c.OwningProcess)) {
            $mapaProcesos[[int]$c.OwningProcess]
        } else {
            "PID_$($c.OwningProcess)"
        }

        [PSCustomObject]@{
            Proceso = $nombre
            PID     = $c.OwningProcess
            Destino = "$($c.RemoteAddress):$($c.RemotePort)"
            Estado  = $c.State.ToString().ToUpper()
        }
    }

    $resultado = New-Object System.Collections.Generic.List[object]
    $procesosVistos = @{}

    if ($registros) {
        $agrupadas = $registros | Group-Object -Property Proceso | ForEach-Object {
            $items = $_.Group
            $nombreProc = $_.Name
            $procesosVistos[$nombreProc] = $true

            $pids = ($items | Select-Object -ExpandProperty PID -Unique | Sort-Object) -join ', '
            $estados = ($items | Group-Object -Property Estado | Sort-Object Count -Descending | ForEach-Object {
                if ($_.Count -gt 1) { "$($_.Name) (x$($_.Count))" } else { $_.Name }
            }) -join ', '
            $destinos = ($items | Group-Object -Property Destino | Sort-Object Count -Descending | ForEach-Object {
                if ($_.Count -gt 1) { "$($_.Name) (x$($_.Count))" } else { $_.Name }
            }) -join ', '

            [PSCustomObject]@{
                Bloqueado = $bloqueados.ContainsKey($nombreProc)
                Proceso   = $nombreProc
                PIDs      = $pids
                Total     = $_.Count
                Estado    = $estados
                IPs       = $destinos
                Ruta      = if ($script:RutaPorProceso.ContainsKey($nombreProc)) { $script:RutaPorProceso[$nombreProc] } else { '' }
            }
        }

        foreach ($fila in $agrupadas) {
            $resultado.Add($fila)
        }
    }

    # Mantener visibles los procesos bloqueados aunque ya no tengan conexiones activas (para poder desbloquearlos)
    foreach ($procBloq in $bloqueados.Keys) {
        if (-not $procesosVistos.ContainsKey($procBloq)) {
            $resultado.Add([PSCustomObject]@{
                Bloqueado = $true
                Proceso   = $procBloq
                PIDs      = '-'
                Total     = 0
                Estado    = 'BLOQUEADO (sin conexiones)'
                IPs       = '-'
                Ruta      = $bloqueados[$procBloq]
            })
        }
    }

    $listaFinal = $resultado | Sort-Object -Property @{ Expression = 'Bloqueado'; Descending = $true }, @{ Expression = 'Total'; Descending = $true }, @{ Expression = 'Proceso'; Ascending = $true }

    if (-not [string]::IsNullOrWhiteSpace($FiltroTexto)) {
        $q = $FiltroTexto.Trim().ToLower()
        $listaFinal = $listaFinal | Where-Object {
            $_.Proceso.ToLower().Contains($q) -or
            $_.IPs.ToLower().Contains($q) -or
            $_.Estado.ToLower().Contains($q) -or
            $_.PIDs.ToLower().Contains($q)
        }
    }

    return [PSCustomObject]@{
        Filas         = @($listaFinal)
        NumBloqueados = $bloqueados.Count
    }
}

# ============================================================================
# CONSTRUCCIÓN DE LA INTERFAZ GRÁFICA
# ============================================================================
$colorFondo      = [System.Drawing.Color]::FromArgb(24, 26, 32)
$colorPanel      = [System.Drawing.Color]::FromArgb(32, 35, 43)
$colorGridFondo  = [System.Drawing.Color]::FromArgb(28, 31, 38)
$colorGridAlt    = [System.Drawing.Color]::FromArgb(35, 39, 48)
$colorTexto      = [System.Drawing.Color]::FromArgb(235, 238, 245)
$colorTextoSec   = [System.Drawing.Color]::FromArgb(160, 168, 182)
$colorAcento     = [System.Drawing.Color]::FromArgb(59, 130, 246)
$colorBloqueado  = [System.Drawing.Color]::FromArgb(72, 32, 38)
$colorHeader     = [System.Drawing.Color]::FromArgb(42, 46, 57)

$form = New-Object System.Windows.Forms.Form
$form.Text = "Monitor de Conexiones y Bloqueo de Procesos"
$form.Size = New-Object System.Drawing.Size(1120, 650)
$form.MinimumSize = New-Object System.Drawing.Size(880, 480)
$form.StartPosition = 'CenterScreen'
$form.BackColor = $colorFondo
$form.ForeColor = $colorTexto
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)

# --- Panel superior de controles ---
$panelTop = New-Object System.Windows.Forms.Panel
$panelTop.Dock = 'Top'
$panelTop.Height = 84
$panelTop.BackColor = $colorPanel
$panelTop.Padding = New-Object System.Windows.Forms.Padding(12, 8, 12, 8)
$form.Controls.Add($panelTop)

# Fila 1: Título + Estado Admin
$lblTitulo = New-Object System.Windows.Forms.Label
$lblTitulo.Text = "Monitor de Conexiones Activas"
$lblTitulo.Font = New-Object System.Drawing.Font('Segoe UI', 12, [System.Drawing.FontStyle]::Bold)
$lblTitulo.ForeColor = $colorTexto
$lblTitulo.AutoSize = $true
$lblTitulo.Location = New-Object System.Drawing.Point(12, 8)
$panelTop.Controls.Add($lblTitulo)

$lblAdmin = New-Object System.Windows.Forms.Label
$lblAdmin.AutoSize = $true
$lblAdmin.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$lblAdmin.Location = New-Object System.Drawing.Point(275, 12)
if ($script:EsAdmin) {
    $lblAdmin.Text = "[Admin: Firewall listo]"
    $lblAdmin.ForeColor = [System.Drawing.Color]::FromArgb(74, 222, 128)
} else {
    $lblAdmin.Text = "[Sin permisos Admin: solo lectura]"
    $lblAdmin.ForeColor = [System.Drawing.Color]::FromArgb(251, 191, 36)
}
$panelTop.Controls.Add($lblAdmin)

$btnAdmin = New-Object System.Windows.Forms.Button
$btnAdmin.Text = "Reiniciar como Admin"
$btnAdmin.Size = New-Object System.Drawing.Size(155, 26)
$btnAdmin.Location = New-Object System.Drawing.Point(505, 8)
$btnAdmin.FlatStyle = 'Flat'
$btnAdmin.BackColor = [System.Drawing.Color]::FromArgb(217, 119, 6)
$btnAdmin.ForeColor = [System.Drawing.Color]::White
$btnAdmin.FlatAppearance.BorderSize = 0
$btnAdmin.Cursor = 'Hand'
$btnAdmin.Visible = -not $script:EsAdmin
$btnAdmin.Add_Click({
    Start-Process -FilePath 'powershell.exe' -ArgumentList "-ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script:ScriptPath`" -Intervalo $($numIntervalo.Value)" -Verb RunAs
    $form.Close()
})
$panelTop.Controls.Add($btnAdmin)

# Fila 2: Controles de intervalo, filtros y botones
$lblInt = New-Object System.Windows.Forms.Label
$lblInt.Text = "Intervalo (s):"
$lblInt.AutoSize = $true
$lblInt.Location = New-Object System.Drawing.Point(12, 49)
$lblInt.ForeColor = $colorTextoSec
$panelTop.Controls.Add($lblInt)

$numIntervalo = New-Object System.Windows.Forms.NumericUpDown
$numIntervalo.Minimum = 1
$numIntervalo.Maximum = 60
$numIntervalo.Value = [Math]::Max(1, [Math]::Min(60, $Intervalo))
$numIntervalo.Size = New-Object System.Drawing.Size(55, 24)
$numIntervalo.Location = New-Object System.Drawing.Point(92, 46)
$numIntervalo.BackColor = $colorGridFondo
$numIntervalo.ForeColor = $colorTexto
$panelTop.Controls.Add($numIntervalo)

$btnPausa = New-Object System.Windows.Forms.Button
$btnPausa.Text = "Pausar"
$btnPausa.Size = New-Object System.Drawing.Size(85, 26)
$btnPausa.Location = New-Object System.Drawing.Point(158, 45)
$btnPausa.FlatStyle = 'Flat'
$btnPausa.BackColor = $colorHeader
$btnPausa.ForeColor = $colorTexto
$btnPausa.FlatAppearance.BorderSize = 0
$btnPausa.Cursor = 'Hand'
$panelTop.Controls.Add($btnPausa)

$btnRefrescar = New-Object System.Windows.Forms.Button
$btnRefrescar.Text = "Actualizar"
$btnRefrescar.Size = New-Object System.Drawing.Size(90, 26)
$btnRefrescar.Location = New-Object System.Drawing.Point(250, 45)
$btnRefrescar.FlatStyle = 'Flat'
$btnRefrescar.BackColor = $colorAcento
$btnRefrescar.ForeColor = [System.Drawing.Color]::White
$btnRefrescar.FlatAppearance.BorderSize = 0
$btnRefrescar.Cursor = 'Hand'
$panelTop.Controls.Add($btnRefrescar)

$chkLocal = New-Object System.Windows.Forms.CheckBox
$chkLocal.Text = "Incluir local (127.0.0.1)"
$chkLocal.AutoSize = $true
$chkLocal.Location = New-Object System.Drawing.Point(358, 48)
$chkLocal.ForeColor = $colorTexto
$panelTop.Controls.Add($chkLocal)

$chkTimeWait = New-Object System.Windows.Forms.CheckBox
$chkTimeWait.Text = "Incluir TIME_WAIT"
$chkTimeWait.AutoSize = $true
$chkTimeWait.Location = New-Object System.Drawing.Point(525, 48)
$chkTimeWait.ForeColor = $colorTexto
$panelTop.Controls.Add($chkTimeWait)

$lblFiltro = New-Object System.Windows.Forms.Label
$lblFiltro.Text = "Buscar:"
$lblFiltro.AutoSize = $true
$lblFiltro.Location = New-Object System.Drawing.Point(675, 49)
$lblFiltro.ForeColor = $colorTextoSec
$panelTop.Controls.Add($lblFiltro)

$txtFiltro = New-Object System.Windows.Forms.TextBox
$txtFiltro.Size = New-Object System.Drawing.Size(210, 24)
$txtFiltro.Location = New-Object System.Drawing.Point(728, 46)
$txtFiltro.BackColor = $colorGridFondo
$txtFiltro.ForeColor = $colorTexto
$txtFiltro.BorderStyle = 'FixedSingle'
$panelTop.Controls.Add($txtFiltro)

# --- Banner de aviso si hay un cortafuegos de terceros activo ---
$panelAvisoFw = New-Object System.Windows.Forms.Panel
$panelAvisoFw.Dock = 'Top'
$panelAvisoFw.Height = 32
$panelAvisoFw.BackColor = [System.Drawing.Color]::FromArgb(92, 45, 12)
$panelAvisoFw.Visible = $false
$form.Controls.Add($panelAvisoFw)

$lblAvisoFw = New-Object System.Windows.Forms.Label
$lblAvisoFw.Dock = 'Fill'
$lblAvisoFw.TextAlign = 'MiddleLeft'
$lblAvisoFw.Padding = New-Object System.Windows.Forms.Padding(12, 0, 12, 0)
$lblAvisoFw.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$lblAvisoFw.ForeColor = [System.Drawing.Color]::FromArgb(253, 224, 71)
$panelAvisoFw.Controls.Add($lblAvisoFw)

# --- Panel inferior (Barra de estado + Ruta seleccionada) ---
$panelBottom = New-Object System.Windows.Forms.Panel
$panelBottom.Dock = 'Bottom'
$panelBottom.Height = 52
$panelBottom.BackColor = $colorPanel
$form.Controls.Add($panelBottom)

$lblEstado = New-Object System.Windows.Forms.Label
$lblEstado.Text = "Cargando conexiones..."
$lblEstado.AutoSize = $true
$lblEstado.Location = New-Object System.Drawing.Point(12, 7)
$lblEstado.ForeColor = $colorTexto
$panelBottom.Controls.Add($lblEstado)

$lblRuta = New-Object System.Windows.Forms.Label
$lblRuta.Text = "Selecciona una fila para ver la ruta del ejecutable. Marca 'Bloquear' para denegar red en el Firewall de Windows."
$lblRuta.AutoSize = $true
$lblRuta.Location = New-Object System.Drawing.Point(12, 28)
$lblRuta.ForeColor = $colorTextoSec
$panelBottom.Controls.Add($lblRuta)

# --- Tabla principal (DataGridView) ---
$grid = New-Object System.Windows.Forms.DataGridView
$grid.Dock = 'Fill'
$grid.BackgroundColor = $colorGridFondo
$grid.GridColor = [System.Drawing.Color]::FromArgb(50, 55, 68)
$grid.BorderStyle = 'None'
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.AllowUserToResizeRows = $false
$grid.RowHeadersVisible = $false
$grid.MultiSelect = $false
$grid.SelectionMode = 'FullRowSelect'
$grid.EnableHeadersVisualStyles = $false
$grid.AutoSizeRowsMode = 'AllCells'
$grid.ColumnHeadersHeight = 34
$grid.ColumnHeadersHeightSizeMode = 'DisableResizing'

$grid.ColumnHeadersDefaultCellStyle.BackColor = $colorHeader
$grid.ColumnHeadersDefaultCellStyle.ForeColor = $colorTexto
$grid.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI', 9.5, [System.Drawing.FontStyle]::Bold)
$grid.ColumnHeadersDefaultCellStyle.Alignment = 'MiddleLeft'

$grid.DefaultCellStyle.BackColor = $colorGridFondo
$grid.DefaultCellStyle.ForeColor = $colorTexto
$grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(52, 73, 110)
$grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::White
$grid.DefaultCellStyle.WrapMode = 'True'
$grid.DefaultCellStyle.Padding = New-Object System.Windows.Forms.Padding(4, 4, 4, 4)
$grid.AlternatingRowsDefaultCellStyle.BackColor = $colorGridAlt

# Columnas
$colCheck = New-Object System.Windows.Forms.DataGridViewCheckBoxColumn
$colCheck.Name = 'Bloquear'
$colCheck.HeaderText = 'Bloquear'
$colCheck.Width = 75
$colCheck.ReadOnly = $true
$colCheck.SortMode = 'NotSortable'
$grid.Columns.Add($colCheck) | Out-Null

$colProc = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colProc.Name = 'Proceso'
$colProc.HeaderText = 'Proceso'
$colProc.Width = 175
$colProc.ReadOnly = $true
$grid.Columns.Add($colProc) | Out-Null

$colPids = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colPids.Name = 'PIDs'
$colPids.HeaderText = 'PIDs'
$colPids.Width = 115
$colPids.ReadOnly = $true
$grid.Columns.Add($colPids) | Out-Null

$colTotal = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colTotal.Name = 'Total'
$colTotal.HeaderText = 'Total'
$colTotal.Width = 58
$colTotal.ReadOnly = $true
$colTotal.DefaultCellStyle.Alignment = 'MiddleCenter'
$grid.Columns.Add($colTotal) | Out-Null

$colEstado = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colEstado.Name = 'Estado'
$colEstado.HeaderText = 'Estado'
$colEstado.Width = 195
$colEstado.ReadOnly = $true
$grid.Columns.Add($colEstado) | Out-Null

$colIps = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colIps.Name = 'IPs'
$colIps.HeaderText = 'IPs Remotas'
$colIps.AutoSizeMode = 'Fill'
$colIps.ReadOnly = $true
$grid.Columns.Add($colIps) | Out-Null

# Asegurar orden Z correcto para Dock='Fill' (el último en BringToFront queda arriba en el layout)
$form.Controls.Add($grid)
$panelAvisoFw.BringToFront()
$grid.BringToFront()

# ============================================================================
# LÓGICA DE ACTUALIZACIÓN Y EVENTOS
# ============================================================================
function Update-Tabla {
    $script:ActualizandoTabla = $true
    try {
        # Recordar selección y scroll actual
        $procesoSeleccionado = $null
        if ($grid.SelectedRows.Count -gt 0) {
            $procesoSeleccionado = $grid.SelectedRows[0].Cells['Proceso'].Value
        }
        $scrollIndex = $grid.FirstDisplayedScrollingRowIndex

        $res = Get-DatosConexiones -IncluirLocal:$chkLocal.Checked -IncluirTimeWait:$chkTimeWait.Checked -FiltroTexto $txtFiltro.Text
        $datos = @($res.Filas)
        $numBloqueados = [int]$res.NumBloqueados

        $grid.SuspendLayout()
        $grid.Rows.Clear()

        $totalConexiones = 0
        foreach ($item in $datos) {
            if (-not $item) { continue }
            $totalConexiones += [int]$item.Total
            $idx = $grid.Rows.Add([bool]$item.Bloqueado, [string]$item.Proceso, [string]$item.PIDs, [int]$item.Total, [string]$item.Estado, [string]$item.IPs)
            $row = $grid.Rows[$idx]
            $row.Tag = [string]$item.Ruta

            if ($item.Bloqueado) {
                $row.DefaultCellStyle.BackColor = $colorBloqueado
                $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(254, 202, 202)
            }

            if ($procesoSeleccionado -and $item.Proceso -eq $procesoSeleccionado) {
                $row.Selected = $true
            }
        }

        if ($scrollIndex -ge 0 -and $scrollIndex -lt $grid.Rows.Count) {
            $grid.FirstDisplayedScrollingRowIndex = $scrollIndex
        }
        $grid.ResumeLayout()

        $hora = Get-Date -Format 'HH:mm:ss'
        $estadoPausa = if ($script:Pausado) { " [PAUSADO]" } else { "" }
        $lblEstado.ForeColor = $colorTexto
        $lblEstado.Text = "Ultima actualizacion: $hora$estadoPausa  |  Procesos: $($datos.Count)  |  Conexiones: $totalConexiones  |  Bloqueados: $numBloqueados"

        # Comprobar si hay un cortafuegos de terceros activo
        $fwTerceros = @(Get-CortafuegosTerceroActivo)
        if ($fwTerceros.Count -gt 0) {
            $nombresFw = $fwTerceros -join ', '
            $lblAvisoFw.Text = "AVISO: Cortafuegos activo '$nombresFw' (no es el Firewall de Windows). Los bloqueos de esta tabla pueden ser ignorados."
            $panelAvisoFw.Visible = $true
        } else {
            $panelAvisoFw.Visible = $false
        }
    }
    catch {
        $lblEstado.ForeColor = [System.Drawing.Color]::FromArgb(248, 113, 113)
        $lblEstado.Text = "Error al actualizar: $($_.Exception.Message)"
    }
    finally {
        $script:ActualizandoTabla = $false
    }
}

# Al hacer clic en el checkbox "Bloquear" (sin entrar en modo edición para evitar bloqueos/reentrancia del DataGridView)
$grid.Add_CellContentClick({
    param($sender, $e)
    if ($script:ActualizandoTabla) { return }
    if ($e.RowIndex -lt 0 -or $e.ColumnIndex -ne $grid.Columns['Bloquear'].Index) { return }

    $timerEstabaActivo = $timer.Enabled
    $timer.Stop()

    try {
        $row = $grid.Rows[$e.RowIndex]
        $nombreProc = [string]$row.Cells['Proceso'].Value
        $rutaExe = [string]$row.Tag
        $estadoActual = [bool]$row.Cells['Bloquear'].Value
        $quiereBloquear = -not $estadoActual

        # Si no teníamos ruta en caché, intentar obtenerla por CIM/WMI
        if ([string]::IsNullOrWhiteSpace($rutaExe)) {
            $wmiProc = Get-CimInstance Win32_Process -Filter "Name='$nombreProc.exe'" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($wmiProc -and $wmiProc.ExecutablePath) {
                $rutaExe = $wmiProc.ExecutablePath
                $script:RutaPorProceso[$nombreProc] = $rutaExe
                $row.Tag = $rutaExe
            }
        }

        $ok = Set-BloqueoProceso -NombreProceso $nombreProc -RutaExe $rutaExe -Bloquear $quiereBloquear

        if ($ok) {
            $row.Cells['Bloquear'].Value = $quiereBloquear
            $accionTxt = if ($quiereBloquear) { "Bloqueado" } else { "Desbloqueado" }
            $lblEstado.Text = "$accionTxt '$nombreProc' en el Firewall de Windows. Actualizando..."
            $form.BeginInvoke([Action]{ Update-Tabla }) | Out-Null
        }
    }
    finally {
        if ($timerEstabaActivo -and -not $form.IsDisposed) {
            $timer.Start()
        }
    }
})

# Mostrar ruta del ejecutable al seleccionar una fila
$grid.Add_SelectionChanged({
    if ($grid.SelectedRows.Count -gt 0) {
        $row = $grid.SelectedRows[0]
        $proc = $row.Cells['Proceso'].Value
        $ruta = $row.Tag
        if ($ruta) {
            $lblRuta.Text = "Ejecutable ($proc): $ruta"
        } else {
            $lblRuta.Text = "Ejecutable ($proc): Ruta no disponible (proceso del sistema o protegido)"
        }
    }
})

# Timer de refresco automático
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = [int]$numIntervalo.Value * 1000
$timer.Add_Tick({
    if (-not $script:Pausado) {
        Update-Tabla
    }
})

$numIntervalo.Add_ValueChanged({
    $timer.Interval = [int]$numIntervalo.Value * 1000
})

$btnPausa.Add_Click({
    $script:Pausado = -not $script:Pausado
    if ($script:Pausado) {
        $btnPausa.Text = "Reanudar"
        $btnPausa.BackColor = [System.Drawing.Color]::FromArgb(22, 163, 74)
    } else {
        $btnPausa.Text = "Pausar"
        $btnPausa.BackColor = $colorHeader
        Update-Tabla
    }
})

$btnRefrescar.Add_Click({ Update-Tabla })
$chkLocal.Add_CheckedChanged({ Update-Tabla })
$chkTimeWait.Add_CheckedChanged({ Update-Tabla })
$txtFiltro.Add_TextChanged({ Update-Tabla })

$form.Add_Shown({
    Update-Tabla
    $timer.Start()
})

$form.Add_FormClosing({
    $timer.Stop()
    $timer.Dispose()
})

[void]$form.ShowDialog()
