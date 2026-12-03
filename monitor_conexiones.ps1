<#
.SYNOPSIS
    Monitoriza y agrupa las conexiones de red activas por proceso cada X segundos.

.EXAMPLE
    .\monitor_conexiones.ps1
    Se ejecuta cada 5 segundos (por defecto), mostrando conexiones externas activas agrupadas por proceso.

.EXAMPLE
    .\monitor_conexiones.ps1 -Intervalo 2
    Se actualiza cada 2 segundos.

.EXAMPLE
    .\monitor_conexiones.ps1 -Intervalo 5 -IncluirLocal -IncluirTimeWait
    Incluye también conexiones locales (127.0.0.1 / ::1) y conexiones en estado TIME_WAIT.
#>

param(
    [int]$Intervalo = 5,
    [switch]$IncluirLocal,
    [switch]$IncluirTimeWait,
    [switch]$UnaVez
)

$ErrorActionPreference = 'SilentlyContinue'

function Get-ConexionesAgrupadas {
    # Mapa rápido de PID -> Nombre de proceso
    $mapaProcesos = @{
        0 = 'System Idle Process'
        4 = 'System'
    }
    foreach ($p in (Get-Process)) {
        $mapaProcesos[$p.Id] = $p.ProcessName
    }

    # Obtener conexiones TCP activas (excluyendo Listen y Bound)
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

    # Enriquecer cada conexión con el nombre del proceso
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

    if (-not $registros) {
        return @()
    }

    # Agrupar por Proceso
    $agrupadas = $registros | Group-Object -Property Proceso | ForEach-Object {
        $items = $_.Group
        $pids = ($items | Select-Object -ExpandProperty PID -Unique | Sort-Object) -join ', '

        $estados = ($items | Group-Object -Property Estado | Sort-Object Count -Descending | ForEach-Object {
            if ($_.Count -gt 1) { "$($_.Name) (x$($_.Count))" } else { $_.Name }
        }) -join ', '

        $destinos = ($items | Group-Object -Property Destino | Sort-Object Count -Descending | ForEach-Object {
            if ($_.Count -gt 1) { "$($_.Name) (x$($_.Count))" } else { $_.Name }
        }) -join ', '

        [PSCustomObject]@{
            Proceso = $_.Name
            PIDs    = $pids
            Total   = $_.Count
            Estado  = $estados
            IPs     = $destinos
        }
    } | Sort-Object -Property @{ Expression = 'Total'; Descending = $true }, @{ Expression = 'Proceso'; Ascending = $true }

    return $agrupadas
}

try {
    do {
        $tabla = @(Get-ConexionesAgrupadas)
        $ahora = Get-Date -Format 'HH:mm:ss'
        $totalConexiones = ($tabla | Measure-Object -Property Total -Sum).Sum
        if (-not $totalConexiones) { $totalConexiones = 0 }

        if (-not $UnaVez) {
            Clear-Host
        }

        Write-Host "=== Monitor de Conexiones Activas ($ahora) ===" -ForegroundColor Cyan
        Write-Host "Intervalo: ${Intervalo}s | Procesos: $($tabla.Count) | Conexiones totales: $totalConexiones | Ctrl+C para salir" -ForegroundColor DarkGray
        Write-Host ""

        if ($tabla.Count -eq 0) {
            Write-Host "No hay conexiones activas con los filtros actuales." -ForegroundColor Yellow
        } else {
            $tabla | Format-Table -Property Proceso, PIDs, Total, Estado, IPs -AutoSize -Wrap
        }

        if (-not $UnaVez) {
            Start-Sleep -Seconds $Intervalo
        }
    } while (-not $UnaVez)
}
finally {
    if (-not $UnaVez) {
        Write-Host "`nMonitor detenido." -ForegroundColor Cyan
    }
}
