<div align="center">

# 🌐 Monitor de Conexiones Windows

**Monitoriza en tiempo real las conexiones de red activas de tu PC agrupadas por proceso y bloquea/desbloquea aplicaciones con un clic desde una interfaz gráfica nativa.**

![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207+-5391FE?style=for-the-badge&logo=powershell&logoColor=white)
![WinForms](https://img.shields.io/badge/GUI-WinForms%20Nativo-24262E?style=for-the-badge)
![Sin dependencias](https://img.shields.io/badge/Dependencias-Cero-22C55E?style=for-the-badge)
![Licencia](https://img.shields.io/badge/Licencia-MIT-F59E0B?style=for-the-badge)

</div>

---

## ✨ ¿Qué hace este proyecto?

En Windows, ver qué programas están conectados a Internet suele requerir cruzar manualmente `netstat -ano` con `tasklist`. **Monitor de Conexiones Windows** automatiza todo el proceso en dos modos —**consola (CLI)** e **interfaz gráfica (GUI)**— sin instalar absolutamente nada:

* 📊 **Agrupación inteligente por proceso**: reúne todas las conexiones de un mismo programa en una sola fila, mostrando sus **PIDs**, **número total de conexiones**, **estados resumidos** (`ESTABLISHED (x6), CLOSEWAIT`) e **IPs remotas deduplicadas** (`34.120.68.241:443 (x11)`).
* 🛡️ **Bloqueo con un checkbox**: marca cualquier proceso en la tabla para crear automáticamente reglas de bloqueo (entrada y salida) en el **Firewall de Windows** para su ejecutable (`.exe`), y desmárcalo cuando quieras devolverle el acceso.
* 🔴 **Persistencia visual de bloqueados**: los procesos bloqueados aparecen resaltados en rojo en la parte superior incluso cuando ya no tienen conexiones activas, para que puedas desbloquearlos fácilmente.
* ⚠️ **Detección de cortafuegos de terceros**: consulta `SecurityCenter2` para avisarte automáticamente si tienes otro firewall activo (por ejemplo, *Bitdefender Cortafuego*, *Kaspersky*, *ESET*, etc.) que pueda tener prioridad sobre el Firewall de Windows.
* 🔒 **Protección ante procesos críticos**: pide confirmación antes de bloquear procesos esenciales del sistema (`svchost`, `System`, `lsass`, `wininit`, etc.).
* ⚡ **Elevación a Administrador en 1 clic**: si se abre sin permisos elevados, muestra un botón y un diálogo para reiniciarse como Administrador al instante.

---

## 🖥️ Modos de uso

### 1. Interfaz Gráfica (GUI)

Haz doble clic en **`monitor_conexiones_gui.bat`** o ejecútalo desde PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\monitor_conexiones_gui.ps1
```

#### Controles incluidos
| Control | Función |
| :--- | :--- |
| **Check `Bloquear`** | Crea o elimina las reglas de entrada/salida en el Firewall de Windows bajo el grupo `MonitorConexiones_Bloqueos`. |
| **Intervalo (s)** | Ajusta la frecuencia de actualización automática entre `1` y `60` segundos. |
| **Pausar / Reanudar** | Congela la tabla para inspeccionar conexiones con calma. |
| **Incluir local (`127.0.0.1`)** | Muestra u oculta el tráfico interno de loopback. |
| **Incluir `TIME_WAIT`** | Muestra u oculta conexiones ya cerradas en espera de liberación TCP. |
| **Buscar** | Filtra en tiempo real por nombre de proceso, IP, puerto, PID o estado. |
| **Barra inferior** | Muestra la última hora de refresco, contadores globales y la **ruta completa del `.exe`** de la fila seleccionada. |

---

### 2. Monitor en Consola (CLI)

Ideal para dejarlo abierto en una terminal ligera:

```powershell
# Refresco cada 5 segundos (por defecto, solo conexiones externas/LAN activas)
powershell -ExecutionPolicy Bypass -File .\monitor_conexiones.ps1

# Cambiar intervalo a 2 segundos
powershell -ExecutionPolicy Bypass -File .\monitor_conexiones.ps1 -Intervalo 2

# Incluir conexiones locales y TIME_WAIT
powershell -ExecutionPolicy Bypass -File .\monitor_conexiones.ps1 -Intervalo 5 -IncluirLocal -IncluirTimeWait

# Ejecutar una sola captura sin bucle
powershell -ExecutionPolicy Bypass -File .\monitor_conexiones.ps1 -UnaVez
```

#### Ejemplo de salida en consola

```text
=== Monitor de Conexiones Activas (20:21:51) ===
Intervalo: 5s | Procesos: 6 | Conexiones totales: 17 | Ctrl+C para salir

Proceso             PIDs             Total Estado                      IPs
-------             ----             ----- ------                      ---
bdservicehost       2124, 4072, 5996     7 ESTABLISHED (x6), CLOSEWAIT 34.120.68.241:443 (x6), 104.18.21.219:443
language_server     21804                4 ESTABLISHED (x4)            172.217.118.4:443, 172.217.119.4:443
steamwebhelper      17396                3 ESTABLISHED (x3)            192.168.1.22:8009, 192.168.1.53:8009
Discord             20364                1 ESTABLISHED                 162.159.130.234:443
steam               17636                1 ESTABLISHED                 155.133.246.36:443
svchost             2692                 2 ESTABLISHED (x2)            20.190.147.2:443, 4.207.247.137:443
```

---

## 🏗️ Cómo funciona por dentro

```mermaid
flowchart LR
    A[Get-NetTCPConnection] --> C[Cruce por PID y agrupación]
    B[Get-Process / Win32_Process] --> C
    D[Get-NetFirewallRule<br/>MonitorConexiones_Bloqueos] --> C
    C --> E[Tabla agrupada<br/>CLI o WinForms GUI]
    E -->|Checkbox Bloquear| F[New/Remove-NetFirewallRule<br/>Entrada + Salida]
    G[SecurityCenter2<br/>FirewallProduct] -->|Detecta firewall de terceros| E
```

### Detalles técnicos clave
* **Reglas limpias y reversibles**: todas las reglas creadas por la herramienta se etiquetan en el grupo `MonitorConexiones_Bloqueos` con los nombres `MonitorConexiones_Block_<Proceso>_Out` y `MonitorConexiones_Block_<Proceso>_In`. Si alguna vez quieres eliminar todas de golpe desde PowerShell (como Administrador):
  ```powershell
  Remove-NetFirewallRule -Group 'MonitorConexiones_Bloqueos'
  ```
* **Nota sobre cortafuegos de terceros**: si utilizas un firewall integrado en un antivirus (como *Bitdefender Cortafuego*), este puede gestionar el tráfico en lugar del Firewall de Windows. La aplicación detecta esta situación automáticamente y muestra un banner de aviso en la parte superior.

---

## 📁 Estructura del proyecto

```text
monitor-conexiones/
├── monitor_conexiones.ps1      # Versión de consola con refresco configurable
├── monitor_conexiones_gui.ps1  # Interfaz gráfica WinForms con bloqueo en Firewall
├── monitor_conexiones_gui.bat  # Lanzador rápido con doble clic (sin consola visible)
├── LICENSE                     # Licencia MIT
└── README.md                   # Documentación del proyecto
```

---

## 📋 Requisitos

* **Windows 10 / 11**
* **Windows PowerShell 5.1** o **PowerShell 7+** (incluido de serie en Windows)
* **Permisos de Administrador** únicamente si deseas activar/desactivar bloqueos en el Firewall (la monitorización funciona también sin permisos elevados).

---

## 📄 Licencia

Distribuido bajo licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más detalles.
