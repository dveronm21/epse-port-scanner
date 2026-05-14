# EPSE Port Scanner

Uso responsable: escanea y abre puertos solo en activos y redes para las que tengas autorizacion expresa.

## Caracteristicas
- Escaneo TCP connect asincrono con limite de concurrencia y control de tasa global.
- Descubrimiento de hosts (ping/TCP probe) opcional para acelerar scans.
- Escaneo UDP opcional.
- Banner grabbing opcional y deteccion simple de servicios por puerto.
- Salida en consola, JSON y CSV.
- Soporte de targets: IP/host, CIDR, rango simple `192.168.1.10-20`, lista separada por comas, o `@archivo`.
- Apertura/cierre de puertos locales en Firewall de Windows via `netsh advfirewall`.

## Ideas incorporadas desde GitHub
- Pipeline asincrono, concurrencia configurable y etapa de banner grabbing inspiradas en scanners como SocketScout.
- Salidas JSON/CSV y foco en un CLI simple siguiendo enfoques modernos como ScanHero.
- Control de tasa y aleatorizacion del orden de hosts/puertos inspirado en herramientas de alto rendimiento como Masscan.
- Banner checking como opcion practica para identificar servicios.

## Requisitos
- Python 3.10+ (sin dependencias externas)
- Windows para la apertura/cierre de puertos del firewall

## Uso rapido
Escanear puertos comunes:

```powershell
python .\pscan.py scan 192.168.1.10 --ports top100
```

Escanear puertos industriales (DNP3, Modbus, IEC-104, OPC UA, BACnet, EtherNet/IP):

```powershell
python .\pscan.py scan 192.168.1.10 --ports ics
```

Perfil industrial (default) con valores conservadores:

```powershell
python .\pscan.py scan 192.168.1.10 --ports ics --profile industrial
```

Volver a valores clasicos:

```powershell
python .\pscan.py scan 192.168.1.10 --ports top100 --profile default
```

Descubrimiento de hosts (ping + TCP probe):

```powershell
python .\pscan.py scan 192.168.1.0/24 --ports ics --discover ping,tcp
```

UDP scan basico:

```powershell
python .\pscan.py scan 192.168.1.10 --ports ics --udp
```

TCP SYN scan (requiere permisos de administrador y Scapy + Npcap):

```powershell
python .\pscan.py scan 192.168.1.10 --ports ics --tcp-mode syn
```

Phased scan (primero top100, luego el resto):

```powershell
python .\pscan.py scan 192.168.1.0/24 --ports 1-1024 --phased --phase-ports top100
```

Forzar solo IPv4:

```powershell
python .\pscan.py scan ejemplo.com --ports 20001 --ipv4-only
```

Escaneo con limite de tasa, orden aleatorio, banners y salida JSON:

```powershell
python .\pscan.py scan 192.168.1.0/24 --ports 1-1024 --rate 200 --shuffle --banner --format json --output .\scan.json
```

Usar archivo de targets:

```powershell
python .\pscan.py scan @targets.txt --ports 22,80,443
```

## Entorno grafico
Ejecutar la interfaz grafica:

```powershell
python .\pscan_gui.py
```

Funciones principales:
- Escaneo con las mismas opciones del CLI.
- Exportar a JSON/CSV.
- Apertura y cierre de puertos del firewall (Windows).

Opciones adicionales:
- Reintentos (`retries`) y demora entre reintentos (`retry delay`) para mejorar deteccion en puertos lentos.
- Modo IPv4 only en GUI/CLI.
- Perfil `industrial` por defecto con timeouts y tasas conservadoras.
- `batch delay` para evitar rafagas entre lotes.
- Descubrimiento de hosts (`--discover`) para filtrar targets offline.
- UDP scan (`--udp`) con tiempo de espera independiente.
- `phased` para entregar resultados rapidos al inicio.
- TCP mode `syn` (opcional) requiere Scapy.

## Abrir y cerrar puertos (Firewall Windows)
La apertura/cierre usa `netsh advfirewall firewall add|delete rule`.
Microsoft documenta estos comandos y ejemplos de reglas allow/delete.

Abrir puerto 8080 TCP (inbound):

```powershell
python .\pscan.py open --ports 8080 --protocol TCP --direction in --profile any
```

Esto crea una regla con nombre `EPSE PortScan 8080/tcp`. Para eliminarla:

```powershell
python .\pscan.py close --name "EPSE PortScan 8080/tcp" --protocol TCP
```

Nota: abrir/cerrar reglas requiere permisos de administrador.

## Salidas
- Consola: resumen + puertos abiertos (y opcionalmente cerrados/filtrados).
- JSON: estructura lista para integraciones.
- CSV: una fila por puerto.

## Estructura
- `pscan.py`: entrypoint CLI.
- `portscan_epse/`: logica de escaneo, targets, puertos, firewall y salidas.

## Ideas futuras
- Integracion con scripts post-scan (p.ej. ejecutar otra herramienta solo con puertos abiertos).
- Per-host concurrency y mejor aislamiento por objetivo.
- Plugin de deteccion de servicios basada en banner.

## Build
Empaquetar GUI y CLI con un solo comando (requiere PyInstaller instalado):

```powershell
.\build.ps1 -Version 1.0.0 -Company "EPSE" -Product "EPSE Port Scanner"
```

El script genera:
- `dist\EPSE-PortScanner-GUI.exe`
- `dist\EPSE-PortScanner-CLI.exe`

Si existe `icon.ico` en la raiz, se usa ese icono. Si no, crea uno en `assets\epse.ico`.
Tambien crea metadata de version en `build\`.
