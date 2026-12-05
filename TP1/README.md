# TP 1: Redes (TA048) - FIUBA - File Transfer
Implementación de un protocolo RDT. Aplicación de arquitectura cliente-servidor que implementa la funcionalidad de transferencia de archivos

## *Suite de Tests*

## Requisitos

- Python 3
- Mininet (se instala automáticamente si no está presente)
- Permisos de `sudo` (requeridos por Mininet)

## Estructura de archivos

```
test/
├── testfiles/       # Archivos de prueba
├── logs_*/          # Logs generados automáticamente por escenario
└── test.sh          # Script principal de tests
storage/             # Almacenamiento del servidor (se limpia automáticamente)
download/            # Destino de descargas (se limpia automáticamente)
```

## Uso

```bash
sudo bash test/test.sh [PROTOCOLO] [PÉRDIDA] [LATENCIA] [ARCHIVO]
```

### Parámetros

| Parámetro   | Descripción                              | Valores permitidos                          | Por defecto  |
|-------------|------------------------------------------|---------------------------------------------|--------------|
| `PROTOCOLO` | Protocolo de transferencia a utilizar    | `STOP_AND_WAIT`, `GO_BACK_N`, `ALL`         | `ALL`        |
| `PÉRDIDA`   | Porcentaje de pérdida de paquetes        | `0`–`99`, `ALL` (ejecuta con 0% y 10%)      | `ALL`        |
| `LATENCIA`    | Latencia del enlace en milisegundos        | Cualquier entero `>= 0`                     | `0`          |
| `ARCHIVO`   | Archivo a subir y descargar              | Cualquier archivo dentro de `test/testfiles/` | `cat.jpg`  |

### Ejemplos

```bash
# Ejecutar todas las combinaciones (ambos protocolos, 0% y 10% de pérdida, sin latencia, cat.jpg)
sudo bash test/test.sh o make

# Solo STOP_AND_WAIT con 10% de pérdida
sudo bash test/test.sh STOP_AND_WAIT 10

# GO_BACK_N sin pérdida y 100ms de latencia
sudo bash test/test.sh GO_BACK_N 0 100

# Ambos protocolos con 5% de pérdida, 50ms de latencia y archivo personalizado
sudo bash test/test.sh ALL 5 50 FFT.xex
```

## ¿Qué hace el script?

Por cada escenario (combinación de protocolo y pérdida), el script:

1. Valida todos los argumentos de entrada
2. Instala Mininet si no está instalado
3. Crea una topología virtual de dos hosts en Mininet con la pérdida y latencia especificadas
4. Inicia el servidor en el host `h1`
5. Sube el archivo desde el host `h2` hacia `h1` y mide el tiempo
6. Descarga el archivo desde `h1` hacia `h2` y mide el tiempo
7. Verifica que los archivos subidos y descargados coincidan con el original
8. Revisa los logs del servidor, subida y descarga en busca de errores


### Topología de red
 
![Topología de red](test/topology.png)
 
La topología consiste en dos hosts (cliente y servidor) conectados a través de un switch. El **Link 1** (entre el servidor y el Switch) es donde se aplican las condiciones de pérdida de paquetes y latencia configuradas. El **Link 2** (entre el Switch y el cliente) permanece sin restricciones.

## Logs

Cada escenario genera su propio directorio de logs:

```
test/logs_{PROTOCOLO}_loss{PÉRDIDA}_delay{LATENCIA}/
├── out_server.log
├── err_server.log
├── out_upload.log
├── err_upload.log
├── out_download.log
└── err_download.log
```

## Ejemplo de salida

```
=== Configuración del test ===
Archivo   : cat.jpg
Protocolo : STOP_AND_WAIT y GO_BACK_N
Pérdida   : 0% y 10%
Latencia  : 0ms

=== Protocolo: STOP_AND_WAIT | Pérdida: 0% | Latencia: 0ms ===

Subida    : 1.23s
Descarga  : 0.98s

=== Verificando subida ===
Subida OK (cat.jpg) ✔

=== Verificando descarga ===
Descarga OK (cat.jpg) ✔

=== Revisando logs de errores ===
Sin errores (server) ✔
Sin errores (upload) ✔
Sin errores (download) ✔
```

## Ejecución manual

### Servidor

```bash
python3 src/start-server.py [-v|-q] [-H HOST] [-p PORT] [-s STORAGE]
```

| Parámetro       | Descripción                        | Por defecto   |
|-----------------|------------------------------------|---------------|
| `-v, --verbose` | Aumenta la verbosidad de los logs  | —             |
| `-q, --quiet`   | Reduce la verbosidad de los logs   | —             |
| `-H, --host`    | Dirección IP donde escucha         | `127.0.0.1`   |
| `-p, --port`    | Puerto donde escucha               | `8080`        |
| `-s, --storage` | Directorio donde se guardan los archivos recibidos | `./storage` |

```bash
# Ejemplo: servidor en localhost, puerto 8080, carpeta "storage"
python3 src/start-server.py -H 127.0.0.1 -p 8080 -s storage
```

---

### Subida de archivo (upload)

```bash
python3 src/upload.py [-v|-q] [-H HOST] [-p PORT] [-s SRC] [-n NAME] [-r PROTOCOL]
```

| Parámetro        | Descripción                                      | Por defecto      |
|------------------|--------------------------------------------------|------------------|
| `-v, --verbose`  | Aumenta la verbosidad de los logs                | —                |
| `-q, --quiet`    | Reduce la verbosidad de los logs                 | —                |
| `-H, --host`     | IP del servidor                                  | `127.0.0.1`      |
| `-p, --port`     | Puerto del servidor                              | `8080`           |
| `-s, --src`      | Directorio donde se encuentra el archivo a subir | `./media`        |
| `-n, --name`     | Nombre del archivo a subir                       | `file`           |
| `-r, --protocol` | Protocolo de recuperación de errores             | `STOP_AND_WAIT`  |

```bash
# Ejemplo: subir "cat.jpg" desde "test/testfiles" usando Go-Back-N
python3 src/upload.py -H 127.0.0.1 -p 8080 -s test/testfiles -n cat.jpg -r GO_BACK_N
```

---

### Descarga de archivo (download)

```bash
python3 src/download.py [-v|-q] [-H HOST] [-p PORT] [-d DST] [-n NAME] [-r PROTOCOL]
```

| Parámetro        | Descripción                                        | Por defecto      |
|------------------|----------------------------------------------------|------------------|
| `-v, --verbose`  | Aumenta la verbosidad de los logs                  | —                |
| `-q, --quiet`    | Reduce la verbosidad de los logs                   | —                |
| `-H, --host`     | IP del servidor                                    | `127.0.0.1`      |
| `-p, --port`     | Puerto del servidor                                | `8080`           |
| `-d, --dst`      | Directorio donde se guardará el archivo descargado | `./download`     |
| `-n, --name`     | Nombre del archivo a descargar                     | `file`           |
| `-r, --protocol` | Protocolo de recuperación de errores               | `STOP_AND_WAIT`  |

```bash
# Ejemplo: descargar "cat.jpg" hacia "download/" usando Stop-and-Wait
python3 src/download.py -H 127.0.0.1 -p 8080 -d download -n cat.jpg -r STOP_AND_WAIT
```
