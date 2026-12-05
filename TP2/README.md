# TA048 Redes — Trabajo Práctico 2: NAT con SDN

NAT saliente con traducción de puertos (PAT), implementado como componente de POX sobre OpenFlow 1.0. El router no es un nodo de Mininet: sus dos interfaces (pública y privada) las maneja el controlador, y el switch `s1` solo ejecuta los flujos que el controlador le instala.

## Grupo R

| Integrante | Padrón |
| :--- | :--- |
| Céspedes, Brian | 108219 |
| Janampa Salazar, Mario Rafael | 108344 |

## Contenido

```
.
├── pox/                      POX 0.7.0 (gar), incluido en el repositorio
│   └── ext/                  componente del TP
│       ├── protorouter.py    controlador: ARP, NAT, flujos e ICMP
│       ├── nat_config.py     configuración por defecto y validación de opciones
│       ├── nat_table.py      tabla NAT con dos índices (salida y entrada)
│       ├── port_pool.py      elección de puertos públicos
│       ├── arp_table.py      tabla ARP del router, con vencimiento
│       ├── pending_queue.py  paquetes que esperan una respuesta ARP
│       └── nat_utils.py      armado de paquetes y lectura de encabezados
├── topo.py                   topología de Mininet
├── run_controller.sh         levanta POX con protorouter
├── run_topo.sh               limpia Mininet y levanta la topología
├── run_tests.sh              pruebas unitarias o de integración
├── tests/                    pruebas unitarias y de integración
└── Informe_Grupo_R.pdf       informe del trabajo
```

## Requisitos

- Linux con Mininet y Open vSwitch.
- Python 3 (probado con Python 3.12). POX 0.7 muestra un aviso por usar una versión posterior a 3.9; no afecta el funcionamiento.
- POX no hace falta instalarlo: está incluido en `pox/`.
- Para las pruebas de integración: `iperf` (versión 2), `curl` y `tcpdump`.
- Opcional, para observar el tráfico: Wireshark y `xterm`.

En Ubuntu o Debian:

```bash
sudo apt install mininet openvswitch-switch iperf curl tcpdump wireshark xterm
```

## Ejecución

Todos los comandos se corren desde la raíz del repositorio. Si los scripts no tienen permiso de ejecución:

```bash
chmod +x run_controller.sh run_topo.sh run_tests.sh
```

1. **Controlador** (terminal 1):
   ```bash
   ./run_controller.sh
   ```
   Esperar la línea `CONFIGURACIÓN vigente: …`.
2. **Topología** (terminal 2):
   ```bash
   ./run_topo.sh
   ```
   Aparece el prompt `mininet>` y, en el log del controlador, `Iniciando ProtoRouter para Switch 1`.
3. **Verificación**:
   ```
   mininet> h2 ping -c 3 h1
   ```

El controlador tiene que estar corriendo antes de levantar la topología; si no, el switch puede no conectarse.

Los scripts equivalen a:

```bash
python3 pox/pox.py log.level --DEBUG protorouter   # run_controller.sh
sudo mn -c && sudo python3 topo.py                 # run_topo.sh
```

## Topología

| Equipo | IP | MAC | Gateway | Puerto de `s1` |
|---|---|---|---|---|
| h1 (servidor, red pública) | 200.0.0.1/24 | 00:00:00:00:00:01 | 200.0.0.254 | 1 |
| h2, h3, h4 (red privada) | 192.168.1.2 a 192.168.1.4 /24 | 00:00:00:00:00:02 a 00:00:00:00:00:04 | 192.168.1.254 | 2 a 4 |
| Router, lado público (en el controlador) | 200.0.0.254 | 00:00:00:aa:aa:aa | — | el de h1 (se detecta) |
| Router, lado privado (en el controlador) | 192.168.1.254 | 00:00:00:bb:bb:bb | — | los de h2 a h4 |

Los hosts no tienen entradas ARP estáticas y tienen IPv6 deshabilitado. El switch se conecta al controlador en `127.0.0.1:6633`.

## Configuración

### Controlador

`./run_controller.sh` acepta estas opciones, todas opcionales:

| Opción | Por defecto | Qué define |
|---|---|---|
| `--public_ip` | 200.0.0.254 | IP del router en la red pública |
| `--public_net` | 200.0.0.0/24 | Red pública |
| `--public_mac` | 00:00:00:aa:aa:aa | MAC del router en la red pública |
| `--private_ip` | 192.168.1.254 | IP del router en la red privada |
| `--private_net` | 192.168.1.0/24 | Red privada |
| `--private_mac` | 00:00:00:bb:bb:bb | MAC del router en la red privada |
| `--public_port` | auto | Puerto de `s1` hacia la red pública; con `auto` se detecta con el primer origen público |
| `--flow_idle_timeout` | 10 | Segundos sin tráfico antes de que expire un flujo (usar un número entero) |
| `--icmp_timeout` | 30 | Segundos sin echos antes de liberar una traducción ICMP |
| `--arp_ttl` | 60 | Segundos de vida de una entrada de la tabla ARP del router |

Las opciones se validan juntas antes de aplicarse. Si una IP no pertenece a su red, si las redes se solapan o si las dos MAC son iguales, POX no arranca y el log indica qué opción es inválida.

### Topología

`./run_topo.sh` acepta:

| Opción | Por defecto | Qué define |
|---|---|---|
| `--hosts` | 3 | Cantidad de hosts privados (h2 a h(N+1)) |
| `--public-host-ip` | 200.0.0.1/24 | IP y prefijo de h1 |
| `--public-router-ip` | 200.0.0.254 | Gateway de h1 |
| `--private-net` | 192.168.1.0/24 | Red privada; el host hN recibe la dirección .N |
| `--private-router-ip` | 192.168.1.254 | Gateway de los hosts privados |

Al arrancar, `topo.py` imprime el comando `./run_controller.sh` con las opciones que corresponden a esa topología. Ejemplo con otras redes:

```bash
./run_controller.sh --public_ip=100.0.0.254 --public_net=100.0.0.0/24 \
                    --private_ip=10.0.0.254 --private_net=10.0.0.0/24
./run_topo.sh --public-host-ip 100.0.0.1/24 --public-router-ip 100.0.0.254 \
              --private-net 10.0.0.0/24 --private-router-ip 10.0.0.254
```

## Pruebas

### Unitarias

No necesitan Mininet ni el controlador:

```bash
./run_tests.sh
```

Son 270 tests; si todos pasan, la salida termina con `OK`.

### Integración

Con el controlador corriendo y Mininet cerrado:

```bash
./run_tests.sh integration
```

La prueba levanta la misma topología que `topo.py`, corre 10 escenarios (49 verificaciones con la topología por defecto) y termina con una línea `== Resumen: N PASS, M FAIL, K SKIP`. Opciones útiles:

| Opción | Efecto |
|---|---|
| `--list` | Lista los escenarios |
| `--only tcp udp` | Corre solo los escenarios cuyo nombre contiene esos textos |
| `--skip-expiry` | Saltea la prueba de expiración, que espera 15 s sin tráfico |
| `--cli` | Deja abierta la CLI de Mininet al terminar |

También acepta las opciones de `topo.py`. Si el controlador se levantó con otras direcciones o con otro tiempo de expiración, hay que pasarle lo mismo a la integración, incluidas `--public-router-mac` e `--idle-timeout`.

La línea `Unable to contact the remote controller at 127.0.0.1:6653` del comienzo es normal: Mininet prueba primero el puerto 6653 y después se conecta al 6633, donde escucha POX.

## Cómo funciona

- **ARP**: el controlador responde por las dos IP del router, cada una de su lado. Aprende la MAC y el puerto de cada host, y pregunta por la MAC de un destino desde la interfaz que corresponde. Los paquetes que esperan una respuesta ARP quedan en una cola, de hasta 16 por IP; la consulta se reenvía cada 1 s, hasta tres envíos.
- **TCP y UDP**: el primer paquete de cada conexión llega al controlador, que crea la traducción. Conserva el puerto privado si está libre y es mayor o igual a 1024; si no, toma el siguiente libre del rango 1024–65535, recorrido de forma circular. Después instala los flujos de ida y de vuelta y reenvía el primer paquete ya traducido. El resto del tráfico lo reenvía `s1`.
- **Liberación**: los flujos expiran tras 10 s sin tráfico y el switch avisa con `FLOW_REMOVED`. Cuando expiran todos los flujos de una traducción, su puerto público queda libre.
- **ICMP**: los echo se traducen en el controlador usando el id como puerto, sin flujos, porque OpenFlow 1.0 no puede reescribir ese campo. La traducción se libera tras 30 s sin echos.
- **Puerto público**: si no se fija con `--public_port`, es el primer puerto por el que llega un origen de la red pública, siempre que no sea uno donde ya se vio un host privado. Una vez detectado, no cambia.
- **Aislamiento**: desde la red pública solo se alcanza la IP pública del router, con ping, y las respuestas a conexiones iniciadas desde la red privada.

## Observar el funcionamiento
- Tráfico de cada lado, desde la CLI de Mininet:
  ```
  mininet> h1 wireshark -k -i h1-eth0 &
  mininet> h2 wireshark -k -i h2-eth0 &
  ```

## Limitaciones conocidas

- Los hosts privados no se comunican entre sí (por ejemplo, `h2 ping h3`): están en la misma red, se buscan por ARP entre ellos y el controlador solo responde por las IP del router. Por eso `pingall` muestra fallas entre hosts privados, además de las de h1 hacia la red privada, que son el aislamiento esperado.
- No hay salida más allá de la red pública, porque el router no tiene gateway propio: un destino como 8.8.8.8 no se alcanza.
- Los paquetes IP fragmentados se descartan.
- No se siguen FIN ni RST: las traducciones se liberan por inactividad.
- De ICMP solo se traducen los echo (ping).
