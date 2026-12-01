# RamMonitor

Gestor visual de memoria para macOS con icono en la barra de menús.
App **100% nativa en Swift/AppKit** (sin Electron): pesa ~500 KB y consume ~30 MB de RAM.

## Uso

Ejecuta la app (`open RamMonitor.app`). En la barra de menús verás el
**porcentaje de RAM en uso + mini-gráfica de la tendencia**
(verde / amarillo / rojo según presión).

### Menú desplegable (clic en el icono)
- **Panel** con % en uso, GB usados de tus 36 GB, barra y **gráfica de los
  últimos 3 minutos**, memoria comprimida, libre y nivel de presión.
- **Top 5 por memoria** — los 5 procesos más pesados, con clic directo
  para cerrar cada uno (con confirmación), sin abrir la ventana.
  Los procesos críticos aparecen con 🔒 y no se pueden cerrar.
- **Abrir gestor de procesos…** (⌘O) — también con **⌥⌘M global**
  desde cualquier app.
- **Ver histórico (1 h)…** (⌘H)
- **Purgar caché de disco…** (⌘P) — libera la caché del disco con `purge`
  (pide contraseña de administrador).
- **Exportar lista (CSV)…** (⌘E)
- **Ajustes…** (⌘,)
- **Iniciar al arrancar** — se registra en Elementos de inicio de sesión.

### Ventana del gestor
- **Resumen superior**: %, presión y barra apilada
  (azul = apps/sistema, morado = memoria comprimida).
- **Lista de procesos** con:
  - **Columnas ordenables**: clic en «Proceso», «CPU», «Memoria» o «PID»
    (el orden se recuerda entre sesiones)
  - **CPU %** de cada proceso (naranja si pasa del 50 %)
  - **Tendencia** ▲ rojo (su memoria sube: posible fuga) / ▼ verde (baja)
  - Icono de la app y **búsqueda**
  - **Filtros rápidos**: Todos / Solo > 500 MB / Solo mis apps
  - **Agrupar por app**: suma todos los procesos de cada aplicación
    (Chrome Helper ×15 → una línea «Google Chrome» con el total);
    cerrar el grupo cierra la app completa
  - **Gráfica por proceso**: pasa el ratón sobre una fila para ver su
    curva de memoria de la última hora y cuánto creció/bajó
  - **Procesos críticos 🔒**: WindowServer, kernel_task, launchd, Dock,
    Finder, etc. están protegidos y no se pueden cerrar
- **Cierre en lote**: ⌘-clic para seleccionar varios procesos
  (o ⌘A dentro de la tabla) y cerrarlos/forzarlos de una vez.
  Los procesos críticos protegidos se omiten automáticamente.
- **Atajos de teclado**: ⌫ cierra el seleccionado · ⇧⌫ fuerza el cierre ·
  ⌘R refresca · ⌘F va al buscador.
- **Exportar CSV** (botón ⬇ CSV o ⌘E): guarda la lista visible
  (nombre, PID, memoria, CPU, tendencia, tipo) con BOM para Excel/Números.
- **Cerrar proceso** (ordenado, SIGTERM) / **Forzar cierre** (SIGKILL),
  siempre con confirmación; doble clic en una fila = cerrar.
- Si un proceso es de otro usuario, aparecerá un aviso de «sin permisos».
- La ventana recuerda su tamaño y posición entre sesiones.

### Histórico (⌘H o botón 📈)
Ventana con la curva de uso de memoria de la **última hora** (guarda hasta
2 h), con rejilla cada 15 min y el valor actual marcado.

### Detector de fugas
Si un proceso crece de forma sostenida (**≥ 40 MB/min durante ≥ 10 min**
y en total **≥ 200 MB**), aparece un aviso: «X parece estar fugando
memoria». Se avisa una vez cada 30 min por proceso, con umbral conservador
para evitar falsas alarmas.

### Avisos
- **Notificaciones nativas** del Centro de Notificaciones (quedan en el
  historial). Si se deniega el permiso o se desactiva en Ajustes,
  se usa el aviso flotante de respaldo.
- **Aviso de presión alta**: si la RAM pasa del umbral (85 % por defecto).
  No se repite más de una vez cada 10 minutos.
- **Detector de fugas**: si un proceso crece de forma sostenida
  (**≥ 40 MB/min durante ≥ 10 min** y en total **≥ 200 MB**),
  se avisa una vez cada 30 min por proceso.

### Ajustes (⌘,)
- Intervalo de refresco: 1 / 2 / 5 segundos.
- Aviso de presión alta: activar/desactivar, umbral (80–95 %)
  y notificaciones nativas vs. flotantes.
- Barra de menús: mini-gráfica y **icono compacto**.
- **Idioma**: Automático (sistema) / Español / English.
- **Restablecer ajustes…**: borra todas las preferencias y vuelve a
  los valores de fábrica.

### Acerca de (menú del icono)
Ventana con la versión, los atajos de teclado completos y datos de la app.

> 💡 Si te preguntas por qué siempre estás "al 60 %": macOS usa la RAM
> libre como caché a propósito y la libera al instante cuando una app la
> necesita. Lo que importa es el nivel de **presión**, no el porcentaje.
> La app te enseña ambos.

## Compilar

```bash
./build.sh
```

Genera `RamMonitor.app` **y `RamMonitor.dmg`** (instalador con la app y
un enlace a Applications para arrastrar e instalar). El icono se dibuja
con código (`Tools/make_icon.swift`) y solo se compila la primera vez.

Para registrarla en LaunchServices (p. ej. tras moverla a /Applications):

```bash
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f RamMonitor.app
```

## Instalación recomendada

```bash
cp -R RamMonitor.app /Applications/
open /Applications/RamMonitor.app
```

y activa «Iniciar al arrancar» en el menú de la app.

## Estructura

```
Sources/main.swift    — todo el código (barra, panel, gestor, ajustes, avisos)
Tools/make_icon.swift — genera el icono del app (vectorial → .icns)
build.sh              — compila y empaqueta RamMonitor.app + DMG
```

El proyecto está versionado con git (rama `main`); los artefactos de
compilación (`RamMonitor.app`, `RamMonitor.dmg`, icns) están en `.gitignore`.

## Distribución (compartir la app con otros Macs)

Tal como está, el binario lleva **firma ad-hoc**: funciona en tu Mac, pero
en otros Macs Gatekeeper mostrará el aviso de "no se puede verificar"
(se puede superar con clic derecho → Abrir, o borrando la cuarentena con
`xattr -dr com.apple.quarantine`). Para distribuirla sin avisos:

1. **Apple Developer Program** (99 USD/año) en developer.apple.com.

2. Crea un certificado **Developer ID Application** (en el portal, en
   Certificates) y añádelo al Llavero.

3. Firma con *hardened runtime* (requisito de notarización):

   ```bash
   ./build.sh
   codesign --force --options runtime \
     --sign "Developer ID Application: TU NOMBRE (TEAMID)" RamMonitor.app
   ```

   > Con el hardened runtime activo, verifica que cerrar procesos y la
   > purga de caché sigan funcionando (deberían: no se usan APIs que
   > requieran entitlements).

4. **Notariza** el binario:

   ```bash
   # una sola vez: guarda tus credenciales
   xcrun notarytool store-credentials RamMonitor-Creds \
     --apple-id tu@correo.com --team-id TEAMID

   # crea el zip y envíalo
   ditto -c -k --keepParent RamMonitor.app RamMonitor.zip
   xcrun notarytool submit RamMonitor.zip --keychain-profile RamMonitor-Creds --wait

   # sella el ticket de notarización en la app
   xcrun stapler staple RamMonitor.app
   ```

5. Regenera el DMG **después** de firmar y notarizar:

   ```bash
   # reconstruye solo el dmg (sin recompilar):
   rm -f RamMonitor.dmg
   STAGING=$(mktemp -d) && cp -R RamMonitor.app $STAGING/ \
     && ln -s /Applications $STAGING/Applications \
     && hdiutil create -volname RamMonitor -srcfolder $STAGING -format UDZO RamMonitor.dmg
   ```

Con eso, cualquier Mac lo abrirá sin avisos de Gatekeeper.

## Preferencias (defaults)

| Clave             | Valores por defecto      |
|-------------------|--------------------------|
| refreshInterval   | 2.0 (segundos)           |
| alertsEnabled     | true                     |
| alertThreshold    | 85.0 (%)                 |
| sparkInBar        | true                     |
| filterMode        | 0 (0=Todos, 1=>500MB, 2=Mis apps) |
| sortKey / sortAscending | memoria, descendente |
| groupByApp        | false                    |
| nativeNotifications | true                   |
| compactIcon       | false                    |
| language          | auto (auto / es / en)    |
